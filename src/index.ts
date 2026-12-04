// The Durable Object class must be exported from the main module so Cloudflare can find it.
export { TriageSession } from "./session";

import { InventoryParseError, parseInventory } from "./core/parsers";
import { startWithUserMessage } from "./core/history";
import { isValidVulnId, resolveAdvisory } from "./core/osv";
import { triage } from "./core/match";

const MAX_MESSAGE_LENGTH = 2000;
// How many recent messages (including the new one) the LLM sees.
const CONTEXT_MESSAGES = 10;

// Upload limits. The file content may be at most 2 MB. The whole JSON request
// may be larger, because JSON escaping adds bytes: every " inside a lockfile
// becomes \" and every newline becomes \n. A 2 MB lockfile can grow past 3 MB.
const MAX_INVENTORY_BYTES = 2 * 1024 * 1024;
const MAX_INVENTORY_REQUEST_BYTES = 5 * 1024 * 1024;
const MAX_FILENAME_LENGTH = 200;

// Strict UUID v4 check. The session ID picks a Durable Object, so only accept this exact shape.
const SESSION_ID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

const SYSTEM_PROMPT =
	"You are the security triage assistant in the CVE Triage Assistant app. " +
	"Answer briefly. Say when you are unsure. " +
	"Vulnerability lookups against uploaded dependency inventories are coming soon, " +
	"so you cannot check the user's dependencies yet.";

function jsonError(message: string, status: number): Response {
	return Response.json({ error: message }, { status });
}

function methodNotAllowed(allowed: string): Response {
	return Response.json({ error: `Use ${allowed}` }, { status: 405, headers: { Allow: allowed } });
}

function isValidSessionId(value: unknown): value is string {
	return typeof value === "string" && SESSION_ID_PATTERN.test(value);
}

// Gets the stub for this session's Durable Object. The same name always
// reaches the same object, anywhere in the world.
function getSession(env: Env, sessionId: string) {
	return env.SESSIONS.getByName(sessionId);
}

// Anyone can send anything, so treat the body as unknown until checked.
// Returns null if the body is not a JSON object.
async function readJsonObject(request: Request): Promise<Record<string, unknown> | null> {
	try {
		const body: unknown = await request.json();
		if (typeof body === "object" && body !== null && !Array.isArray(body)) {
			return body as Record<string, unknown>;
		}
	} catch {
		// Fall through: invalid JSON.
	}
	return null;
}

// Reads the request body as text, but stops once it passes maxBytes, so a huge
// upload is never fully loaded into memory. Returns null if it is too large.
async function readTextWithLimit(request: Request, maxBytes: number): Promise<string | null> {
	if (request.body === null) return "";
	const reader = request.body.getReader();
	const chunks: Uint8Array[] = [];
	let total = 0;
	while (true) {
		const { done, value } = await reader.read();
		if (done) break;
		total += value.byteLength;
		if (total > maxBytes) {
			await reader.cancel();
			return null;
		}
		chunks.push(value);
	}
	// Join the chunks, then decode the bytes as UTF-8 in one go.
	const bytes = new Uint8Array(total);
	let offset = 0;
	for (const chunk of chunks) {
		bytes.set(chunk, offset);
		offset += chunk.byteLength;
	}
	return new TextDecoder().decode(bytes);
}

// The filename is shown in the UI and stored as a key, so only allow a plain
// name: no folders (/ or \) and no control characters.
function checkFilename(value: unknown): string | null {
	if (typeof value !== "string") return null;
	const name = value.trim();
	if (name.length === 0 || name.length > MAX_FILENAME_LENGTH) return null;
	if (/[/\\\u0000-\u001f\u007f]/.test(name)) return null;
	return name;
}

async function handleInventory(request: Request, env: Env): Promise<Response> {
	if (request.method === "GET") {
		const sessionId = new URL(request.url).searchParams.get("sessionId");
		if (!isValidSessionId(sessionId)) {
			return jsonError("sessionId must be a UUID v4", 400);
		}
		return Response.json(await getSession(env, sessionId).getInventorySummary());
	}
	if (request.method !== "POST") {
		return methodNotAllowed("GET, POST");
	}

	const tooLarge = `File is too large (max ${MAX_INVENTORY_BYTES / 1024 / 1024} MB)`;

	// Cheap early check: if the client says the body is too big, stop before reading it.
	const declaredLength = Number(request.headers.get("Content-Length"));
	if (Number.isFinite(declaredLength) && declaredLength > MAX_INVENTORY_REQUEST_BYTES) {
		return jsonError(tooLarge, 413);
	}
	// The header can be missing or wrong, so also count bytes while reading.
	const text = await readTextWithLimit(request, MAX_INVENTORY_REQUEST_BYTES);
	if (text === null) {
		return jsonError(tooLarge, 413);
	}

	let body: unknown;
	try {
		body = JSON.parse(text);
	} catch {
		return jsonError("Body must be a JSON object", 400);
	}
	if (typeof body !== "object" || body === null || Array.isArray(body)) {
		return jsonError("Body must be a JSON object", 400);
	}
	const fields = body as Record<string, unknown>;

	if (!isValidSessionId(fields.sessionId)) {
		return jsonError("sessionId must be a UUID v4", 400);
	}
	const filename = checkFilename(fields.filename);
	if (filename === null) {
		return jsonError(`filename must be a plain file name of 1 to ${MAX_FILENAME_LENGTH} characters`, 400);
	}
	if (typeof fields.content !== "string") {
		return jsonError("content must be a string", 400);
	}
	const content = fields.content;
	// A UTF-8 string is never shorter in bytes than in characters, so the cheap
	// length check catches most oversized files before the exact byte count.
	if (content.length > MAX_INVENTORY_BYTES || new TextEncoder().encode(content).length > MAX_INVENTORY_BYTES) {
		return jsonError(tooLarge, 413);
	}

	let parsed;
	try {
		parsed = parseInventory(filename, content);
	} catch (error) {
		if (error instanceof InventoryParseError) {
			return jsonError(error.message, 400);
		}
		throw error; // a bug, not bad input: let it surface as a 500
	}

	const saved = await getSession(env, fields.sessionId).saveInventory(parsed.file, parsed.components);
	if (!saved.ok) {
		return jsonError(saved.error, 409);
	}
	return Response.json({ file: parsed.file });
}

async function handleChat(request: Request, env: Env): Promise<Response> {
	if (request.method !== "POST") {
		return methodNotAllowed("POST");
	}

	const body = await readJsonObject(request);
	if (body === null) {
		return jsonError("Body must be a JSON object", 400);
	}
	if (!isValidSessionId(body.sessionId)) {
		return jsonError("sessionId must be a UUID v4", 400);
	}
	if (typeof body.message !== "string") {
		return jsonError("message must be a string", 400);
	}
	const message = body.message.trim();
	if (message === "") {
		return jsonError("message must not be empty", 400);
	}
	if (message.length > MAX_MESSAGE_LENGTH) {
		return jsonError(`message must be at most ${MAX_MESSAGE_LENGTH} characters`, 400);
	}

	const session = getSession(env, body.sessionId);

	// Save the user message first, then read recent history (it includes the new message).
	await session.addMessage("user", message);
	// The window may start with an assistant reply; the model should see a user message first.
	const history = startWithUserMessage(await session.getHistory(CONTEXT_MESSAGES));

	let reply: string;
	try {
		// env.AI is the Workers AI binding from wrangler.jsonc. It needs no API key.
		const result = await env.AI.run(env.LLM_MODEL, {
			messages: [
				{ role: "system", content: SYSTEM_PROMPT },
				...history.map((m) => ({ role: m.role, content: m.content })),
			],
		});

		if (typeof result !== "object" || result === null || !("response" in result) || typeof result.response !== "string") {
			throw new Error("Unexpected response from Workers AI");
		}
		reply = result.response;
	} catch (error) {
		// Details go to the logs only. The caller gets a generic message.
		console.error("Workers AI call failed:", error);
		return jsonError("The AI service is unavailable", 502);
	}

	await session.addMessage("assistant", reply);
	return Response.json({ reply });
}

// TEMPORARY (Stage 3): runs the deterministic engine directly in the request.
// Stage 4 moves this into a Workflow and adds the LLM explanation.
// No LLM is involved here: the verdicts come only from src/core.
async function handleTriage(request: Request, env: Env): Promise<Response> {
	if (request.method !== "POST") {
		return methodNotAllowed("POST");
	}

	const body = await readJsonObject(request);
	if (body === null) {
		return jsonError("Body must be a JSON object", 400);
	}
	if (!isValidSessionId(body.sessionId)) {
		return jsonError("sessionId must be a UUID v4", 400);
	}
	// Strict allowlist (CVE, GHSA, PYSEC) before the ID goes anywhere near a URL.
	const vulnId = typeof body.vulnId === "string" ? isValidVulnId(body.vulnId) : null;
	if (vulnId === null) {
		return jsonError("vulnId must be a CVE, GHSA or PYSEC ID", 400);
	}

	// OSV lookup errors come back inside the result (lookupError), not as exceptions.
	const resolved = await resolveAdvisory(vulnId);
	const inventory = await getSession(env, body.sessionId).getInventory();
	return Response.json(triage(vulnId, resolved, inventory));
}

async function handleHistory(request: Request, env: Env): Promise<Response> {
	if (request.method !== "GET") {
		return methodNotAllowed("GET");
	}

	const sessionId = new URL(request.url).searchParams.get("sessionId");
	if (!isValidSessionId(sessionId)) {
		return jsonError("sessionId must be a UUID v4", 400);
	}

	const messages = await getSession(env, sessionId).getHistory();
	return Response.json({ messages });
}

async function handleReset(request: Request, env: Env): Promise<Response> {
	if (request.method !== "POST") {
		return methodNotAllowed("POST");
	}

	const body = await readJsonObject(request);
	if (body === null) {
		return jsonError("Body must be a JSON object", 400);
	}
	if (!isValidSessionId(body.sessionId)) {
		return jsonError("sessionId must be a UUID v4", 400);
	}

	await getSession(env, body.sessionId).reset();
	return Response.json({ ok: true });
}

export default {
	// Cloudflare calls fetch once for each HTTP request that is not a static asset.
	// env holds the bindings and vars from wrangler.jsonc.
	async fetch(request, env): Promise<Response> {
		const { pathname } = new URL(request.url);

		if (pathname === "/api/chat") {
			return handleChat(request, env);
		}
		if (pathname === "/api/history") {
			return handleHistory(request, env);
		}
		if (pathname === "/api/inventory") {
			return handleInventory(request, env);
		}
		if (pathname === "/api/triage") {
			return handleTriage(request, env);
		}
		if (pathname === "/api/session/reset") {
			return handleReset(request, env);
		}
		if (pathname === "/api" || pathname.startsWith("/api/")) {
			return jsonError("not found", 404);
		}

		// Files in /public are served before the Worker runs. This handles anything else.
		return new Response("cf_ai_cve_triage is running", {
			headers: { "Content-Type": "text/plain; charset=utf-8" },
		});
	},
} satisfies ExportedHandler<Env>;
