// The Durable Object and Workflow classes must be exported from the main
// module so Cloudflare can find them by class_name.
export { TriageSession } from "./session";
export { TriageWorkflow } from "./workflow";

import { buildChatContext, extractVulnIds, lookupReply } from "./core/chat";
import { startWithUserMessage } from "./core/history";
import type { RunParams } from "./core/pipeline";

const MAX_MESSAGE_LENGTH = 2000;
// How many recent messages (including the new one) the LLM sees.
const CONTEXT_MESSAGES = 10;

// Upload limit for one inventory file. The body is the raw file, so this is
// also the request size limit.
// 150 KB keeps parsing inside the free plan's CPU budget (decision 18): in
// production, a 150 KB lockfile used about 6 ms of Durable Object CPU, 200 KB
// about 12 ms, and 1 MB 30 to 84 ms, against a 10 ms limit per request.
const MAX_INVENTORY_BYTES = 150 * 1024;
const MAX_FILENAME_LENGTH = 200;

// Strict UUID v4 check. The session ID picks a Durable Object, so only accept this exact shape.
// Run IDs are UUID v4 too.
const UUID_V4_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

// Runs listed by GET /api/runs, and runs whose verdicts go into chat context.
const LISTED_RUNS = 20;
const CONTEXT_RUNS = 3;

const SYSTEM_PROMPT =
	"You are the security triage assistant in the CVE Triage Assistant app. " +
	"Answer briefly. Say when you are unsure. " +
	"To check a vulnerability, the user types a CVE, GHSA or PYSEC ID in the chat; " +
	"uploading package-lock.json or requirements.txt first gives meaningful results. " +
	"Verdicts come from deterministic code, not from you: never contradict them and never invent versions.";

function jsonError(message: string, status: number): Response {
	return Response.json({ error: message }, { status });
}

function methodNotAllowed(allowed: string): Response {
	return Response.json({ error: `Use ${allowed}` }, { status: 405, headers: { Allow: allowed } });
}

function isValidSessionId(value: unknown): value is string {
	return typeof value === "string" && UUID_V4_PATTERN.test(value);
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

	// The file is sent as the raw request body (decision 16): no JSON wrapping, so
	// nobody has to JSON-decode a large string just to reach the file inside it.
	// Session ID and filename travel in the query string.
	const params = new URL(request.url).searchParams;
	const sessionId = params.get("sessionId");
	if (!isValidSessionId(sessionId)) {
		return jsonError("sessionId must be a UUID v4", 400);
	}
	const filename = checkFilename(params.get("filename"));
	if (filename === null) {
		return jsonError(`filename must be a plain file name of 1 to ${MAX_FILENAME_LENGTH} characters`, 400);
	}

	const tooLarge = `File is too large (max ${formatBytes(MAX_INVENTORY_BYTES)})`;
	// Cheap early check: if the client says the body is too big, stop before reading it.
	const declaredLength = Number(request.headers.get("Content-Length"));
	if (Number.isFinite(declaredLength) && declaredLength > MAX_INVENTORY_BYTES) {
		return jsonError(tooLarge, 413);
	}
	// The header can be missing or wrong, so also count bytes while reading.
	const text = await readTextWithLimit(request, MAX_INVENTORY_BYTES);
	if (text === null) {
		return jsonError(tooLarge, 413);
	}

	// The Durable Object parses and stores the file. The Worker never parses it.
	const imported = await getSession(env, sessionId).importInventory(filename, text);
	if (!imported.ok) {
		return jsonError(imported.error, imported.status);
	}
	return Response.json({ file: imported.file });
}

// 2097152 -> "2 MB", 153600 -> "150 KB". Used in the "too large" message.
function formatBytes(bytes: number): string {
	return bytes >= 1024 * 1024 ? `${bytes / 1024 / 1024} MB` : `${bytes / 1024} KB`;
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

	const sessionId = body.sessionId;
	const session = getSession(env, sessionId);

	// Save the user message first, then read recent history (it includes the new message).
	await session.addMessage("user", message);

	// A message that names vulnerability IDs starts lookups instead of an LLM reply.
	const vulnIds = extractVulnIds(message);
	if (vulnIds.length > 0) {
		return startLookups(env, sessionId, vulnIds);
	}

	// The window may start with an assistant reply; the model should see a user message first.
	const history = startWithUserMessage(await session.getHistory(CONTEXT_MESSAGES));
	// Facts the app knows: inventory overview and recent computed verdicts.
	// Advisory text is never included here.
	const context = buildChatContext(await session.getInventorySummary(), await session.listRuns(CONTEXT_RUNS));

	let reply: string;
	try {
		// env.AI is the Workers AI binding from wrangler.jsonc. It needs no API key.
		const result = await env.AI.run(env.LLM_MODEL, {
			messages: [
				{ role: "system", content: `${SYSTEM_PROMPT}\n\n${context}` },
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
	return Response.json({ reply, runs: [] });
}

// Starts one Workflow instance per vulnerability ID. The LLM is not called:
// the reply is fixed text, and results arrive later through /api/runs.
async function startLookups(env: Env, sessionId: string, vulnIds: string[]): Promise<Response> {
	const session = getSession(env, sessionId);
	const runs: { runId: string; vulnId: string }[] = [];

	// Store the reply before creating the runs, so its timestamp comes first and
	// a reloaded page shows "Checking ..." above the result cards.
	const reply = lookupReply(vulnIds);
	await session.addMessage("assistant", reply);

	for (const vulnId of vulnIds) {
		const runId = crypto.randomUUID();
		// Record the run first, so it exists when the Workflow starts reporting.
		await session.createRun(runId, vulnId);
		try {
			const params: RunParams = { sessionId, runId, vulnId };
			// The run ID doubles as the Workflow instance ID.
			await env.TRIAGE_WORKFLOW.create({ id: runId, params });
		} catch (error) {
			console.error("Could not start triage workflow:", error);
			await session.setRunStatus(runId, "failed", "Could not start the lookup. Please try again.");
		}
		runs.push({ runId, vulnId });
	}

	return Response.json({ reply, runs });
}

// GET /api/runs?sessionId=... lists recent runs.
// GET /api/runs/<runId>?sessionId=... returns one run of that session.
async function handleRuns(request: Request, env: Env, runPath: string | null): Promise<Response> {
	if (request.method !== "GET") {
		return methodNotAllowed("GET");
	}
	const sessionId = new URL(request.url).searchParams.get("sessionId");
	if (!isValidSessionId(sessionId)) {
		return jsonError("sessionId must be a UUID v4", 400);
	}
	const session = getSession(env, sessionId);

	if (runPath === null) {
		return Response.json({ runs: await session.listRuns(LISTED_RUNS) });
	}
	if (!UUID_V4_PATTERN.test(runPath)) {
		return jsonError("runId must be a UUID v4", 400);
	}
	// Looked up only in this session's Durable Object, so a run ID from another
	// session is simply "not found".
	const run = await session.getRun(runPath);
	if (run === null) {
		return jsonError("not found", 404);
	}
	return Response.json(run);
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
		if (pathname === "/api/runs") {
			return handleRuns(request, env, null);
		}
		if (pathname.startsWith("/api/runs/")) {
			return handleRuns(request, env, pathname.slice("/api/runs/".length));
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
