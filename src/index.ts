// The Durable Object class must be exported from the main module so Cloudflare can find it.
export { TriageSession } from "./session";

const MAX_MESSAGE_LENGTH = 2000;
// How many recent messages (including the new one) the LLM sees.
const CONTEXT_MESSAGES = 10;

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
	const history = await session.getHistory(CONTEXT_MESSAGES);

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
