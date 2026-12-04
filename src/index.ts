const MAX_QUESTION_LENGTH = 2000;

const SYSTEM_PROMPT =
	"You are a security assistant. Answer briefly. Say when you are unsure.";

function jsonError(message: string, status: number): Response {
	return Response.json({ error: message }, { status });
}

async function handleAsk(request: Request, env: Env): Promise<Response> {
	if (request.method !== "POST") {
		return Response.json(
			{ error: "Use POST for /api/ask" },
			{ status: 405, headers: { Allow: "POST" } },
		);
	}

	// Anyone can send anything, so treat the body as unknown until checked.
	let body: unknown;
	try {
		body = await request.json();
	} catch {
		return jsonError("Body must be valid JSON", 400);
	}

	if (typeof body !== "object" || body === null || !("question" in body) || typeof body.question !== "string") {
		return jsonError("question must be a string", 400);
	}

	const question = body.question.trim();
	if (question === "") {
		return jsonError("question must not be empty", 400);
	}
	if (body.question.length > MAX_QUESTION_LENGTH) {
		return jsonError(`question must be at most ${MAX_QUESTION_LENGTH} characters`, 400);
	}

	try {
		// env.AI is the Workers AI binding from wrangler.jsonc. It needs no API key.
		const result = await env.AI.run(env.LLM_MODEL, {
			messages: [
				{ role: "system", content: SYSTEM_PROMPT },
				{ role: "user", content: question },
			],
		});

		if (typeof result !== "object" || result === null || !("response" in result) || typeof result.response !== "string") {
			throw new Error("Unexpected response from Workers AI");
		}
		return Response.json({ answer: result.response });
	} catch (error) {
		// Details go to the logs only. The caller gets a generic message.
		console.error("Workers AI call failed:", error);
		return jsonError("The AI service is unavailable", 502);
	}
}

export default {
	// Cloudflare calls fetch once for each HTTP request.
	// env holds the bindings and vars from wrangler.jsonc.
	async fetch(request, env): Promise<Response> {
		const { pathname } = new URL(request.url);

		if (pathname === "/api/ask") {
			return handleAsk(request, env);
		}

		return new Response("cf_ai_cve_triage is running", {
			headers: { "Content-Type": "text/plain; charset=utf-8" },
		});
	},
} satisfies ExportedHandler<Env>;
