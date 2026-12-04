// The triage pipeline: the steps one Workflow run goes through.
//
// This file has no Cloudflare imports. Everything it needs (the session store,
// the AI model, fetch, the clock, and the step runner) is passed in, so the
// tests run the whole pipeline with fakes. src/workflow.ts connects it to the
// real Workflow step API and the real bindings.
//
// How Workflow steps behave (Cloudflare docs, "Workflows > Build > Workers API"):
// - The result of each completed step is saved. If the run is retried or
//   replayed, a completed step returns its saved result and does not run again.
// - A step that throws is retried according to its retry config.
// - So each step should do one thing, return small serializable data, and be
//   safe to run twice (our session store ignores repeated or backward updates).

import { explainResult, type AiRunner } from "./explain";
import { checkExplanation } from "./guard";
import { advisoryPackageKeys, triage } from "./match";
import { isValidVulnId, resolveAdvisory } from "./osv";
import type { ExplanationStatus, Inventory, PackageKey, ResolvedAdvisory, RunStatus, TriageResult } from "./types";

export interface RunParams {
	sessionId: string;
	runId: string;
	vulnId: string;
}

const UUID_V4 = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

// The Workflow payload is checked again even though the Worker built it:
// a run with bad params must stop, not touch OSV or storage.
export function parseRunParams(payload: unknown): RunParams | null {
	if (typeof payload !== "object" || payload === null) return null;
	const p = payload as Record<string, unknown>;
	if (typeof p.sessionId !== "string" || !UUID_V4.test(p.sessionId)) return null;
	if (typeof p.runId !== "string" || !UUID_V4.test(p.runId)) return null;
	const vulnId = typeof p.vulnId === "string" ? isValidVulnId(p.vulnId) : null;
	if (vulnId === null) return null;
	return { sessionId: p.sessionId, runId: p.runId, vulnId };
}

// Same shape as the Workflows step config (retries and backoff).
export interface StepConfig {
	retries: { limit: number; delay: `${number} seconds`; backoff: "constant" | "linear" | "exponential" };
}

// A step runner: runs fn as a named, retried, saved step.
// In production this is step.do; in tests it simply calls fn.
export interface StepRunner {
	do<T>(name: string, config: StepConfig | null, fn: () => Promise<T>): Promise<T>;
}

// The session Durable Object methods the pipeline uses.
export interface RunStore {
	setRunStatus(runId: string, status: RunStatus, error?: string | null): Promise<void>;
	getComponentsByNames(packages: PackageKey[]): Promise<Inventory>;
	saveVerdict(runId: string, result: TriageResult): Promise<void>;
	saveExplanation(runId: string, status: ExplanationStatus, explanation: string | null, issues: string[]): Promise<void>;
	finishRun(runId: string, chatMessage: string): Promise<void>;
}

export interface PipelineDeps {
	store: RunStore;
	ai: AiRunner;
	model: string;
	fetchFn: typeof fetch;
	now: () => Date;
	log: (message: string, error?: unknown) => void;
}

// OSV is retried 3 times (about 2s, 4s, 8s apart). The LLM call twice.
export const RESOLVE_CONFIG: StepConfig = { retries: { limit: 3, delay: "2 seconds", backoff: "exponential" } };
export const EXPLAIN_CONFIG: StepConfig = { retries: { limit: 2, delay: "2 seconds", backoff: "exponential" } };

export const GENERIC_RUN_ERROR = "The lookup failed unexpectedly. Please try again.";

// Used when OSV still fails after all retries: the verdict becomes UNKNOWN
// with this reason (decision 6), and the run still finishes with a result.
export const OSV_UNAVAILABLE: ResolvedAdvisory = {
	primary: null,
	records: [],
	lookupError: "lookup failed: OSV unavailable after 3 retries",
};

// ---- Step 2: resolve advisory ----

// Thrown inside the step so Workflows retries it.
export class TransientLookupError extends Error {
	constructor(message: string) {
		super(message);
		this.name = "TransientLookupError";
	}
}

// Retry rule: "lookup failed: ..." means OSV could not be read (timeout,
// network, HTTP error, invalid response, or every alias fetch failed), so a
// retry may help. Two answers are final and not retried:
// - "lookup failed: X was not found in OSV" (a 404: the ID does not exist), and
// - "no package data: ..." (OSV answered; it just has no package versions).
// A partial alias failure (some aliases loaded) is not an error at all: it
// comes back as aliasErrors and becomes a coverage gap (decision 17).
export function isTransientLookupError(lookupError: string | null): boolean {
	return lookupError !== null && lookupError.startsWith("lookup failed:") && !lookupError.endsWith("was not found in OSV");
}

export async function resolveForStep(vulnId: string, fetchFn: typeof fetch): Promise<ResolvedAdvisory> {
	const resolved = await resolveAdvisory(vulnId, fetchFn);
	if (isTransientLookupError(resolved.lookupError)) {
		throw new TransientLookupError(resolved.lookupError ?? "lookup failed");
	}
	return resolved;
}

// The advisory text the LLM may read: summary and details of the queried
// record, or of the first record that has text. Untrusted.
export function advisoryTextOf(resolved: ResolvedAdvisory): string {
	const all = resolved.primary ? [resolved.primary, ...resolved.records] : resolved.records;
	const record = all.find((r) => r.summary || r.details);
	if (!record) return "";
	return [record.summary ?? "", record.details ?? ""].filter((t) => t !== "").join("\n\n");
}

// ---- Step 7: check explanation ----

export interface ExplanationReview {
	status: ExplanationStatus;
	explanation: string | null; // null unless status is "ok"
	issues: string[];
}

// null text means the LLM call failed after its retries.
export function reviewExplanation(result: TriageResult, text: string | null): ExplanationReview {
	if (text === null) return { status: "failed", explanation: null, issues: [] };
	const check = checkExplanation(result, text);
	return check.ok
		? { status: "ok", explanation: text, issues: [] }
		: { status: "rejected", explanation: null, issues: check.reasons };
}

// ---- Step 8: finish ----

// Short, deterministic chat message for the finished run, e.g.
// "CVE-2022-24999: AFFECTED (qs 6.5.2)" or "CVE-...: UNKNOWN (lookup failed)".
export function finishMessage(result: TriageResult): string {
	const withdrawn = result.withdrawn ? ` [advisory withdrawn ${result.withdrawn}]` : "";
	let detail = "";
	if (result.overall === "AFFECTED") {
		const hits = result.findings.filter((f) => f.verdict === "AFFECTED");
		const shown = hits.slice(0, 3).map((f) => `${f.package.slice(0, 60)} ${f.installedVersion ?? "unpinned"}`);
		const more = hits.length > 3 ? ` and ${hits.length - 3} more` : "";
		detail = ` (${shown.join(", ")}${more})`;
	} else if (result.overall === "UNKNOWN") {
		if (result.lookupError?.startsWith("lookup failed")) detail = " (lookup failed)";
		else if (result.lookupError?.startsWith("no package data")) detail = " (no package data)";
		else {
			const first = result.findings.find((f) => f.verdict === "UNKNOWN");
			detail = first ? ` (${first.evidence.slice(0, 150)})` : "";
		}
	}
	return `${result.queryId}: ${result.overall}${detail}${withdrawn}`.slice(0, 300);
}

// ---- The whole run ----

// Runs every step in order. Returns the final run status.
// Step names are what the Cloudflare dashboard shows for each instance.
export async function runTriagePipeline(params: RunParams, step: StepRunner, deps: PipelineDeps): Promise<RunStatus> {
	const { runId, vulnId } = params;
	const { store } = deps;
	try {
		await step.do("mark running", null, () => store.setRunStatus(runId, "running"));

		let resolved: ResolvedAdvisory;
		try {
			resolved = await step.do("resolve advisory", RESOLVE_CONFIG, () => resolveForStep(vulnId, deps.fetchFn));
		} catch (error) {
			// All retries used up. Continue with an UNKNOWN verdict instead of crashing.
			deps.log(`OSV lookup for ${vulnId} failed after retries`, error);
			resolved = OSV_UNAVAILABLE;
		}

		// Only the components the advisory names, plus file coverage info (decision 16).
		const inventory = await step.do("load components", null, () =>
			store.getComponentsByNames(advisoryPackageKeys(resolved.records)),
		);

		// Pure and deterministic: the verdict comes only from here.
		const result = await step.do("triage", null, async () => triage(vulnId, resolved, inventory, deps.now()));

		await step.do("save verdict", null, () => store.saveVerdict(runId, result));

		let text: string | null = null;
		try {
			text = await step.do("explain", EXPLAIN_CONFIG, () =>
				explainResult(deps.ai, deps.model, result, advisoryTextOf(resolved)),
			);
		} catch (error) {
			// The verdict is already saved, so a failed explanation is not fatal.
			deps.log(`Explanation for run ${runId} failed after retries`, error);
		}

		await step.do("check explanation", null, async () => {
			const review = reviewExplanation(result, text);
			await store.saveExplanation(runId, review.status, review.explanation, review.issues);
			return review.status;
		});

		await step.do("finish", null, () => store.finishRun(runId, finishMessage(result)));
		return "complete";
	} catch (error) {
		// Anything unexpected: record a generic error (details stay in the logs).
		deps.log(`Triage run ${runId} failed`, error);
		await step.do("mark failed", null, () => store.setRunStatus(runId, "failed", GENERIC_RUN_ERROR));
		return "failed";
	}
}
