// Starts the lookups for one chat message. Pure code with no Cloudflare
// imports: the session store and the Workflow binding are passed in, so a
// test can use a fake Workflow binding that throws.

import { lookupReply } from "./chat";
import type { RunStatus } from "./types";

// Decision 22: the error stored when a Workflow instance cannot be started.
export const START_FAILED_ERROR = "could not start lookup";

// The session Durable Object methods this needs.
export interface LookupStore {
	addMessage(role: "user" | "assistant", content: string): Promise<void>;
	createRun(runId: string, vulnId: string): Promise<void>;
	setRunStatus(runId: string, status: RunStatus, error?: string | null): Promise<void>;
}

// The one method of the Workflow binding (env.TRIAGE_WORKFLOW) that we use.
export interface WorkflowStarter {
	create(options: { id: string; params: { sessionId: string; runId: string; vulnId: string } }): Promise<unknown>;
}

export interface StartedLookups {
	reply: string;
	runs: { runId: string; vulnId: string }[];
}

export async function startLookups(
	store: LookupStore,
	workflow: WorkflowStarter,
	sessionId: string,
	vulnIds: string[],
	newRunId: () => string = () => crypto.randomUUID(),
	log: (message: string, error: unknown) => void = (message, error) => console.error(message, error),
): Promise<StartedLookups> {
	// Store the reply before creating the runs, so its timestamp comes first and
	// a reloaded page shows "Checking ..." above the result cards.
	const reply = lookupReply(vulnIds);
	await store.addMessage("assistant", reply);

	const runs: StartedLookups["runs"] = [];
	for (const vulnId of vulnIds) {
		const runId = newRunId();
		// Record the run first, so it exists when the Workflow starts reporting.
		await store.createRun(runId, vulnId);
		try {
			// The run ID doubles as the Workflow instance ID.
			await workflow.create({ id: runId, params: { sessionId, runId, vulnId } });
		} catch (error) {
			// Decision 22: fail this run right away. Details stay in the logs.
			log("Could not start triage workflow:", error);
			await store.setRunStatus(runId, "failed", START_FAILED_ERROR);
		}
		runs.push({ runId, vulnId });
	}
	return { reply, runs };
}
