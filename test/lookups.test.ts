import { describe, expect, it } from "vitest";
import { START_FAILED_ERROR, startLookups, type LookupStore } from "../src/core/lookups";

// A fake session store that records every call.
function fakeStore() {
	const calls: string[] = [];
	const store: LookupStore = {
		addMessage: async (role, content) => void calls.push(`message ${role}: ${content}`),
		createRun: async (runId, vulnId) => void calls.push(`create ${runId} ${vulnId}`),
		setRunStatus: async (runId, status, error) => void calls.push(`status ${runId} ${status} ${error}`),
	};
	return { store, calls };
}

const SESSION = "6f1c2c1e-1111-4222-8333-444455556666";

describe("startLookups", () => {
	it("starts one Workflow instance per ID", async () => {
		const { store, calls } = fakeStore();
		const started: string[] = [];
		const ids = ["run-1", "run-2"];
		const out = await startLookups(
			store,
			{ create: async ({ id }) => void started.push(id) },
			SESSION,
			["CVE-2022-24999", "CVE-2024-22195"],
			() => ids.shift()!,
		);
		expect(out.reply).toBe("Checking CVE-2022-24999 and CVE-2024-22195 against your inventory...");
		expect(out.runs).toEqual([
			{ runId: "run-1", vulnId: "CVE-2022-24999" },
			{ runId: "run-2", vulnId: "CVE-2024-22195" },
		]);
		expect(started).toEqual(["run-1", "run-2"]);
		expect(calls.filter((c) => c.startsWith("status"))).toEqual([]);
	});

	it("marks the run failed with 'could not start lookup' when create() throws (decision 22)", async () => {
		const { store, calls } = fakeStore();
		const logged: unknown[] = [];
		const throwing = {
			create: async () => {
				throw new Error("workflow binding unavailable: secret internal detail");
			},
		};
		const out = await startLookups(store, throwing, SESSION, ["CVE-2022-24999"], () => "run-1", (_m, e) => logged.push(e));
		expect(out.runs).toEqual([{ runId: "run-1", vulnId: "CVE-2022-24999" }]);
		expect(calls).toEqual([
			"message assistant: Checking CVE-2022-24999 against your inventory...",
			"create run-1 CVE-2022-24999",
			`status run-1 failed ${START_FAILED_ERROR}`,
		]);
		expect(START_FAILED_ERROR).toBe("could not start lookup");
		// The internal error goes to the logs, not to the stored run.
		expect(logged).toHaveLength(1);
	});
});
