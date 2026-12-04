import { describe, expect, it } from "vitest";
import { buildChatContext, extractVulnIds, lookupReply } from "../src/core/chat";
import type { RunView } from "../src/core/types";
import { AFFECTED_RESULT } from "./helpers";

describe("extractVulnIds", () => {
	it("finds CVE, GHSA and PYSEC IDs", () => {
		expect(extractVulnIds("Am I affected by CVE-2022-24999?")).toEqual(["CVE-2022-24999"]);
		expect(extractVulnIds("check GHSA-hrpp-h998-j3pp and PYSEC-2021-66")).toEqual([
			"GHSA-hrpp-h998-j3pp",
			"PYSEC-2021-66",
		]);
	});

	it("normalizes case and removes duplicates", () => {
		expect(extractVulnIds("ghsa-HRPP-h998-j3pp, GHSA-hrpp-h998-j3pp, cve-2022-24999 CVE-2022-24999")).toEqual([
			"GHSA-hrpp-h998-j3pp",
			"CVE-2022-24999",
		]);
	});

	it("keeps at most 3 IDs", () => {
		const ids = extractVulnIds("CVE-2021-0001 CVE-2021-0002 CVE-2021-0003 CVE-2021-0004");
		expect(ids).toEqual(["CVE-2021-0001", "CVE-2021-0002", "CVE-2021-0003"]);
	});

	it("ignores look-alikes and path tricks", () => {
		expect(extractVulnIds("CVE-../../x")).toEqual([]);
		expect(extractVulnIds("CVE-2022-24999999999")).toEqual([]);
		expect(extractVulnIds("GHSA-0000-0000-0000")).toEqual([]); // 0 is not in the GHSA alphabet
		expect(extractVulnIds("what is a CVE?")).toEqual([]);
	});
});

describe("lookupReply", () => {
	it("lists one, two or three IDs", () => {
		expect(lookupReply(["A"])).toBe("Checking A against your inventory...");
		expect(lookupReply(["A", "B"])).toBe("Checking A and B against your inventory...");
		expect(lookupReply(["A", "B", "C"])).toBe("Checking A, B and C against your inventory...");
	});
});

describe("buildChatContext", () => {
	const run: RunView = {
		runId: "r",
		vulnId: "CVE-2022-24999",
		status: "complete",
		result: AFFECTED_RESULT,
		explanation: null,
		explanationStatus: "ok",
		explanationIssues: [],
		error: null,
		createdAt: "2026-12-03T00:00:00.000Z",
	};

	it("lists inventory files and verdict lines without advisory text", () => {
		const text = buildChatContext(
			{
				files: [
					{
						filename: "package-lock.json",
						format: "package-lock",
						complete: true,
						componentCount: 120,
						warnings: [],
						uploadedAt: "2026-12-03T00:00:00.000Z",
					},
				],
				componentCount: 120,
				ecosystems: ["npm"],
			},
			[run, { ...run, vulnId: "CVE-2024-1", result: null, status: "running" }],
		);
		expect(text).toContain("package-lock.json (package-lock, complete, 120 components)");
		expect(text).toContain("CVE-2022-24999: AFFECTED; affected: qs 6.5.2 (fixed in 6.5.3, 6.10.3)");
		expect(text).toContain("CVE-2024-1: no verdict yet (status running)");
		expect(text).not.toContain(AFFECTED_RESULT.summary);
	});

	it("says when no inventory is uploaded", () => {
		expect(buildChatContext({ files: [], componentCount: 0, ecosystems: [] }, [])).toContain("Inventory: none uploaded.");
	});
});
