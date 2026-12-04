// Shared test data: small TriageResult objects built by hand.

import { VERSION_ONLY_NOTE, type Finding, type TriageResult, type Verdict } from "../src/core/types";

export function finding(over: Partial<Finding> = {}): Finding {
	return {
		verdict: "AFFECTED",
		ecosystem: "npm",
		package: "qs",
		installedVersion: "6.5.2",
		source: "package-lock.json: node_modules/qs",
		evidence: "6.5.2 is in range >=6.5.0 <6.5.3",
		fixedVersions: ["6.2.4", "6.5.3", "6.10.3"],
		recommendedUpgrade: "6.5.3",
		...over,
	};
}

export function result(overall: Verdict, findings: Finding[], over: Partial<TriageResult> = {}): TriageResult {
	return {
		queryId: "CVE-2022-24999",
		recordsUsed: ["CVE-2022-24999", "GHSA-hrpp-h998-j3pp"],
		aliases: [],
		summary: "qs vulnerable to Prototype Pollution",
		severity: [],
		withdrawn: null,
		overall,
		findings,
		coverageGaps: ["Vendored code was not checked."],
		references: ["https://github.com/ljharb/qs/pull/428", "https://nvd.nist.gov/vuln/detail/CVE-2022-24999"],
		lookupError: null,
		note: VERSION_ONLY_NOTE,
		completedAt: "2026-12-03T00:00:00.000Z",
		...over,
	};
}

export const AFFECTED_RESULT = result("AFFECTED", [finding()]);
export const NOT_AFFECTED_RESULT = result("NOT_AFFECTED", [
	finding({ verdict: "NOT_AFFECTED", installedVersion: "6.11.0", evidence: "6.11.0 is outside all 9 ranges" }),
]);
export const NOT_PRESENT_RESULT = result("NOT_PRESENT", [
	finding({ verdict: "NOT_PRESENT", installedVersion: null, source: null, evidence: "qs not found in package-lock.json" }),
]);
export const UNKNOWN_LOOKUP_RESULT = result("UNKNOWN", [], {
	lookupError: "lookup failed: OSV unavailable after 3 retries",
	references: [],
});

export const GOOD_EXPLANATION =
	"CVE-2022-24999 is a prototype pollution bug in qs that can hang a Node process. " +
	"Your qs 6.5.2 is inside the affected range, so the verdict is AFFECTED. " +
	"Upgrade to 6.5.3 or 6.10.3. Vendored code was not checked.";
