import { describe, expect, it } from "vitest";
import { advisoryPackageKeys, evaluateRange, NOT_CHECKED_GAP, rangeLabel, triage } from "../src/core/match";
import {
	VERSION_ONLY_NOTE,
	type Component,
	type Inventory,
	type InventoryFile,
	type OsvRecord,
	type ResolvedAdvisory,
} from "../src/core/types";

// All OSV records in this file are SYNTHETIC fixtures written for the tests.
// They are shaped like real OSV data but are not copies of real advisories.

const NOW = new Date("2026-12-03T00:00:00Z");

function file(filename: string, format: InventoryFile["format"]): InventoryFile {
	return {
		filename,
		format,
		complete: format === "package-lock",
		componentCount: 0,
		warnings: [],
		uploadedAt: NOW.toISOString(),
	};
}

function npm(name: string, version: string | null, source = `package-lock.json: node_modules/${name}`): Component {
	return { ecosystem: "npm", name, version, source };
}

function pypi(name: string, version: string | null): Component {
	return { ecosystem: "PyPI", name, version, source: `requirements.txt: ${name}` };
}

const LOCK = file("package-lock.json", "package-lock");
const REQS = file("requirements.txt", "requirements");

function resolvedOf(...records: OsvRecord[]): ResolvedAdvisory {
	return { primary: records[0] ?? null, records, lookupError: null };
}

// Synthetic advisory shaped like the qs advisory: backport branches, one range per affected entry.
const QS: OsvRecord = {
	id: "GHSA-test-qs00-0001",
	aliases: ["CVE-2099-0001"],
	summary: "Synthetic: prototype pollution in qs",
	severity: [{ type: "CVSS_V3", score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H" }],
	database_specific: { severity: "HIGH" },
	references: [{ type: "WEB", url: "https://example.com/qs" }, { type: "WEB", url: "javascript:alert(1)" }],
	affected: [
		{ package: { ecosystem: "npm", name: "qs" }, ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }, { fixed: "6.2.4" }] }] },
		{ package: { ecosystem: "npm", name: "qs" }, ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "6.5.0" }, { fixed: "6.5.3" }] }] },
		{ package: { ecosystem: "npm", name: "qs" }, ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "6.9.0" }, { fixed: "6.9.7" }] }] },
	],
};

describe("rangeLabel", () => {
	it("renders ranges in a readable form", () => {
		expect(rangeLabel([{ introduced: "6.5.0" }, { fixed: "6.5.3" }])).toBe(">=6.5.0 <6.5.3");
		expect(rangeLabel([{ introduced: "1.0" }, { last_affected: "1.4.2" }])).toBe(">=1.0 <=1.4.2");
		expect(rangeLabel([{ introduced: "0" }])).toBe(">=0");
		expect(rangeLabel([{ introduced: "1.0.0" }, { fixed: "1.2.0" }, { introduced: "2.0.0" }, { fixed: "2.1.0" }])).toBe(
			">=1.0.0 <1.2.0 or >=2.0.0 <2.1.0",
		);
	});
});

describe("evaluateRange", () => {
	const range = (events: object[], type = "ECOSYSTEM") => ({ type, events });

	it("treats introduced as inclusive and fixed as exclusive", () => {
		const r = range([{ introduced: "6.5.0" }, { fixed: "6.5.3" }]);
		expect(evaluateRange("npm", "6.4.9", r).status).toBe("not_affected");
		expect(evaluateRange("npm", "6.5.0", r).status).toBe("affected");
		expect(evaluateRange("npm", "6.5.2", r)).toEqual({ status: "affected", label: ">=6.5.0 <6.5.3", fixedIn: "6.5.3" });
		expect(evaluateRange("npm", "6.5.3", r).status).toBe("not_affected");
	});

	it("treats introduced 0 as the lowest version", () => {
		const r = range([{ introduced: "0" }, { fixed: "6.2.4" }]);
		expect(evaluateRange("npm", "0.0.1", r).status).toBe("affected");
		expect(evaluateRange("npm", "6.2.4", r).status).toBe("not_affected");
		expect(evaluateRange("PyPI", "0.1", r).status).toBe("affected");
	});

	it("treats last_affected as inclusive (decision 10)", () => {
		const r = range([{ introduced: "1.0" }, { last_affected: "1.4.2" }]);
		expect(evaluateRange("PyPI", "1.4.2", r).status).toBe("affected");
		expect(evaluateRange("PyPI", "1.4.3", r).status).toBe("not_affected");
		expect(evaluateRange("PyPI", "1.4.2", r).label).toBe(">=1.0 <=1.4.2");
	});

	it("ignores limit events (decision 11)", () => {
		const r = range([{ introduced: "1.0.0" }, { limit: "1.1.0" }]);
		// Open-ended range: affected, and no fix is listed.
		expect(evaluateRange("npm", "5.0.0", r)).toEqual({ status: "affected", label: ">=1.0.0", fixedIn: null });
	});

	it("sorts events before walking them", () => {
		const r = range([{ fixed: "2.1.0" }, { introduced: "2.0.0" }, { fixed: "1.2.0" }, { introduced: "1.0.0" }]);
		expect(evaluateRange("npm", "1.5.0", r).status).toBe("not_affected");
		expect(evaluateRange("npm", "2.0.5", r).status).toBe("affected");
		expect(evaluateRange("npm", "1.1.0", r).label).toBe(">=1.0.0 <1.2.0 or >=2.0.0 <2.1.0");
	});

	it("handles npm prereleases", () => {
		const r = range([{ introduced: "0" }, { fixed: "1.0.0" }]);
		expect(evaluateRange("npm", "1.0.0-beta.1", r).status).toBe("affected");
	});

	it("uses PEP 440 for PyPI ECOSYSTEM ranges", () => {
		const r = range([{ introduced: "1.9" }, { fixed: "1.10" }]);
		expect(evaluateRange("PyPI", "1.9.5", r).status).toBe("affected");
		expect(evaluateRange("PyPI", "1.10.0", r).status).toBe("not_affected");
		expect(evaluateRange("PyPI", "1.10rc1", r).status).toBe("affected");
	});

	it("returns unknown for GIT and unsupported range types", () => {
		const git = evaluateRange("npm", "1.0.0", range([{ introduced: "abc123" }, { fixed: "def456" }], "GIT"));
		expect(git.status).toBe("unknown");
		expect(git.status === "unknown" && git.reason).toBe("GIT range not evaluable against package versions");
		const other = evaluateRange("npm", "1.0.0", range([{ introduced: "1.0.0" }], "WEIRD"));
		expect(other.status === "unknown" && other.reason).toBe("unsupported range type WEIRD");
	});

	it("returns unknown, never not_affected, when a version does not parse", () => {
		const r = range([{ introduced: "1.0.0" }, { fixed: "2.0.0" }]);
		const bad = evaluateRange("npm", "1.5", r);
		expect(bad.status === "unknown" && bad.reason).toBe("could not parse installed version 1.5");
		const badRange = evaluateRange("npm", "1.5.0", range([{ introduced: "1.0.0" }, { fixed: "2.0.0rc1" }]));
		expect(badRange.status === "unknown" && badRange.reason).toBe("could not parse range version 2.0.0rc1");
		const unsupported = evaluateRange("Go", "1.5.0", r);
		expect(unsupported.status).toBe("unknown");
	});

	it("SEMVER ranges use semver even for other ecosystems", () => {
		const r = range([{ introduced: "1.0.0" }, { fixed: "2.0.0" }], "SEMVER");
		expect(evaluateRange("PyPI", "1.5.0", r).status).toBe("affected");
		expect(evaluateRange("PyPI", "1.5", r).status).toBe("unknown");
	});
});

describe("triage", () => {
	it("checks every backport range and reports each installed copy separately", () => {
		const inventory: Inventory = {
			files: [LOCK],
			components: [
				npm("qs", "6.5.2", "package-lock.json: node_modules/express/node_modules/qs"),
				npm("qs", "6.5.3"),
				npm("qs", "6.9.7", "package-lock.json: node_modules/body-parser/node_modules/qs"),
				npm("qs", "6.1.0", "package-lock.json: node_modules/old/node_modules/qs"),
			],
		};
		const result = triage("GHSA-test-qs00-0001", resolvedOf(QS), inventory, NOW);
		expect(result.findings.map((f) => [f.installedVersion, f.verdict])).toEqual([
			["6.5.2", "AFFECTED"],
			["6.5.3", "NOT_AFFECTED"],
			["6.9.7", "NOT_AFFECTED"],
			["6.1.0", "AFFECTED"],
		]);
		expect(result.findings[0].evidence).toBe("6.5.2 is inside affected range >=6.5.0 <6.5.3 (GHSA-test-qs00-0001)");
		expect(result.findings[0].source).toBe("package-lock.json: node_modules/express/node_modules/qs");
		expect(result.findings[1].evidence).toContain("6.5.3 is outside all 3 affected ranges");
		expect(result.findings[0].fixedVersions).toEqual(["6.2.4", "6.5.3", "6.9.7"]);
		expect(result.overall).toBe("AFFECTED");
		expect(result.note).toBe(VERSION_ONLY_NOTE);
		expect(result.completedAt).toBe(NOW.toISOString());
	});

	it("fills metadata from the advisory", () => {
		const result = triage("CVE-2099-0001", resolvedOf(QS), { files: [LOCK], components: [] }, NOW);
		expect(result.recordsUsed).toEqual(["GHSA-test-qs00-0001"]);
		expect(result.aliases).toEqual([]); // CVE-2099-0001 is the query itself
		expect(result.summary).toBe("Synthetic: prototype pollution in qs");
		expect(result.severity).toEqual([
			"CVSS_V3: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
			"Database rating: HIGH",
		]);
		expect(result.references).toEqual(["https://example.com/qs"]); // non-http URL dropped
		expect(result.withdrawn).toBeNull();
		expect(result.lookupError).toBeNull();
	});

	it("NOT_PRESENT only for a complete lockfile; UNKNOWN for requirements.txt", () => {
		const lockOnly = triage("X", resolvedOf(QS), { files: [LOCK], components: [npm("express", "4.0.0")] }, NOW);
		expect(lockOnly.findings[0].verdict).toBe("NOT_PRESENT");
		expect(lockOnly.findings[0].evidence).toBe("qs not found in package-lock.json");
		expect(lockOnly.overall).toBe("NOT_PRESENT");

		const pyAdvisory: OsvRecord = {
			id: "PYSEC-test-1",
			affected: [{ package: { ecosystem: "PyPI", name: "Django" }, ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }, { fixed: "4.2.1" }] }] }],
		};
		const reqs = triage("X", resolvedOf(pyAdvisory), { files: [REQS], components: [pypi("flask", "2.0")] }, NOW);
		expect(reqs.findings[0].verdict).toBe("UNKNOWN");
		expect(reqs.findings[0].evidence).toBe("Django not found in requirements.txt; file may not list indirect dependencies");
		expect(reqs.coverageGaps).toContain("requirements.txt may not list indirect (transitive) dependencies.");
	});

	it("matches PyPI names after normalization", () => {
		const advisory: OsvRecord = {
			id: "PYSEC-test-2",
			affected: [{ package: { ecosystem: "PyPI", name: "Zope.Interface" }, versions: ["5.0", "5.1"] }],
		};
		const result = triage("X", resolvedOf(advisory), { files: [REQS], components: [pypi("zope-interface", "5.1.0")] }, NOW);
		expect(result.findings[0].verdict).toBe("AFFECTED");
		expect(result.findings[0].evidence).toBe("5.1.0 is listed as an affected version in PYSEC-test-2");
	});

	describe("versions list without ranges (decision 13)", () => {
		const versionsOnly: OsvRecord = {
			id: "PYSEC-test-13",
			affected: [{ package: { ecosystem: "PyPI", name: "demo" }, versions: ["1.0", "1.1"] }],
		};

		it("is UNKNOWN when the installed version is not listed and there is no range", () => {
			const result = triage("X", resolvedOf(versionsOnly), { files: [REQS], components: [pypi("demo", "1.2")] }, NOW);
			expect(result.findings[0].verdict).toBe("UNKNOWN");
			expect(result.findings[0].evidence).toBe(
				"1.2 is not in the affected versions listed by PYSEC-test-13, but the advisory enumerates affected versions without ranges; later releases may also be affected",
			);
		});

		it("is still AFFECTED when the installed version is listed", () => {
			const result = triage("X", resolvedOf(versionsOnly), { files: [REQS], components: [pypi("demo", "1.1")] }, NOW);
			expect(result.findings[0].verdict).toBe("AFFECTED");
		});

		it("is UNKNOWN when the only range next to the list is a GIT range", () => {
			const advisory: OsvRecord = {
				id: "PYSEC-test-13b",
				affected: [
					{
						package: { ecosystem: "PyPI", name: "demo" },
						ranges: [{ type: "GIT", events: [{ introduced: "0" }, { fixed: "abc123" }] }],
						versions: ["1.0"],
					},
				],
			};
			const result = triage("X", resolvedOf(advisory), { files: [REQS], components: [pypi("demo", "2.0")] }, NOW);
			expect(result.findings[0].verdict).toBe("UNKNOWN");
		});

		it("is NOT_AFFECTED when a version range backs the list", () => {
			const advisory: OsvRecord = {
				id: "PYSEC-test-13c",
				affected: [
					{
						package: { ecosystem: "PyPI", name: "demo" },
						ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }, { fixed: "1.2" }] }],
						versions: ["1.0", "1.1"],
					},
				],
			};
			const result = triage("X", resolvedOf(advisory), { files: [REQS], components: [pypi("demo", "1.2")] }, NOW);
			expect(result.findings[0].verdict).toBe("NOT_AFFECTED");
		});
	});

	it("adds a coverage gap for aliases that failed to load (decision 17)", () => {
		const resolved: ResolvedAdvisory = { ...resolvedOf(QS), aliasErrors: ["PYSEC-2099-1"] };
		const result = triage("X", resolved, { files: [LOCK], components: [npm("qs", "6.5.2")] }, NOW);
		expect(result.coverageGaps).toContain(
			"Could not fetch alias records PYSEC-2099-1; their package data was not checked.",
		);
	});

	it("is UNKNOWN when the ecosystem has no uploaded file", () => {
		const result = triage("X", resolvedOf(QS), { files: [REQS], components: [] }, NOW);
		expect(result.findings[0].verdict).toBe("UNKNOWN");
		expect(result.findings[0].evidence).toBe("ecosystem npm not covered by inventory (no npm file uploaded)");
	});

	it("is UNKNOWN when the version is not pinned", () => {
		const result = triage("X", resolvedOf(QS), { files: [LOCK], components: [npm("qs", null)] }, NOW);
		expect(result.findings[0].verdict).toBe("UNKNOWN");
		expect(result.findings[0].evidence).toBe("version not pinned in package-lock.json: node_modules/qs");
		expect(result.coverageGaps).toContain("1 installed copy has no pinned version and could not be checked.");
	});

	it("is UNKNOWN when the installed version does not parse", () => {
		const result = triage("X", resolvedOf(QS), { files: [LOCK], components: [npm("qs", "6.5")] }, NOW);
		expect(result.findings[0].verdict).toBe("UNKNOWN");
		expect(result.findings[0].evidence).toBe("could not parse installed version 6.5");
	});

	it("is UNKNOWN for unsupported ecosystems", () => {
		const advisory: OsvRecord = {
			id: "GO-test-1",
			affected: [{ package: { ecosystem: "Go", name: "golang.org/x/net" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "0.7.0" }] }] }],
		};
		const result = triage("X", resolvedOf(advisory), { files: [LOCK], components: [] }, NOW);
		expect(result.findings).toHaveLength(1);
		expect(result.findings[0].verdict).toBe("UNKNOWN");
		expect(result.findings[0].evidence).toContain("ecosystem Go not covered by inventory");
		expect(result.findings[0].fixedVersions).toEqual(["0.7.0"]);
		expect(result.coverageGaps).toContain("Ecosystems not checked (not supported by this app): Go.");
	});

	it("is UNKNOWN when the package has only GIT ranges", () => {
		const advisory: OsvRecord = {
			id: "TEST-git-1",
			affected: [{ package: { ecosystem: "npm", name: "qs" }, ranges: [{ type: "GIT", events: [{ introduced: "0" }, { fixed: "abc123" }] }] }],
		};
		const result = triage("X", resolvedOf(advisory), { files: [LOCK], components: [npm("qs", "6.5.2")] }, NOW);
		expect(result.findings[0].verdict).toBe("UNKNOWN");
		expect(result.findings[0].evidence).toBe("GIT range not evaluable against package versions");
		expect(result.findings[0].fixedVersions).toEqual([]); // commit hashes are not versions
	});

	it("skips GIT ranges when version ranges exist, and says so", () => {
		const advisory: OsvRecord = {
			id: "TEST-git-2",
			affected: [
				{
					package: { ecosystem: "npm", name: "qs" },
					ranges: [
						{ type: "GIT", events: [{ introduced: "0" }, { fixed: "abc123" }] },
						{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "6.0.0" }] },
					],
				},
			],
		};
		const result = triage("X", resolvedOf(advisory), { files: [LOCK], components: [npm("qs", "6.5.2")] }, NOW);
		expect(result.findings[0].verdict).toBe("NOT_AFFECTED");
		expect(result.coverageGaps).toContain("GIT commit ranges were not evaluated; only package version ranges were used.");
	});

	it("is UNKNOWN when an entry has no ranges or versions", () => {
		const advisory: OsvRecord = { id: "TEST-empty", affected: [{ package: { ecosystem: "npm", name: "qs" } }] };
		const result = triage("X", resolvedOf(advisory), { files: [LOCK], components: [npm("qs", "6.5.2")] }, NOW);
		expect(result.findings[0].verdict).toBe("UNKNOWN");
		expect(result.findings[0].evidence).toBe("advisory lists no ranges or versions");
	});

	it("passes a lookup error through as UNKNOWN", () => {
		const resolved: ResolvedAdvisory = { primary: null, records: [], lookupError: "lookup failed: OSV returned HTTP 503" };
		const result = triage("CVE-2099-0002", resolved, { files: [LOCK], components: [npm("qs", "6.5.2")] }, NOW);
		expect(result.overall).toBe("UNKNOWN");
		expect(result.findings).toEqual([]);
		expect(result.lookupError).toBe("lookup failed: OSV returned HTTP 503");
		expect(result.coverageGaps[0]).toBe("lookup failed: OSV returned HTTP 503");
	});

	it("reports a record with no package data (CVE pointing only at a git repo)", () => {
		// Synthetic: like a CVE record that lists only GIT commits and no package.
		const cve: OsvRecord = {
			id: "CVE-2099-0003",
			aliases: ["GHSA-test-xxxx-0003"],
			affected: [{ ranges: [{ type: "GIT", events: [{ introduced: "0" }, { fixed: "abc" }] }] }],
		};
		const resolved: ResolvedAdvisory = { primary: cve, records: [], lookupError: "no package data: CVE-2099-0003 lists no packages" };
		const result = triage("CVE-2099-0003", resolved, { files: [LOCK], components: [] }, NOW);
		expect(result.overall).toBe("UNKNOWN");
		expect(result.aliases).toEqual(["GHSA-test-xxxx-0003"]);
		expect(result.coverageGaps).toContain("no package data: CVE-2099-0003 lists no packages");
		expect(result.coverageGaps).toContain(
			"Some advisory entries name only a source repository, not a package; those were not checked.",
		);
	});

	it("still computes verdicts for a withdrawn advisory (decision 8)", () => {
		const withdrawn: OsvRecord = { ...QS, withdrawn: "2026-01-02T00:00:00Z" };
		const result = triage("X", resolvedOf(withdrawn), { files: [LOCK], components: [npm("qs", "6.5.2")] }, NOW);
		expect(result.withdrawn).toBe("2026-01-02T00:00:00Z");
		expect(result.overall).toBe("AFFECTED");
	});

	it("orders the overall verdict AFFECTED > UNKNOWN > NOT_AFFECTED > NOT_PRESENT", () => {
		const two = (a: string, b: string): OsvRecord => ({
			id: "TEST-two",
			affected: [
				{ package: { ecosystem: "npm", name: a }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "2.0.0" }] }] },
				{ package: { ecosystem: "npm", name: b }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "2.0.0" }] }] },
			],
		});
		const inv = (components: Component[]): Inventory => ({ files: [LOCK], components });
		// UNKNOWN beats NOT_AFFECTED
		expect(triage("X", resolvedOf(two("a", "b")), inv([npm("a", "3.0.0"), npm("b", null)]), NOW).overall).toBe("UNKNOWN");
		// NOT_AFFECTED beats NOT_PRESENT
		expect(triage("X", resolvedOf(two("a", "b")), inv([npm("a", "3.0.0")]), NOW).overall).toBe("NOT_AFFECTED");
		// AFFECTED beats UNKNOWN
		expect(triage("X", resolvedOf(two("a", "b")), inv([npm("a", "1.0.0"), npm("b", null)]), NOW).overall).toBe("AFFECTED");
	});

	it("is UNKNOWN when the advisory lists no packages", () => {
		const result = triage("X", resolvedOf({ id: "TEST-none" }), { files: [LOCK], components: [] }, NOW);
		expect(result.overall).toBe("UNKNOWN");
		expect(result.coverageGaps).toContain("Advisory lists no affected packages.");
	});

	it("merges the same package across two records (decision 1)", () => {
		const a: OsvRecord = {
			id: "GHSA-test-aaaa-0001",
			aliases: ["CVE-2099-0004", "PYSEC-test-b"],
			affected: [{ package: { ecosystem: "PyPI", name: "requests" }, ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }, { fixed: "2.0" }] }] }],
		};
		const b: OsvRecord = {
			id: "PYSEC-test-b",
			aliases: ["CVE-2099-0004", "OTHER-1"],
			affected: [{ package: { ecosystem: "PyPI", name: "Requests" }, ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "2.5" }, { last_affected: "2.6" }] }] }],
		};
		const cve: OsvRecord = { id: "CVE-2099-0004", aliases: ["GHSA-test-aaaa-0001", "PYSEC-test-b"] };
		const resolved: ResolvedAdvisory = { primary: cve, records: [a, b], lookupError: null };
		const result = triage("CVE-2099-0004", resolved, { files: [REQS], components: [pypi("requests", "2.6")] }, NOW);
		expect(result.findings).toHaveLength(1);
		expect(result.findings[0].verdict).toBe("AFFECTED");
		expect(result.findings[0].evidence).toBe("2.6 is inside affected range >=2.5 <=2.6 (PYSEC-test-b)");
		expect(result.findings[0].fixedVersions).toEqual(["2.0"]);
		// The queried CVE record is listed too: it was used to find the aliases.
		expect(result.recordsUsed).toEqual(["CVE-2099-0004", "GHSA-test-aaaa-0001", "PYSEC-test-b"]);
		expect(result.aliases).toEqual(["OTHER-1"]);
	});

	it("always includes the fixed coverage gap and the version-only note", () => {
		const cases = [
			triage("X", resolvedOf(QS), { files: [], components: [] }, NOW),
			triage("X", { primary: null, records: [], lookupError: "lookup failed: timeout" }, { files: [], components: [] }, NOW),
			triage("X", resolvedOf(QS), { files: [LOCK], components: [npm("qs", "6.5.2")] }, NOW),
		];
		for (const result of cases) {
			expect(result.coverageGaps).toContain(NOT_CHECKED_GAP);
			expect(result.note).toBe(VERSION_ONLY_NOTE);
		}
		expect(cases[0].coverageGaps).toContain("No inventory uploaded, so no installed versions were checked.");
	});

	it("truncates a long summary", () => {
		const long: OsvRecord = { ...QS, summary: "x".repeat(1000) };
		const result = triage("X", resolvedOf(long), { files: [], components: [] }, NOW);
		expect(result.summary).toHaveLength(303);
	});
});

describe("advisoryPackageKeys", () => {
	it("lists each supported package once, normalized, and skips other ecosystems", () => {
		const record: OsvRecord = {
			id: "GHSA-test-keys-0001",
			affected: [
				{ package: { ecosystem: "npm", name: "qs" } },
				{ package: { ecosystem: "npm", name: "QS" } },
				{ package: { ecosystem: "PyPI", name: "Zope.Interface" } },
				{ package: { ecosystem: "Go", name: "example.com/x" } },
				{ ranges: [{ type: "GIT", events: [{ introduced: "0" }] }] },
			],
		};
		expect(advisoryPackageKeys([record])).toEqual([
			{ ecosystem: "npm", name: "qs" },
			{ ecosystem: "PyPI", name: "zope-interface" },
		]);
	});
});

describe("recommendedUpgrade (decision 20)", () => {
	it("picks the fix of the backport branch the copy is in: qs 6.5.2 -> 6.5.3", () => {
		const result = triage("X", resolvedOf(QS), { files: [LOCK], components: [npm("qs", "6.5.2")] }, NOW);
		expect(result.findings[0].verdict).toBe("AFFECTED");
		expect(result.findings[0].recommendedUpgrade).toBe("6.5.3");
		// Not the lowest fix (6.2.4) and not the highest (6.9.7): the one for this branch.
		expect(result.findings[0].fixedVersions).toEqual(["6.2.4", "6.5.3", "6.9.7"]);
	});

	it("uses the fix of an introduced \"0\" range", () => {
		const result = triage("X", resolvedOf(QS), { files: [LOCK], components: [npm("qs", "6.1.0")] }, NOW);
		expect(result.findings[0].recommendedUpgrade).toBe("6.2.4");
	});

	it("is null when the matching range has no fix (last_affected)", () => {
		const advisory: OsvRecord = {
			id: "GHSA-test-nofx-0001",
			affected: [
				{ package: { ecosystem: "npm", name: "demo" }, ranges: [{ type: "SEMVER", events: [{ introduced: "1.0.0" }, { last_affected: "1.4.0" }] }] },
			],
		};
		const result = triage("X", resolvedOf(advisory), { files: [LOCK], components: [npm("demo", "1.2.0")] }, NOW);
		expect(result.findings[0].verdict).toBe("AFFECTED");
		expect(result.findings[0].recommendedUpgrade).toBeNull();
	});

	it("is null for copies that are not AFFECTED", () => {
		const result = triage("X", resolvedOf(QS), { files: [LOCK], components: [npm("qs", "6.5.3")] }, NOW);
		expect(result.findings[0].verdict).toBe("NOT_AFFECTED");
		expect(result.findings[0].recommendedUpgrade).toBeNull();
	});
});
