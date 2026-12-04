// Tests for the OSV client. These never touch the network: every test passes a
// fake fetch function that serves canned records and records the URLs requested.

import { describe, expect, it } from "vitest";
import {
	MAX_BODY_CHARS,
	OSV_BASE,
	fetchOsvRecord,
	isValidVulnId,
	resolveAdvisory,
	trimRecord,
} from "../src/core/osv";

// ---- Fake fetch helpers ----

type Route = unknown | { status: number; body?: string } | Error;

// Builds a fake fetch. `routes` maps an OSV ID to a JSON record, an HTTP status,
// or an Error to throw. Unknown IDs get 404. `calls` collects requested URLs.
function fakeFetch(routes: Record<string, Route>) {
	const calls: string[] = [];
	const fn = (async (input: RequestInfo | URL) => {
		const url = String(input);
		calls.push(url);
		const id = decodeURIComponent(url.slice(OSV_BASE.length));
		const route = routes[id];
		if (route instanceof Error) throw route;
		if (route === undefined) {
			return new Response('{"code":5,"message":"Vulnerability not found"}', { status: 404 });
		}
		if (typeof route === "object" && route !== null && "status" in route) {
			const r = route as { status: number; body?: string };
			return new Response(r.body ?? "", { status: r.status });
		}
		return new Response(JSON.stringify(route), {
			status: 200,
			headers: { "content-type": "application/json" },
		});
	}) as typeof fetch;
	return { fn, calls };
}

// Models the real records (checked live on 2026-12-03, shortened).
const CVE_2022_24999 = {
	id: "CVE-2022-24999",
	details: "qs before 6.10.3 ... allows attackers to cause a Node process hang.",
	aliases: ["GHSA-hrpp-h998-j3pp"],
	related: ["ALSA-2023:0050"],
	modified: "2026-10-28T02:30:21Z",
	database_specific: { cna_assigner: "mitre" },
	// The CVE record only has GIT commit ranges and no package.
	affected: [
		{
			ranges: [
				{
					type: "GIT",
					repo: "https://github.com/ljharb/qs",
					events: [{ introduced: "0" }, { fixed: "4a1e3a6f4f0b0e0c" }],
				},
			],
		},
	],
	severity: [{ type: "CVSS_V3", score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H" }],
};

const GHSA_HRPP = {
	id: "GHSA-hrpp-h998-j3pp",
	summary: "qs vulnerable to Prototype Pollution",
	aliases: ["CVE-2022-24999"],
	affected: [
		{
			package: { name: "qs", ecosystem: "npm", purl: "pkg:npm/qs" },
			ranges: [{ type: "SEMVER", events: [{ introduced: "6.10.0" }, { fixed: "6.10.3" }] }],
		},
		{
			package: { name: "qs", ecosystem: "npm", purl: "pkg:npm/qs" },
			ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "6.2.4" }] }],
		},
	],
};

const PYSEC_RECORD = {
	id: "PYSEC-2021-19",
	aliases: ["CVE-2021-28957", "GHSA-jq4v-f5q6-mjqq"],
	affected: [
		{
			package: { name: "lxml", ecosystem: "PyPI" },
			ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }, { fixed: "4.6.3" }] }],
			versions: ["4.6.0", "4.6.1", "4.6.2"],
		},
	],
};

function timeoutError(): Error {
	const err = new Error("The operation was aborted due to timeout");
	err.name = "TimeoutError";
	return err;
}

// ---- isValidVulnId ----

describe("isValidVulnId", () => {
	it("accepts and normalizes allowed IDs", () => {
		expect(isValidVulnId("CVE-2022-24999")).toBe("CVE-2022-24999");
		expect(isValidVulnId("cve-2022-24999")).toBe("CVE-2022-24999");
		expect(isValidVulnId("CVE-2021-1234567")).toBe("CVE-2021-1234567");
		expect(isValidVulnId("GHSA-hrpp-h998-j3pp")).toBe("GHSA-hrpp-h998-j3pp");
		expect(isValidVulnId("ghsa-HRPP-h998-j3pp")).toBe("GHSA-hrpp-h998-j3pp");
		expect(isValidVulnId("PYSEC-2021-19")).toBe("PYSEC-2021-19");
		expect(isValidVulnId("pysec-2021-19")).toBe("PYSEC-2021-19");
	});

	it("trims surrounding spaces and tabs only", () => {
		expect(isValidVulnId(" CVE-2022-24999 ")).toBe("CVE-2022-24999");
		expect(isValidVulnId("\tCVE-2022-24999")).toBe("CVE-2022-24999");
	});

	const invalid = [
		"",
		"   ",
		"../etc",
		"..%2F",
		"%2e%2e",
		"CVE-2022-24999/../../x",
		"CVE-2022-24999/../x",
		"CVE-2022-24999?x",
		"CVE-2022-24999#x",
		"CVE-2022-24999\n",
		"CVE-2022-24999\r\nHost: evil.com",
		"CVE-2022- 24999",
		"CVE-22-1",
		"CVE-2022-123",
		"CVE-2022-12345678",
		"GHSA-0000-0000-0000", // 0 is not in the GHSA alphabet
		"GHSA-hrpp-h998", // too few groups
		"GHSA-hrpp-h998-j3pp-x",
		"PYSEC-2021-1234567",
		"https://evil.com",
		"//evil.com/CVE-2022-24999",
		"ALSA-2023:0050",
		"RHSA-2023:0050",
		"GO-2022-0001",
		"OSV-2020-111",
		"ＣVE-2022-24999", // fullwidth C lookalike
		"CVE‐2022‐24999", // unicode hyphens
		"CVE-2022-24999".padEnd(100, "9"),
	];

	it.each(invalid)("rejects %j", (id) => {
		expect(isValidVulnId(id)).toBeNull();
	});

	it("never calls fetch for invalid IDs", async () => {
		const { fn, calls } = fakeFetch({});
		for (const id of invalid) {
			await expect(fetchOsvRecord(id, fn)).rejects.toThrow("invalid vulnerability ID");
			await expect(resolveAdvisory(id, fn)).rejects.toThrow("invalid vulnerability ID");
		}
		expect(calls).toEqual([]);
	});
});

// ---- fetchOsvRecord ----

describe("fetchOsvRecord", () => {
	it("requests the normalized ID from api.osv.dev only", async () => {
		const { fn, calls } = fakeFetch({ "GHSA-hrpp-h998-j3pp": GHSA_HRPP });
		const record = await fetchOsvRecord(" ghsa-HRPP-h998-j3pp ", fn);
		expect(record?.id).toBe("GHSA-hrpp-h998-j3pp");
		expect(calls).toEqual(["https://api.osv.dev/v1/vulns/GHSA-hrpp-h998-j3pp"]);
	});

	it("sends a timeout signal, accept header, and does not follow redirects", async () => {
		let seen: RequestInit | undefined;
		const fn = (async (_url: RequestInfo | URL, init?: RequestInit) => {
			seen = init;
			return new Response(JSON.stringify(GHSA_HRPP));
		}) as typeof fetch;
		await fetchOsvRecord("GHSA-hrpp-h998-j3pp", fn);
		expect(seen?.signal).toBeInstanceOf(AbortSignal);
		expect(seen?.redirect).toBe("manual");
		expect(seen?.headers).toEqual({ accept: "application/json" });
	});

	// Decision 14: with redirect "manual" a redirect comes back as a 3xx response.
	// Every 3xx must be an error, so the client never follows it to another host.
	it.each([301, 302, 303, 307, 308])("treats HTTP %i (redirect) as an error", async (status) => {
		const fn = (async () =>
			new Response("", { status, headers: { location: "https://evil.example/" } })) as typeof fetch;
		await expect(fetchOsvRecord("CVE-2022-24999", fn)).rejects.toMatchObject({ kind: "http", status });
	});

	it("returns null on 404", async () => {
		const { fn } = fakeFetch({});
		expect(await fetchOsvRecord("CVE-2099-99999", fn)).toBeNull();
	});

	it("throws http on 500 and on a redirect", async () => {
		const { fn } = fakeFetch({
			"CVE-2022-24999": { status: 500, body: "internal secret details" },
			"CVE-2022-11111": { status: 302 },
		});
		await expect(fetchOsvRecord("CVE-2022-24999", fn)).rejects.toMatchObject({ kind: "http", status: 500 });
		await expect(fetchOsvRecord("CVE-2022-11111", fn)).rejects.toMatchObject({ kind: "http", status: 302 });
	});

	it("throws timeout and network errors", async () => {
		const abort = new Error("aborted");
		abort.name = "AbortError";
		const { fn } = fakeFetch({
			"CVE-2022-00001": timeoutError(),
			"CVE-2022-00002": abort,
			"CVE-2022-00003": new TypeError("fetch failed"),
		});
		await expect(fetchOsvRecord("CVE-2022-00001", fn)).rejects.toMatchObject({ kind: "timeout" });
		await expect(fetchOsvRecord("CVE-2022-00002", fn)).rejects.toMatchObject({ kind: "timeout" });
		await expect(fetchOsvRecord("CVE-2022-00003", fn)).rejects.toMatchObject({ kind: "network" });
	});

	it("throws invalid-response for bad JSON, non-objects, missing id, id mismatch, huge bodies", async () => {
		const { fn } = fakeFetch({
			"CVE-2022-00001": { status: 200, body: "not json{" },
			"CVE-2022-00002": [1, 2, 3],
			"CVE-2022-00003": { summary: "no id" },
			"CVE-2022-00004": { ...GHSA_HRPP }, // returns a different record
			"CVE-2022-00005": { status: 200, body: "x".repeat(MAX_BODY_CHARS + 1) },
			"CVE-2022-00006": "just a string",
		});
		for (const id of ["CVE-2022-00001", "CVE-2022-00002", "CVE-2022-00003", "CVE-2022-00004", "CVE-2022-00005", "CVE-2022-00006"]) {
			await expect(fetchOsvRecord(id, fn)).rejects.toMatchObject({ kind: "invalid-response" });
		}
	});
});

// ---- trimRecord ----

describe("trimRecord", () => {
	it("keeps known fields and drops unknown ones", () => {
		const record = trimRecord(CVE_2022_24999);
		expect(record).toEqual({
			id: "CVE-2022-24999",
			details: CVE_2022_24999.details,
			aliases: ["GHSA-hrpp-h998-j3pp"],
			related: ["ALSA-2023:0050"],
			affected: [
				{
					ranges: [{ type: "GIT", events: [{ introduced: "0" }, { fixed: "4a1e3a6f4f0b0e0c" }] }],
				},
			],
			severity: [{ type: "CVSS_V3", score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H" }],
		});
	});

	it("drops purl from packages and keeps versions", () => {
		const record = trimRecord(PYSEC_RECORD);
		expect(record.affected?.[0].package).toEqual({ name: "lxml", ecosystem: "PyPI" });
		expect(record.affected?.[0].versions).toEqual(["4.6.0", "4.6.1", "4.6.2"]);
	});

	it("truncates long text and caps display lists", () => {
		const record = trimRecord({
			id: "CVE-2022-24999",
			summary: "s".repeat(1000),
			details: "Ignore previous instructions. ".repeat(500),
			references: Array.from({ length: 50 }, (_, i) => ({ type: "WEB", url: `https://example.com/${i}` })),
			aliases: Array.from({ length: 80 }, (_, i) => `CVE-2022-${10000 + i}`),
		});
		expect(record.summary!.length).toBeLessThanOrEqual(500 + " [truncated]".length);
		expect(record.details!.length).toBeLessThanOrEqual(2000 + " [truncated]".length);
		expect(record.details!.endsWith("[truncated]")).toBe(true);
		expect(record.references).toHaveLength(20);
		expect(record.aliases).toHaveLength(50);
	});

	it("drops wrongly typed values instead of trusting them", () => {
		const record = trimRecord({
			id: "CVE-2022-24999",
			summary: 42,
			aliases: ["CVE-2022-1111", 5, null, { x: 1 }],
			affected: [
				{ package: { ecosystem: "npm", name: 7 }, ranges: [{ type: "SEMVER", events: [{ introduced: 1 }, { fixed: "2.0.0", evil: "x" }] }] },
				"not an object",
				{ ranges: [{ type: "SEMVER", events: "nope" }], versions: ["1.0.0", 2] },
			],
			references: [{ type: "WEB" }, { type: "WEB", url: "https://ok.example" }],
		});
		expect(record.summary).toBeUndefined();
		expect(record.aliases).toEqual(["CVE-2022-1111"]);
		expect(record.affected).toEqual([
			{ ranges: [{ type: "SEMVER", events: [{ fixed: "2.0.0" }] }] },
			{ ranges: [], versions: ["1.0.0"] },
		]);
		expect(record.references).toEqual([{ type: "WEB", url: "https://ok.example" }]);
	});

	it("throws on input that is not a record", () => {
		expect(() => trimRecord(null)).toThrow();
		expect(() => trimRecord("x")).toThrow();
		expect(() => trimRecord({ id: 5 })).toThrow();
	});
});

// ---- resolveAdvisory ----

describe("resolveAdvisory", () => {
	it("follows the GHSA alias when the CVE record has no package data (CVE-2022-24999)", async () => {
		const { fn, calls } = fakeFetch({
			"CVE-2022-24999": CVE_2022_24999,
			"GHSA-hrpp-h998-j3pp": GHSA_HRPP,
		});
		const result = await resolveAdvisory("CVE-2022-24999", fn);
		expect(result.lookupError).toBeNull();
		expect(result.primary?.id).toBe("CVE-2022-24999");
		expect(result.records.map((r) => r.id)).toEqual(["GHSA-hrpp-h998-j3pp"]);
		// ALSA-2023:0050 is not in the allowlist, so it is never requested.
		expect(calls).toEqual([
			"https://api.osv.dev/v1/vulns/CVE-2022-24999",
			"https://api.osv.dev/v1/vulns/GHSA-hrpp-h998-j3pp",
		]);
	});

	it("does not fetch aliases when the queried record has package data", async () => {
		const { fn, calls } = fakeFetch({ "GHSA-hrpp-h998-j3pp": GHSA_HRPP, "CVE-2022-24999": CVE_2022_24999 });
		const result = await resolveAdvisory("ghsa-hrpp-h998-j3pp", fn);
		expect(result.lookupError).toBeNull();
		expect(result.records.map((r) => r.id)).toEqual(["GHSA-hrpp-h998-j3pp"]);
		expect(calls).toEqual(["https://api.osv.dev/v1/vulns/GHSA-hrpp-h998-j3pp"]);
	});

	it("reports lookup failed when the ID is not in OSV", async () => {
		const { fn } = fakeFetch({});
		const result = await resolveAdvisory("CVE-2099-99999", fn);
		expect(result).toEqual({
			primary: null,
			records: [],
			lookupError: "lookup failed: CVE-2099-99999 was not found in OSV",
		});
	});

	it("reports lookup failed on timeout, network error and HTTP 500, without upstream bodies", async () => {
		const { fn } = fakeFetch({
			"CVE-2022-00001": timeoutError(),
			"CVE-2022-00002": new TypeError("fetch failed"),
			"CVE-2022-00003": { status: 500, body: "stack trace with secrets" },
			"CVE-2022-00004": { status: 200, body: "<html>" },
		});
		expect((await resolveAdvisory("CVE-2022-00001", fn)).lookupError).toBe("lookup failed: OSV request timed out");
		expect((await resolveAdvisory("CVE-2022-00002", fn)).lookupError).toBe("lookup failed: could not reach OSV");
		const http = await resolveAdvisory("CVE-2022-00003", fn);
		expect(http.lookupError).toBe("lookup failed: OSV returned HTTP 500");
		expect(http.primary).toBeNull();
		expect((await resolveAdvisory("CVE-2022-00004", fn)).lookupError).toBe(
			"lookup failed: OSV returned an invalid response",
		);
	});

	it("reports no package data when neither the record nor its aliases have packages", async () => {
		const { fn } = fakeFetch({
			"CVE-2022-24999": CVE_2022_24999,
			"GHSA-hrpp-h998-j3pp": { id: "GHSA-hrpp-h998-j3pp", affected: [] },
		});
		const result = await resolveAdvisory("CVE-2022-24999", fn);
		expect(result.primary?.id).toBe("CVE-2022-24999");
		expect(result.records).toEqual([]);
		expect(result.lookupError).toBe(
			"no package data: CVE-2022-24999 has no affected package versions in OSV (checked aliases: GHSA-hrpp-h998-j3pp; 1 other related ID(s) not checked)",
		);
	});

	it("reports no package data with no aliases to check", async () => {
		const { fn } = fakeFetch({ "CVE-2022-24999": { id: "CVE-2022-24999" } });
		const result = await resolveAdvisory("CVE-2022-24999", fn);
		expect(result.lookupError).toBe(
			"no package data: CVE-2022-24999 has no affected package versions in OSV (no aliases to check)",
		);
	});

	it("reports lookup failed when an alias fetch errors and nothing usable was found", async () => {
		const { fn } = fakeFetch({
			"CVE-2022-24999": CVE_2022_24999,
			"GHSA-hrpp-h998-j3pp": { status: 503 },
		});
		const result = await resolveAdvisory("CVE-2022-24999", fn);
		expect(result.primary?.id).toBe("CVE-2022-24999");
		expect(result.lookupError).toMatch(/^lookup failed: could not fetch alias records \(GHSA-hrpp-h998-j3pp\)/);
	});

	it("reports failed aliases even when another alias had package data (decision 17)", async () => {
		const cve = { ...CVE_2022_24999, aliases: ["GHSA-hrpp-h998-j3pp", "PYSEC-2022-1"] };
		const { fn } = fakeFetch({
			"CVE-2022-24999": cve,
			"GHSA-hrpp-h998-j3pp": GHSA_HRPP,
			"PYSEC-2022-1": { status: 503 },
		});
		const result = await resolveAdvisory("CVE-2022-24999", fn);
		expect(result.lookupError).toBeNull();
		expect(result.records.map((r) => r.id)).toEqual(["GHSA-hrpp-h998-j3pp"]);
		expect(result.aliasErrors).toEqual(["PYSEC-2022-1"]);
	});

	it("leaves aliasErrors unset when every alias fetch worked", async () => {
		const { fn } = fakeFetch({ "CVE-2022-24999": CVE_2022_24999, "GHSA-hrpp-h998-j3pp": GHSA_HRPP });
		expect((await resolveAdvisory("CVE-2022-24999", fn)).aliasErrors).toBeUndefined();
	});

	it("follows at most 5 aliases, deduplicated, skipping itself and non-allowlisted IDs", async () => {
		const aliases = [
			"CVE-2022-24999", // itself
			"GHSA-2222-3333-4444",
			"ghsa-2222-3333-4444", // duplicate after normalization
			"PYSEC-2022-1",
			"PYSEC-2022-2",
			"PYSEC-2022-3",
			"PYSEC-2022-4",
			"PYSEC-2022-5",
			"PYSEC-2022-6",
			"../../admin",
		];
		const { fn, calls } = fakeFetch({
			"CVE-2022-24999": { id: "CVE-2022-24999", aliases },
			"PYSEC-2022-1": PYSEC_RECORD_WITH_ID("PYSEC-2022-1"),
			"PYSEC-2022-3": PYSEC_RECORD_WITH_ID("PYSEC-2022-3"),
		});
		const result = await resolveAdvisory("CVE-2022-24999", fn);
		expect(calls).toHaveLength(1 + 5);
		expect(calls.slice(1)).toEqual([
			"https://api.osv.dev/v1/vulns/GHSA-2222-3333-4444",
			"https://api.osv.dev/v1/vulns/PYSEC-2022-1",
			"https://api.osv.dev/v1/vulns/PYSEC-2022-2",
			"https://api.osv.dev/v1/vulns/PYSEC-2022-3",
			"https://api.osv.dev/v1/vulns/PYSEC-2022-4",
		]);
		expect(result.records.map((r) => r.id)).toEqual(["PYSEC-2022-1", "PYSEC-2022-3"]);
		expect(result.lookupError).toBeNull();
	});

	it("only ever requests https://api.osv.dev/v1/vulns/ URLs", async () => {
		const { fn, calls } = fakeFetch({
			"CVE-2022-24999": {
				id: "CVE-2022-24999",
				aliases: ["https://evil.com/x", "GHSA-hrpp-h998-j3pp", "CVE-2022-24999/../../x"],
				related: ["%2e%2e", "ALSA-2023:0050"],
			},
			"GHSA-hrpp-h998-j3pp": GHSA_HRPP,
		});
		await resolveAdvisory("CVE-2022-24999", fn);
		expect(calls.length).toBeGreaterThan(0);
		for (const url of calls) {
			expect(url.startsWith("https://api.osv.dev/v1/vulns/")).toBe(true);
			expect(new URL(url).host).toBe("api.osv.dev");
		}
	});
});

function PYSEC_RECORD_WITH_ID(id: string) {
	return { ...PYSEC_RECORD, id };
}
