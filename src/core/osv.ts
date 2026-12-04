// OSV client: validates vulnerability IDs, fetches advisories from api.osv.dev,
// trims them to the fields this app uses, and follows aliases when needed.
//
// Security notes:
// - Only IDs that pass a strict allowlist are ever put into a URL.
// - Only https://api.osv.dev is ever contacted, and redirects are not followed.
// - Everything inside an OSV record is untrusted text. trimRecord keeps it as
//   plain data with known types and drops every field we do not use.
//
// Uses only standard web APIs (fetch, URL, AbortSignal), no Cloudflare imports.

import type { OsvAffected, OsvEvent, OsvRange, OsvRecord, ResolvedAdvisory } from "./types";

export const OSV_BASE = "https://api.osv.dev/v1/vulns/";
const OSV_HOST = "api.osv.dev";

// Upper bounds. An OSV ID is short; anything longer is rejected before regex work.
const MAX_ID_LENGTH = 64;
// Largest response body we accept. Real records seen: 3 KB to 62 KB (log4j).
export const MAX_BODY_CHARS = 2_000_000;
// Maximum alias / related records fetched when the queried record has no package data.
export const MAX_ALIASES_FOLLOWED = 5;

// Text limits. These fields are only displayed or sent to the LLM as data.
const MAX_SUMMARY = 500;
const MAX_DETAILS = 2000;
const MAX_REFERENCES = 20;
const MAX_ALIASES = 50;
const MAX_SEVERITY = 10;

// ---- ID validation ----

// CVE-YYYY-NNNN, where the sequence number has 4 to 7 digits.
const CVE_RE = /^CVE-\d{4}-\d{4,7}$/;
// GitHub advisory IDs use a reduced alphabet with no lookalike characters (no 0, 1, o, l...).
const GHSA_RE = /^GHSA-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}$/;
// Python advisory database IDs: PYSEC-YYYY-N.
const PYSEC_RE = /^PYSEC-\d{4}-\d{1,6}$/;

// Returns the normalized ID, or null if the input is not an allowed ID.
// Allowed: CVE, GHSA, PYSEC. Everything else (paths, URLs, encoded dots,
// other databases such as ALSA or RHSA) is rejected.
export function isValidVulnId(input: string): string | null {
	if (typeof input !== "string") return null;
	// Trim surrounding spaces and tabs only. Newlines are rejected, not trimmed.
	const id = input.replace(/^[ \t]+|[ \t]+$/g, "");
	if (id.length === 0 || id.length > MAX_ID_LENGTH) return null;
	// Plain ASCII letters, digits and hyphens only. This blocks "/", "%", ".",
	// whitespace and unicode lookalikes before we change case.
	if (!/^[A-Za-z0-9-]+$/.test(id)) return null;

	const upper = id.toUpperCase();
	if (CVE_RE.test(upper)) return upper;
	if (PYSEC_RE.test(upper)) return upper;

	// OSV stores GHSA IDs as "GHSA-" plus lowercase groups, e.g. GHSA-hrpp-h998-j3pp.
	// A lowercase "ghsa-..." returns 404 from OSV, so normalizing matters.
	const ghsa = "GHSA-" + id.slice(5).toLowerCase();
	if (upper.startsWith("GHSA-") && GHSA_RE.test(ghsa)) return ghsa;

	return null;
}

// ---- Errors ----

export type OsvErrorKind = "network" | "timeout" | "http" | "invalid-response";

export class OsvLookupError extends Error {
	constructor(
		public readonly kind: OsvErrorKind,
		message: string,
		public readonly status?: number,
	) {
		super(message);
		this.name = "OsvLookupError";
	}
}

// Short, generic reason for users. Never includes the upstream response body.
export function describeLookupError(err: OsvLookupError): string {
	switch (err.kind) {
		case "timeout":
			return "OSV request timed out";
		case "network":
			return "could not reach OSV";
		case "http":
			return `OSV returned HTTP ${err.status ?? "error"}`;
		case "invalid-response":
			return "OSV returned an invalid response";
	}
}

// ---- Fetching one record ----

// Builds the request URL from an already validated ID and checks the host.
export function osvUrl(validatedId: string): string {
	// encodeURIComponent is defense in depth: a validated ID has nothing to encode.
	const url = new URL(OSV_BASE + encodeURIComponent(validatedId));
	if (url.host !== OSV_HOST || url.protocol !== "https:") {
		throw new Error("refusing to build a non-OSV URL");
	}
	return url.toString();
}

// Fetches one OSV record. Returns null when OSV says the ID does not exist (404).
// Throws OsvLookupError for network errors, timeouts, other HTTP errors and bad data.
// Callers must validate the ID first; an invalid ID is a programming error and throws.
export async function fetchOsvRecord(
	id: string,
	fetchFn: typeof fetch = fetch,
	timeoutMs = 8000,
): Promise<OsvRecord | null> {
	const validId = isValidVulnId(id);
	if (validId === null) throw new Error("invalid vulnerability ID");

	let response: Response;
	try {
		response = await fetchFn(osvUrl(validId), {
			// Give up if OSV is slow, so a stuck request cannot hang the triage.
			signal: AbortSignal.timeout(timeoutMs),
			headers: { accept: "application/json" },
			// Do not follow redirects. A redirect could point anywhere, and we only
			// trust api.osv.dev. With "manual", a 3xx comes back as a non-OK response
			// and is reported as an HTTP error below. ("manual" rather than "error"
			// because it behaves the same in Node and in Workers.)
			redirect: "manual",
		});
	} catch (err) {
		// AbortSignal.timeout rejects with a DOMException named "TimeoutError".
		const name = (err as { name?: unknown })?.name;
		if (name === "TimeoutError" || name === "AbortError") {
			throw new OsvLookupError("timeout", "OSV request timed out");
		}
		throw new OsvLookupError("network", "could not reach OSV");
	}

	if (response.status === 404) return null;
	if (!response.ok) {
		throw new OsvLookupError("http", `OSV returned HTTP ${response.status}`, response.status);
	}

	// Reject oversized bodies. Check the header first, then the real length.
	const declared = Number(response.headers.get("content-length"));
	if (Number.isFinite(declared) && declared > MAX_BODY_CHARS) {
		throw new OsvLookupError("invalid-response", "OSV response too large");
	}
	let text: string;
	try {
		text = await response.text();
	} catch {
		throw new OsvLookupError("network", "could not read OSV response");
	}
	if (text.length > MAX_BODY_CHARS) {
		throw new OsvLookupError("invalid-response", "OSV response too large");
	}

	let json: unknown;
	try {
		json = JSON.parse(text);
	} catch {
		throw new OsvLookupError("invalid-response", "OSV response was not JSON");
	}

	const record = trimRecord(json);
	// The record must be the one we asked for.
	if (record.id !== validId) {
		throw new OsvLookupError("invalid-response", "OSV returned a different record ID");
	}
	return record;
}

// ---- Trimming untrusted records ----

function isObject(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

// Keeps only the string items of an array, up to `max` items.
function stringArray(value: unknown, max = Infinity): string[] {
	if (!Array.isArray(value)) return [];
	return value.filter((v): v is string => typeof v === "string").slice(0, max);
}

function truncate(text: string, max: number): string {
	return text.length > max ? text.slice(0, max) + " [truncated]" : text;
}

function trimEvent(raw: unknown): OsvEvent | null {
	if (!isObject(raw)) return null;
	const event: OsvEvent = {};
	for (const key of ["introduced", "fixed", "last_affected", "limit"] as const) {
		if (typeof raw[key] === "string") event[key] = raw[key];
	}
	return Object.keys(event).length > 0 ? event : null;
}

function trimRange(raw: unknown): OsvRange | null {
	if (!isObject(raw) || typeof raw.type !== "string" || !Array.isArray(raw.events)) return null;
	const events = raw.events.map(trimEvent).filter((e): e is OsvEvent => e !== null);
	if (events.length === 0) return null;
	return { type: raw.type, events };
}

function trimAffected(raw: unknown): OsvAffected | null {
	if (!isObject(raw)) return null;
	const affected: OsvAffected = {};
	const pkg = raw.package;
	if (isObject(pkg) && typeof pkg.ecosystem === "string" && typeof pkg.name === "string") {
		affected.package = { ecosystem: pkg.ecosystem, name: pkg.name };
	}
	if (Array.isArray(raw.ranges)) {
		affected.ranges = raw.ranges.map(trimRange).filter((r): r is OsvRange => r !== null);
	}
	// Versions are NOT capped: dropping some would silently remove evidence and
	// could turn "affected" into "not affected". The 2 MB body cap bounds them.
	if (Array.isArray(raw.versions)) affected.versions = stringArray(raw.versions);
	return affected;
}

// Converts raw JSON into an OsvRecord with only known fields and checked types.
// Unknown fields (database_specific, modified, purl, repo...) are dropped.
// Affected entries, ranges and versions are kept in full because verdicts depend
// on them. Display-only text and lists are truncated or capped.
export function trimRecord(raw: unknown): OsvRecord {
	if (!isObject(raw) || typeof raw.id !== "string") {
		throw new OsvLookupError("invalid-response", "OSV response is not a record");
	}
	const record: OsvRecord = { id: raw.id };

	if (Array.isArray(raw.aliases)) record.aliases = stringArray(raw.aliases, MAX_ALIASES);
	if (Array.isArray(raw.related)) record.related = stringArray(raw.related, MAX_ALIASES);
	if (typeof raw.summary === "string") record.summary = truncate(raw.summary, MAX_SUMMARY);
	if (typeof raw.details === "string") record.details = truncate(raw.details, MAX_DETAILS);
	if (typeof raw.withdrawn === "string") record.withdrawn = raw.withdrawn;

	if (Array.isArray(raw.affected)) {
		record.affected = raw.affected
			.map(trimAffected)
			.filter((a): a is OsvAffected => a !== null);
	}
	if (Array.isArray(raw.severity)) {
		record.severity = raw.severity
			.filter(
				(s): s is { type: string; score: string } =>
					isObject(s) && typeof s.type === "string" && typeof s.score === "string",
			)
			.slice(0, MAX_SEVERITY)
			.map((s) => ({ type: s.type, score: s.score }));
	}
	if (Array.isArray(raw.references)) {
		record.references = raw.references
			.filter(
				(r): r is { type: string; url: string } =>
					isObject(r) && typeof r.type === "string" && typeof r.url === "string",
			)
			.slice(0, MAX_REFERENCES)
			.map((r) => ({ type: r.type, url: r.url }));
	}
	return record;
}

// ---- Resolving an advisory (Decisions 1 and 6) ----

// "Usable" = at least one affected entry names a package.
// A CVE record with only GIT commit ranges (like CVE-2022-24999) is not usable.
export function hasPackageData(record: OsvRecord): boolean {
	return (record.affected ?? []).some((a) => a.package !== undefined);
}

// Looks up an advisory and returns the records whose package data the matcher should use.
//
// Rules:
// 1. Fetch the queried record. A network/timeout/HTTP/invalid error, or a 404,
//    gives lookupError "lookup failed: ...".
// 2. If the queried record has package data, use only it. Aliases are not fetched.
// 3. Otherwise follow its aliases and related IDs (Decision 1): only IDs that pass
//    isValidVulnId, without the queried ID, deduplicated, at most 5, in parallel.
//    Records with package data are used, in alias order.
// 4. If none are usable: "lookup failed: ..." if any alias fetch errored
//    (we cannot say there is no data), else "no package data: ...".
// The queried record is always returned as `primary` when it exists, so the
// triage can still show its summary, aliases, severity and withdrawn date.
export async function resolveAdvisory(
	id: string,
	fetchFn: typeof fetch = fetch,
): Promise<ResolvedAdvisory> {
	const queryId = isValidVulnId(id);
	if (queryId === null) throw new Error("invalid vulnerability ID");

	let primary: OsvRecord | null;
	try {
		primary = await fetchOsvRecord(queryId, fetchFn);
	} catch (err) {
		if (err instanceof OsvLookupError) {
			return { primary: null, records: [], lookupError: `lookup failed: ${describeLookupError(err)}` };
		}
		throw err;
	}
	if (primary === null) {
		return { primary: null, records: [], lookupError: `lookup failed: ${queryId} was not found in OSV` };
	}

	if (hasPackageData(primary)) {
		return { primary, records: [primary], lookupError: null };
	}

	// Collect alias and related IDs we are allowed to fetch.
	const candidates: string[] = [];
	let skipped = 0;
	for (const raw of [...(primary.aliases ?? []), ...(primary.related ?? [])]) {
		const valid = isValidVulnId(raw);
		if (valid === null) {
			skipped++; // e.g. ALSA-2023:0050, not in the allowlist
		} else if (valid !== queryId && !candidates.includes(valid)) {
			candidates.push(valid);
		}
	}
	const toFetch = candidates.slice(0, MAX_ALIASES_FOLLOWED);
	skipped += candidates.length - toFetch.length;

	const results = await Promise.allSettled(toFetch.map((aliasId) => fetchOsvRecord(aliasId, fetchFn)));

	const records: OsvRecord[] = [];
	const failed: string[] = [];
	results.forEach((result, i) => {
		if (result.status === "rejected") failed.push(toFetch[i]);
		else if (result.value !== null && hasPackageData(result.value)) records.push(result.value);
	});

	if (records.length > 0) {
		// Decision 17: some aliases may have failed even though others worked.
		// Report them so the result shows a coverage gap.
		return failed.length > 0
			? { primary, records, lookupError: null, aliasErrors: failed }
			: { primary, records, lookupError: null };
	}

	const skippedNote = skipped > 0 ? `; ${skipped} other related ID(s) not checked` : "";
	if (failed.length > 0) {
		return {
			primary,
			records: [],
			lookupError: `lookup failed: could not fetch alias records (${failed.join(", ")}) for ${queryId}${skippedNote}`,
		};
	}
	const checked = toFetch.length > 0 ? `checked aliases: ${toFetch.join(", ")}` : "no aliases to check";
	return {
		primary,
		records: [],
		lookupError: `no package data: ${queryId} has no affected package versions in OSV (${checked}${skippedNote})`,
	};
}
