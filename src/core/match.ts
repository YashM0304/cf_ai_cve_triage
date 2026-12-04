// Deterministic matcher: compares an OSV advisory with an uploaded inventory
// and produces one verdict per affected package (per installed copy).
// This is the only place verdicts are decided. The LLM never changes them.
// Pure functions: no network, no storage, no Cloudflare imports.

import { normalizeName, toSupportedEcosystem } from "./names";
import {
	VERSION_ONLY_NOTE,
	type Component,
	type Finding,
	type Inventory,
	type OsvAffected,
	type OsvEvent,
	type OsvRange,
	type OsvRecord,
	type PackageKey,
	type ResolvedAdvisory,
	type TriageResult,
	type Verdict,
} from "./types";
import { compareVersions, isValidVersion } from "./versions";

export const NOT_CHECKED_GAP =
	"Not checked: vendored or copied code, OS packages, container images, language runtimes, and anything not listed in the uploaded files.";

// ---- One range ----

export type RangeOutcome =
	// fixedIn: the "fixed" version that ends the interval the installed version is in, or null.
	| { status: "affected"; label: string; fixedIn: string | null }
	| { status: "not_affected"; label: string }
	| { status: "unknown"; label: string; reason: string };

// The version an event refers to, ignoring "limit" (decision 11: limit only matters for GIT ranges).
function eventVersion(e: OsvEvent): string | undefined {
	return e.introduced ?? e.fixed ?? e.last_affected;
}

// Human-readable form of a range, e.g. ">=6.5.0 <6.5.3" or ">=0 <6.2.4 or >=6.3.0 <=6.3.2".
export function rangeLabel(events: OsvEvent[]): string {
	const parts: string[] = [];
	let open: string | null = null; // the ">=X" waiting for its upper bound
	for (const e of events) {
		if (e.introduced !== undefined) {
			if (open !== null) parts.push(open); // two introduced in a row
			open = `>=${e.introduced}`;
		} else if (e.fixed !== undefined || e.last_affected !== undefined) {
			const upper = e.fixed !== undefined ? `<${e.fixed}` : `<=${e.last_affected}`;
			parts.push(open !== null ? `${open} ${upper}` : upper);
			open = null;
		}
	}
	if (open !== null) parts.push(open); // no upper bound: everything from X on
	return parts.length > 0 ? parts.join(" or ") : "(empty range)";
}

// OSV evaluation algorithm: https://ossf.github.io/osv-schema/#evaluation
// Sort events by version ("0" is lower than everything), then walk them in order:
//   introduced:    affected from this version on (v >= introduced)
//   fixed:         not affected from this version on (v >= fixed)
//   last_affected: not affected above this version (v > last_affected; decision 10, inclusive)
export function evaluateRange(ecosystem: string, version: string, range: OsvRange): RangeOutcome {
	const events = range.events.filter((e) => eventVersion(e) !== undefined);

	if (range.type === "GIT") {
		return { status: "unknown", label: "GIT commit range", reason: "GIT range not evaluable against package versions" };
	}
	if (range.type !== "SEMVER" && range.type !== "ECOSYSTEM") {
		return { status: "unknown", label: rangeLabel(events), reason: `unsupported range type ${range.type}` };
	}
	// SEMVER ranges always use Semantic Versioning; ECOSYSTEM ranges use the package's ecosystem.
	const scheme = range.type === "SEMVER" ? "npm" : ecosystem;
	const compare = (a: string, b: string): number | null => {
		if (a === "0" && b === "0") return 0;
		if (a === "0") return -1; // "0" means "since the first version"
		if (b === "0") return 1;
		return compareVersions(scheme, a, b);
	};

	if (!isValidVersion(scheme, version)) {
		return { status: "unknown", label: rangeLabel(events), reason: `could not parse installed version ${version}` };
	}
	for (const e of events) {
		const ev = eventVersion(e)!;
		if (ev !== "0" && !isValidVersion(scheme, ev)) {
			return { status: "unknown", label: rangeLabel(events), reason: `could not parse range version ${ev}` };
		}
	}

	// Every version parses now, so compare() never returns null below.
	const sorted = [...events].sort((a, b) => compare(eventVersion(a)!, eventVersion(b)!)!);
	const label = rangeLabel(sorted);

	let affected = false;
	for (const e of sorted) {
		const cmp = compare(version, eventVersion(e)!)!; // installed vs event version
		if (e.introduced !== undefined && cmp >= 0) affected = true;
		else if (e.fixed !== undefined && cmp >= 0) affected = false;
		else if (e.last_affected !== undefined && cmp > 0) affected = false;
	}
	if (!affected) return { status: "not_affected", label };

	// Decision 20: the fix for this copy is the first upper bound above the
	// installed version. If that bound is "fixed", it is the upgrade target.
	// If it is last_affected, or there is no upper bound, no fix is listed.
	const upper = sorted.find(
		(e) => (e.fixed !== undefined || e.last_affected !== undefined) && compare(version, eventVersion(e)!)! < 0,
	);
	return { status: "affected", label, fixedIn: upper?.fixed ?? null };
}

// ---- Grouping the advisory by package ----

interface PackageEntry {
	recordId: string;
	affected: OsvAffected;
}

interface AdvisoryPackage {
	ecosystem: string; // as written by OSV
	name: string; // as written by OSV (first record that names it)
	entries: PackageEntry[];
}

// Merge affected entries from all records (decision 1), one group per (ecosystem, normalized name).
function groupPackages(records: OsvRecord[]): AdvisoryPackage[] {
	const groups = new Map<string, AdvisoryPackage>();
	for (const record of records) {
		for (const affected of record.affected ?? []) {
			if (!affected.package) continue;
			const { ecosystem, name } = affected.package;
			const supported = toSupportedEcosystem(ecosystem);
			const key = `${ecosystem}|${supported ? normalizeName(supported, name) : name.trim().toLowerCase()}`;
			let group = groups.get(key);
			if (!group) {
				group = { ecosystem, name: name.trim(), entries: [] };
				groups.set(key, group);
			}
			group.entries.push({ recordId: record.id, affected });
		}
	}
	return [...groups.values()];
}

// The supported (ecosystem, normalized name) pairs an advisory mentions.
// Triage only needs these components, so the Durable Object loads just these
// rows instead of the whole inventory (decision 16).
export function advisoryPackageKeys(records: OsvRecord[]): PackageKey[] {
	const keys: PackageKey[] = [];
	for (const pkg of groupPackages(records)) {
		const ecosystem = toSupportedEcosystem(pkg.ecosystem);
		if (ecosystem !== null) keys.push({ ecosystem, name: normalizeName(ecosystem, pkg.name) });
	}
	return keys;
}

// All "fixed" versions for a package, deduplicated and sorted oldest first.
function fixedVersions(pkg: AdvisoryPackage): string[] {
	const fixes = new Set<string>();
	for (const { affected } of pkg.entries) {
		for (const range of affected.ranges ?? []) {
			if (range.type === "GIT") continue; // commit hashes are not versions
			for (const e of range.events) if (e.fixed !== undefined) fixes.add(e.fixed);
		}
	}
	// Sort the ones we can parse; keep any others at the end in their original order.
	const all = [...fixes];
	const parsed = all.filter((v) => isValidVersion(pkg.ecosystem, v));
	const unparsed = all.filter((v) => !isValidVersion(pkg.ecosystem, v));
	parsed.sort((a, b) => compareVersions(pkg.ecosystem, a, b)!);
	return [...parsed, ...unparsed];
}

// Short list for evidence text, so a package with many ranges stays readable.
function listShort(items: string[], max = 5): string {
	if (items.length <= max) return items.join("; ");
	return `${items.slice(0, max).join("; ")}; and ${items.length - max} more`;
}

// ---- One installed copy ----

interface CopyResult {
	verdict: Verdict;
	evidence: string;
	recommendedUpgrade: string | null;
}

function evaluateInstalled(pkg: AdvisoryPackage, comp: Component): CopyResult {
	const version = comp.version;
	if (version === null) {
		return { verdict: "UNKNOWN", evidence: `version not pinned in ${comp.source}`, recommendedUpgrade: null };
	}

	const hits: string[] = []; // why it is affected
	// Decision 20: the "fixed" version of each range this copy is inside.
	// null means a matching range (or a listed-versions match) names no fix.
	const fixesForCopy: (string | null)[] = [];
	let listedOnly = false; // matched through a "versions" list
	const unknowns = new Set<string>(); // why we could not decide
	const checked: string[] = []; // labels of everything evaluated, for NOT_AFFECTED evidence

	// GIT ranges are skipped when the package has any version-based data; if GIT ranges
	// are all there is, the result is UNKNOWN (see below).
	let gitOnly = true;
	for (const { affected } of pkg.entries) {
		if (affected.versions?.length) gitOnly = false;
		for (const r of affected.ranges ?? []) if (r.type !== "GIT") gitOnly = false;
	}

	// Evaluate every entry and every range before deciding (decision 2).
	for (const { recordId, affected } of pkg.entries) {
		const versions = affected.versions ?? [];
		if (versions.length > 0) {
			checked.push(`listed versions (${recordId})`);
			// Decision 9: an exact match in the "versions" list means affected.
			const listed = versions.some((v) => v === version || compareVersions(pkg.ecosystem, v, version) === 0);
			const hasEvaluableRange = (affected.ranges ?? []).some((r) => r.type === "SEMVER" || r.type === "ECOSYSTEM");
			if (listed) {
				hits.push(`${version} is listed as an affected version in ${recordId}`);
				// A versions list says what is affected, not what fixes it. It only adds
				// to the fix decision when no range matched (see recommendUpgrade).
				listedOnly = true;
			}
			else if (!isValidVersion(pkg.ecosystem, version)) unknowns.add(`could not parse installed version ${version}`);
			// Decision 13: a list with no range behind it may be out of date, so not
			// being on the list is not proof of safety.
			else if (!hasEvaluableRange) {
				unknowns.add(
					`${version} is not in the affected versions listed by ${recordId}, but the advisory enumerates affected versions without ranges; later releases may also be affected`,
				);
			}
		}
		for (const range of affected.ranges ?? []) {
			if (range.type === "GIT" && !gitOnly) continue;
			const out = evaluateRange(pkg.ecosystem, version, range);
			checked.push(`${out.label} (${recordId})`);
			if (out.status === "affected") {
				hits.push(`${version} is inside affected range ${out.label} (${recordId})`);
				fixesForCopy.push(out.fixedIn);
			}
			else if (out.status === "unknown") unknowns.add(out.reason);
		}
	}

	// Any proven hit wins. Otherwise any doubt is UNKNOWN, never NOT_AFFECTED.
	if (hits.length > 0) {
		// Only a versions-list match and no matching range: no fix is known.
		const fixes = fixesForCopy.length > 0 ? fixesForCopy : listedOnly ? [null] : [];
		return { verdict: "AFFECTED", evidence: listShort(hits), recommendedUpgrade: recommendUpgrade(pkg.ecosystem, fixes) };
	}
	if (unknowns.size > 0) return { verdict: "UNKNOWN", evidence: [...unknowns].join("; "), recommendedUpgrade: null };
	if (checked.length === 0) {
		return { verdict: "UNKNOWN", evidence: "advisory lists no ranges or versions", recommendedUpgrade: null };
	}
	return {
		verdict: "NOT_AFFECTED",
		evidence: `${version} is outside all ${checked.length} affected ranges: ${listShort(checked)}`,
		recommendedUpgrade: null,
	};
}

// Decision 20: pick the upgrade target from the fixes of the matching ranges.
// - Usually one range matches (qs 6.5.2 is in >=6.5.0 <6.5.3, so 6.5.3).
// - Several records can describe the same range (GHSA and PYSEC): take the
//   highest fix, so the upgrade leaves every matching range.
// - If a matching range has no fix (last_affected or open-ended), we cannot
//   name a safe version: null, shown as "no fixed version listed".
function recommendUpgrade(ecosystem: string, fixes: (string | null)[]): string | null {
	if (fixes.length === 0 || fixes.some((f) => f === null)) return null;
	let best = fixes[0] as string;
	for (const f of fixes as string[]) {
		const cmp = compareVersions(ecosystem, f, best);
		if (cmp === null) return null; // cannot order them: do not guess
		if (cmp > 0) best = f;
	}
	return best;
}

// Shown on the card and sent to the model when an AFFECTED copy has no recommendedUpgrade.
export const NO_FIX_LISTED = "no fixed version listed";

// ---- A package that is not installed ----

// Which uploaded file formats list which ecosystem.
const FORMAT_ECOSYSTEM = { "package-lock": "npm", requirements: "PyPI" } as const;

function evaluateMissing(pkg: AdvisoryPackage, inventory: Inventory): Omit<CopyResult, "recommendedUpgrade"> {
	const files = inventory.files.filter((f) => FORMAT_ECOSYSTEM[f.format] === pkg.ecosystem);
	const complete = files.filter((f) => f.complete);
	// Decision 7: NOT_PRESENT only from a complete lockfile.
	if (complete.length > 0) {
		return { verdict: "NOT_PRESENT", evidence: `${pkg.name} not found in ${complete.map((f) => f.filename).join(", ")}` };
	}
	if (files.length > 0) {
		return {
			verdict: "UNKNOWN",
			evidence: `${pkg.name} not found in ${files.map((f) => f.filename).join(", ")}; file may not list indirect dependencies`,
		};
	}
	return { verdict: "UNKNOWN", evidence: `ecosystem ${pkg.ecosystem} not covered by inventory (no ${pkg.ecosystem} file uploaded)` };
}

// ---- Whole advisory ----

// Worst verdict first: this decides the overall answer.
const SEVERITY_ORDER: Verdict[] = ["AFFECTED", "UNKNOWN", "NOT_AFFECTED", "NOT_PRESENT"];

function worst(verdicts: Verdict[]): Verdict {
	for (const v of SEVERITY_ORDER) if (verdicts.includes(v)) return v;
	return "UNKNOWN"; // no findings at all
}

// Advisory text is untrusted: collapse whitespace and cap the length.
function clip(text: string, max: number): string {
	const flat = text.replace(/\s+/g, " ").trim();
	return flat.length > max ? `${flat.slice(0, max)}...` : flat;
}

export function triage(
	queryId: string,
	resolved: ResolvedAdvisory,
	inventory: Inventory,
	now: Date = new Date(),
): TriageResult {
	const { primary, records } = resolved;
	const allRecords = primary ? [primary, ...records.filter((r) => r.id !== primary.id)] : records;
	// Every record that contributed evidence (decision 1): the queried record
	// (used for metadata and to find aliases) plus the records whose package data was merged.
	const recordsUsed = allRecords.map((r) => r.id);

	// Metadata taken from the queried record and every merged record.
	const usedIds = new Set([queryId.toUpperCase(), ...recordsUsed.map((id) => id.toUpperCase())]);
	const aliases = [...new Set(allRecords.flatMap((r) => r.aliases ?? []))]
		.filter((a) => !usedIds.has(a.toUpperCase()))
		.sort();
	const severity = new Set<string>();
	for (const r of allRecords) {
		for (const s of r.severity ?? []) severity.add(`${s.type}: ${s.score}`);
		const dbSeverity = r.database_specific?.severity;
		if (typeof dbSeverity === "string") severity.add(`Database rating: ${dbSeverity}`);
	}
	const references = [
		...new Set(
			allRecords
				.flatMap((r) => r.references ?? [])
				.map((ref) => ref.url)
				.filter((url) => typeof url === "string" && /^https?:\/\//i.test(url)),
		),
	].slice(0, 10);
	const summary = clip(allRecords.find((r) => r.summary)?.summary ?? "", 300);
	// Decision 8: a withdrawn advisory still gets verdicts, but is clearly marked.
	const withdrawn = allRecords.find((r) => r.withdrawn)?.withdrawn ?? null;

	const findings: Finding[] = [];
	const gaps: string[] = [];

	if (resolved.lookupError !== null) {
		// Decision 6: pass the reason through ("lookup failed: ..." or "no package data: ...").
		gaps.push(resolved.lookupError);
	} else {
		if (inventory.files.length === 0) gaps.push("No inventory uploaded, so no installed versions were checked.");
		for (const f of inventory.files) {
			if (!f.complete) gaps.push(`${f.filename} may not list indirect (transitive) dependencies.`);
		}

		const packages = groupPackages(records);
		const unsupported = new Set<string>();
		let gitSkipped = false;
		let unpinned = 0;

		for (const pkg of packages) {
			const fixes = fixedVersions(pkg);
			if (pkg.entries.some((e) => e.affected.ranges?.some((r) => r.type === "GIT"))) gitSkipped = true;
			// recommendedUpgrade stays null unless an installed copy is AFFECTED (decision 20).
			const base = { ecosystem: pkg.ecosystem, package: pkg.name, fixedVersions: fixes, recommendedUpgrade: null };

			const ecosystem = toSupportedEcosystem(pkg.ecosystem);
			if (ecosystem === null) {
				unsupported.add(pkg.ecosystem);
				findings.push({
					...base,
					verdict: "UNKNOWN",
					installedVersion: null,
					source: null,
					evidence: `ecosystem ${pkg.ecosystem} not covered by inventory (only npm and PyPI are supported)`,
				});
				continue;
			}

			const wanted = normalizeName(ecosystem, pkg.name);
			const installed = inventory.components.filter((c) => c.ecosystem === ecosystem && c.name === wanted);
			if (installed.length === 0) {
				findings.push({ ...base, ...evaluateMissing(pkg, inventory), installedVersion: null, source: null });
				continue;
			}
			// Decision 2: one finding per installed copy.
			for (const comp of installed) {
				if (comp.version === null) unpinned++;
				findings.push({
					...base,
					...evaluateInstalled(pkg, comp),
					installedVersion: comp.version,
					source: comp.source,
				});
			}
		}

		if (packages.length === 0) gaps.push("Advisory lists no affected packages.");
		// Decision 17: alias records that failed to load may have held more package data.
		if (resolved.aliasErrors?.length) {
			gaps.push(`Could not fetch alias records ${resolved.aliasErrors.join(", ")}; their package data was not checked.`);
		}
		if (unsupported.size > 0) {
			gaps.push(`Ecosystems not checked (not supported by this app): ${[...unsupported].sort().join(", ")}.`);
		}
		if (gitSkipped) gaps.push("GIT commit ranges were not evaluated; only package version ranges were used.");
		if (unpinned > 0) {
			const copies = unpinned === 1 ? "1 installed copy has" : `${unpinned} installed copies have`;
			gaps.push(`${copies} no pinned version and could not be checked.`);
		}
	}
	// Advisory entries that name only a source repository (no package) cannot be matched.
	if (allRecords.some((r) => r.affected?.some((a) => !a.package))) {
		gaps.push("Some advisory entries name only a source repository, not a package; those were not checked.");
	}
	gaps.push(NOT_CHECKED_GAP);

	return {
		queryId,
		recordsUsed,
		aliases,
		summary,
		severity: [...severity],
		withdrawn,
		overall: worst(findings.map((f) => f.verdict)),
		findings,
		coverageGaps: gaps,
		references,
		lookupError: resolved.lookupError,
		note: VERSION_ONLY_NOTE,
		completedAt: now.toISOString(),
	};
}
