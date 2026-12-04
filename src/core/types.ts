// Shared types for the vulnerability engine.
// Everything in src/core is plain TypeScript with no Cloudflare imports,
// so it can be unit tested in Node.

export type Ecosystem = "npm" | "PyPI";

// One installed package found in an uploaded inventory file.
export interface Component {
	ecosystem: Ecosystem;
	// Normalized name: npm lowercase, PyPI per PEP 503 (lowercase, runs of -_. become -).
	name: string;
	// Exact installed version, or null when the file does not pin one.
	version: string | null;
	// Where it came from, e.g. "package-lock.json: node_modules/express/node_modules/qs".
	source: string;
}

// Summary of one uploaded file.
export interface InventoryFile {
	filename: string;
	format: "package-lock" | "requirements";
	// True only when the file lists every installed package (package-lock.json).
	complete: boolean;
	componentCount: number;
	warnings: string[];
	uploadedAt: string; // ISO timestamp
}

// Identifies one package: supported ecosystem plus normalized name.
export interface PackageKey {
	ecosystem: Ecosystem;
	name: string;
}

// What triage receives: every uploaded file (they say which ecosystems are
// covered, and whether completely), plus the components that matter. Stored
// inventories hand triage only the components named in the advisory.
export interface Inventory {
	files: InventoryFile[];
	components: Component[];
}

// ---- Minimal OSV schema (https://ossf.github.io/osv-schema/) ----
// Only the fields this app uses. All text in these records is untrusted input.

export interface OsvEvent {
	introduced?: string;
	fixed?: string;
	last_affected?: string;
	limit?: string;
}

export interface OsvRange {
	type: string; // "SEMVER" | "ECOSYSTEM" | "GIT"
	events: OsvEvent[];
}

export interface OsvAffected {
	package?: { ecosystem: string; name: string };
	ranges?: OsvRange[];
	versions?: string[];
}

export interface OsvRecord {
	id: string;
	aliases?: string[];
	related?: string[];
	summary?: string;
	details?: string;
	withdrawn?: string;
	affected?: OsvAffected[];
	severity?: { type: string; score: string }[];
	references?: { type: string; url: string }[];
	database_specific?: Record<string, unknown>;
}

// ---- Triage output ----

export type Verdict = "AFFECTED" | "NOT_AFFECTED" | "NOT_PRESENT" | "UNKNOWN";

// One verdict for one installed copy of one affected package
// (or for a package that is not installed).
export interface Finding {
	verdict: Verdict;
	ecosystem: string;
	package: string;
	installedVersion: string | null;
	source: string | null; // inventory entry, or null when the package is not installed
	evidence: string; // deterministic, human-readable reason
	fixedVersions: string[]; // every fixed version the advisory lists for the package
	// Decision 20: for an AFFECTED copy, the fixed version of the range this copy
	// is inside. null for other verdicts, or when that range lists no fix
	// (the UI then shows "no fixed version listed").
	recommendedUpgrade: string | null;
}

export const VERSION_ONLY_NOTE =
	"Version-based only. Does not confirm whether the vulnerable code path is reachable.";

export interface TriageResult {
	queryId: string;
	recordsUsed: string[]; // every OSV record ID whose data was used
	aliases: string[];
	summary: string;
	severity: string[];
	withdrawn: string | null; // date the advisory was withdrawn, if it was
	overall: Verdict;
	findings: Finding[];
	coverageGaps: string[];
	references: string[];
	lookupError: string | null;
	note: typeof VERSION_ONLY_NOTE;
	completedAt: string; // ISO timestamp
}

// Result of looking up an advisory and its aliases.
// triage() takes this as input.
export interface ResolvedAdvisory {
	// The queried record itself (trimmed), even if it has no package data.
	// Used for summary, aliases, severity, withdrawn. null if it was not found.
	primary: OsvRecord | null;
	// Records whose affected entries were merged, the queried one first when usable.
	// "Usable" = has at least one affected entry with a package.
	records: OsvRecord[];
	// null on success. Otherwise starts with "lookup failed: ..." or "no package data: ...".
	lookupError: string | null;
	// Alias IDs that could not be fetched although other records worked (decision 17).
	aliasErrors?: string[];
}

// ---- Triage runs (one Workflow instance per lookup) ----

// A run only moves forward: queued -> running -> verdict_ready -> complete.
// "failed" can happen from any non-final state. complete and failed are final.
export type RunStatus = "queued" | "running" | "verdict_ready" | "complete" | "failed";

// pending: not explained yet. ok: the LLM text passed the guard.
// rejected: the guard refused the text (it is never shown). failed: the LLM call failed.
export type ExplanationStatus = "pending" | "ok" | "rejected" | "failed";

// What GET /api/runs/<runId> returns. Stored in the session's Durable Object.
export interface RunView {
	runId: string;
	vulnId: string;
	status: RunStatus;
	result: TriageResult | null; // set once the deterministic verdict exists
	explanation: string | null; // only set when explanationStatus is "ok"
	explanationStatus: ExplanationStatus;
	explanationIssues: string[]; // guard reasons, empty unless "rejected"
	error: string | null; // generic message when status is "failed"
	createdAt: string; // ISO timestamp
}
