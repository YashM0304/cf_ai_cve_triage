import { DurableObject } from "cloudflare:workers";
import { InventoryParseError, parseInventory } from "./core/parsers";
import type {
	Component,
	Ecosystem,
	ExplanationStatus,
	Inventory,
	InventoryFile,
	PackageKey,
	RunStatus,
	RunView,
	TriageResult,
} from "./core/types";

export type { RunView } from "./core/types";

// Keep storage small: only the newest messages per session are kept.
const MAX_STORED_MESSAGES = 50;
// Most packages one triage lookup will query.
const MAX_LOOKUP_PACKAGES = 200;
// Each upload is capped at 150 KB by the Worker (decision 18); this caps how many files one session holds.
export const MAX_INVENTORY_FILES = 10;
// Only the newest triage runs are kept.
const MAX_STORED_RUNS = 50;

// Order of run statuses. A run only moves forward, and "complete" and "failed"
// are final. Workflow steps can run again after a retry or replay, so a late
// "running" must never undo "complete". See canMoveTo below.
const STATUS_ORDER: Record<RunStatus, number> = {
	queued: 0,
	running: 1,
	verdict_ready: 2,
	complete: 3,
	failed: 3,
};

function isFinal(status: RunStatus): boolean {
	return status === "complete" || status === "failed";
}

function canMoveTo(current: RunStatus, next: RunStatus): boolean {
	return !isFinal(current) && STATUS_ORDER[next] > STATUS_ORDER[current];
}

type RunRow = {
	run_id: string;
	vuln_id: string;
	status: string;
	result: string | null;
	explanation: string | null;
	explanation_status: string;
	explanation_issues: string;
	error: string | null;
	created_at: string;
};

// Parses JSON we stored ourselves. Returns the fallback if it is somehow broken.
function parseStored<T>(text: string | null, fallback: T): T {
	if (text === null) return fallback;
	try {
		return JSON.parse(text) as T;
	} catch {
		return fallback;
	}
}

function rowToRun(row: RunRow): RunView {
	const explanationStatus = row.explanation_status as ExplanationStatus;
	return {
		runId: row.run_id,
		vulnId: row.vuln_id,
		status: row.status as RunStatus, // only this class writes the column
		result: parseStored<TriageResult | null>(row.result, null),
		// Rejected or failed text is never returned, even if it were stored.
		explanation: explanationStatus === "ok" ? row.explanation : null,
		explanationStatus,
		explanationIssues: parseStored<string[]>(row.explanation_issues, []),
		error: row.error,
		createdAt: row.created_at,
	};
}

export type Role = "user" | "assistant";

export interface ChatMessage {
	role: Role;
	content: string;
	createdAt: string; // ISO timestamp
}

// The shape of one row in the messages table.
type MessageRow = {
	role: string;
	content: string;
	created_at: string;
};

type InventoryFileRow = {
	filename: string;
	format: string;
	complete: number;
	component_count: number;
	warnings: string;
	uploaded_at: string;
};

type ComponentRow = {
	ecosystem: string;
	name: string;
	version: string | null;
	source: string;
};

export interface InventorySummary {
	files: InventoryFile[];
	componentCount: number;
	ecosystems: string[];
}

// importInventory returns this instead of throwing, so the Worker can answer with
// a clear 400 (bad file) or 409 (too many files).
export type ImportResult =
	| { ok: true; file: InventoryFile }
	| { ok: false; status: 400 | 409; error: string };

// SQLite has no boolean or array types: complete is stored as 0/1 and warnings as JSON text.
function rowToFile(row: InventoryFileRow): InventoryFile {
	let warnings: string[] = [];
	try {
		const parsed: unknown = JSON.parse(row.warnings);
		if (Array.isArray(parsed)) warnings = parsed.filter((w): w is string => typeof w === "string");
	} catch {
		// Stored by us, so this should not happen. Show no warnings rather than fail.
	}
	return {
		filename: row.filename,
		format: row.format === "requirements" ? "requirements" : "package-lock",
		complete: row.complete === 1,
		componentCount: row.component_count,
		warnings,
		uploadedAt: row.uploaded_at,
	};
}

// One TriageSession object exists per chat session ID.
// Cloudflare runs each object in one place and handles its calls one at a time,
// so this class never sees two requests racing on the same data.
// Each object has its own private SQLite database in this.ctx.storage.sql.
export class TriageSession extends DurableObject<Env> {
	constructor(ctx: DurableObjectState, env: Env) {
		super(ctx, env);
		// Runs every time the object starts. IF NOT EXISTS makes it safe to repeat.
		// sql.exec is synchronous, so no request can arrive before the table exists.
		this.createTables();
	}

	private createTables(): void {
		this.ctx.storage.sql.exec(`
			CREATE TABLE IF NOT EXISTS messages (
				id INTEGER PRIMARY KEY AUTOINCREMENT,
				role TEXT NOT NULL CHECK (role IN ('user', 'assistant')),
				content TEXT NOT NULL,
				created_at TEXT NOT NULL
			)
		`);
		// One row per uploaded file. Uploading the same filename again replaces it.
		this.ctx.storage.sql.exec(`
			CREATE TABLE IF NOT EXISTS inventory_files (
				filename TEXT PRIMARY KEY,
				format TEXT NOT NULL,
				complete INTEGER NOT NULL,
				component_count INTEGER NOT NULL,
				warnings TEXT NOT NULL,
				uploaded_at TEXT NOT NULL
			)
		`);
		// One row per installed package copy. version is NULL when the file does not pin one.
		this.ctx.storage.sql.exec(`
			CREATE TABLE IF NOT EXISTS components (
				id INTEGER PRIMARY KEY AUTOINCREMENT,
				filename TEXT NOT NULL,
				ecosystem TEXT NOT NULL,
				name TEXT NOT NULL,
				version TEXT,
				source TEXT NOT NULL
			)
		`);
		// Triage looks packages up by ecosystem and name, so index exactly that.
		this.ctx.storage.sql.exec(
			"CREATE INDEX IF NOT EXISTS components_by_package ON components (ecosystem, name)",
		);
		// One row per vulnerability lookup (one Workflow instance). result and
		// explanation_issues hold JSON text. SQLite gives every row a hidden
		// increasing "rowid", which we use for "newest first" ordering.
		this.ctx.storage.sql.exec(`
			CREATE TABLE IF NOT EXISTS runs (
				run_id TEXT PRIMARY KEY,
				vuln_id TEXT NOT NULL,
				status TEXT NOT NULL,
				result TEXT,
				explanation TEXT,
				explanation_status TEXT NOT NULL DEFAULT 'pending',
				explanation_issues TEXT NOT NULL DEFAULT '[]',
				error TEXT,
				created_at TEXT NOT NULL,
				updated_at TEXT NOT NULL
			)
		`);
	}

	// Public methods are RPC methods: the Worker calls them directly on the stub.
	async addMessage(role: Role, content: string): Promise<void> {
		this.insertMessage(role, content);
	}

	// Synchronous, so finishRun can call it inside a transaction.
	// ("private" is a TypeScript check only; only our own Worker holds a stub anyway.)
	private insertMessage(role: Role, content: string): void {
		const sql = this.ctx.storage.sql;
		// "?" placeholders keep user text out of the SQL itself (no SQL injection).
		sql.exec(
			"INSERT INTO messages (role, content, created_at) VALUES (?, ?, ?)",
			role,
			content,
			new Date().toISOString(),
		);
		// Drop everything older than the newest MAX_STORED_MESSAGES rows.
		sql.exec(
			"DELETE FROM messages WHERE id NOT IN (SELECT id FROM messages ORDER BY id DESC LIMIT ?)",
			MAX_STORED_MESSAGES,
		);
	}

	// Returns the newest `limit` messages, oldest first.
	async getHistory(limit = MAX_STORED_MESSAGES): Promise<ChatMessage[]> {
		const safeLimit = Math.min(Math.max(Math.floor(limit), 1), MAX_STORED_MESSAGES);
		const rows = this.ctx.storage.sql
			.exec<MessageRow>(
				"SELECT role, content, created_at FROM messages ORDER BY id DESC LIMIT ?",
				safeLimit,
			)
			.toArray();
		// The query reads newest first, so reverse to get oldest first.
		return rows.reverse().map((row) => ({
			role: row.role as Role,
			content: row.content,
			createdAt: row.created_at,
		}));
	}

	// Parses one uploaded file and stores it, replacing any earlier upload with the
	// same filename. Parsing happens here, not in the Worker, so the CPU cost of a
	// large file is spent in the Durable Object (decision 16). The Worker has
	// already checked the session ID, the filename and the size.
	async importInventory(filename: string, text: string): Promise<ImportResult> {
		const sql = this.ctx.storage.sql;

		// Count the other files already stored, to enforce the per-session cap.
		// Checked before parsing, so a rejected upload costs almost no CPU.
		const others = sql
			.exec<{ n: number }>("SELECT COUNT(*) AS n FROM inventory_files WHERE filename != ?", filename)
			.one().n;
		if (others >= MAX_INVENTORY_FILES) {
			return {
				ok: false,
				status: 409,
				error: `A session can hold at most ${MAX_INVENTORY_FILES} files. Start a new session to upload more.`,
			};
		}

		let parsed: { file: InventoryFile; components: Component[] };
		try {
			parsed = parseInventory(filename, text); // pure function from src/core
		} catch (error) {
			if (error instanceof InventoryParseError) return { ok: false, status: 400, error: error.message };
			throw error; // a bug, not bad input
		}
		const { file, components } = parsed;

		// transactionSync runs the closure as one SQLite transaction: either every
		// delete and insert happens, or none do (it rolls back if the closure throws).
		// A failure halfway cannot leave a file row that points at half of its components.
		// https://developers.cloudflare.com/durable-objects/api/sqlite-storage-api/ ("SQL transactions")
		this.ctx.storage.transactionSync(() => {
			sql.exec("DELETE FROM components WHERE filename = ?", file.filename);
			sql.exec("DELETE FROM inventory_files WHERE filename = ?", file.filename);
			sql.exec(
				"INSERT INTO inventory_files (filename, format, complete, component_count, warnings, uploaded_at) VALUES (?, ?, ?, ?, ?, ?)",
				file.filename,
				file.format,
				file.complete ? 1 : 0,
				file.componentCount,
				JSON.stringify(file.warnings),
				file.uploadedAt,
			);
			for (const c of components) {
				sql.exec(
					"INSERT INTO components (filename, ecosystem, name, version, source) VALUES (?, ?, ?, ?, ?)",
					file.filename,
					c.ecosystem,
					c.name,
					c.version,
					c.source,
				);
			}
		});
		return { ok: true, file };
	}

	// What triage needs, and nothing more (decision 16): every file (they show which
	// ecosystems are covered and whether completely) plus only the components whose
	// (ecosystem, name) the advisory mentions. Uses the components_by_package index.
	async getComponentsByNames(packages: PackageKey[]): Promise<Inventory> {
		const sql = this.ctx.storage.sql;
		const files = sql
			.exec<InventoryFileRow>("SELECT * FROM inventory_files ORDER BY uploaded_at, filename")
			.toArray()
			.map(rowToFile);

		const components: Component[] = [];
		// An advisory names a handful of packages; the cap only guards against abuse.
		for (const pkg of packages.slice(0, MAX_LOOKUP_PACKAGES)) {
			const rows = sql
				.exec<ComponentRow>(
					"SELECT ecosystem, name, version, source FROM components WHERE ecosystem = ? AND name = ? ORDER BY id",
					pkg.ecosystem,
					pkg.name,
				)
				.toArray();
			for (const row of rows) {
				components.push({
					ecosystem: row.ecosystem as Ecosystem, // only our own parsers write this column
					name: row.name,
					version: row.version,
					source: row.source,
				});
			}
		}
		return { files, components };
	}

	// Small overview for the UI header. Counts in SQL so the components
	// themselves never cross the RPC boundary.
	async getInventorySummary(): Promise<InventorySummary> {
		const sql = this.ctx.storage.sql;
		const files = sql
			.exec<InventoryFileRow>("SELECT * FROM inventory_files ORDER BY uploaded_at, filename")
			.toArray()
			.map(rowToFile);
		const componentCount = sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM components").one().n;
		const ecosystems = sql
			.exec<{ ecosystem: string }>("SELECT DISTINCT ecosystem FROM components ORDER BY ecosystem")
			.toArray()
			.map((row) => row.ecosystem);
		return { files, componentCount, ecosystems };
	}

	// ---- Triage runs ----
	// The Worker creates a run before starting its Workflow; the Workflow then
	// reports progress through these methods. Every update is safe to repeat:
	// a final run (complete or failed) never changes again, and a status never
	// moves backwards. So a Workflow step that runs twice does no harm.

	async createRun(runId: string, vulnId: string): Promise<void> {
		const sql = this.ctx.storage.sql;
		const now = new Date().toISOString();
		sql.exec(
			"INSERT OR IGNORE INTO runs (run_id, vuln_id, status, created_at, updated_at) VALUES (?, ?, 'queued', ?, ?)",
			runId,
			vulnId,
			now,
			now,
		);
		// Keep only the newest MAX_STORED_RUNS runs.
		sql.exec(
			"DELETE FROM runs WHERE rowid NOT IN (SELECT rowid FROM runs ORDER BY rowid DESC LIMIT ?)",
			MAX_STORED_RUNS,
		);
	}

	private currentStatus(runId: string): RunStatus | null {
		const row = this.ctx.storage.sql
			.exec<{ status: string }>("SELECT status FROM runs WHERE run_id = ?", runId)
			.toArray()[0];
		return row ? (row.status as RunStatus) : null;
	}

	async setRunStatus(runId: string, status: RunStatus, error: string | null = null): Promise<void> {
		const current = this.currentStatus(runId);
		if (current === null || !canMoveTo(current, status)) return;
		this.ctx.storage.sql.exec(
			"UPDATE runs SET status = ?, error = ?, updated_at = ? WHERE run_id = ?",
			status,
			status === "failed" ? error : null,
			new Date().toISOString(),
			runId,
		);
	}

	// Stores the deterministic verdict and marks the run "verdict_ready".
	async saveVerdict(runId: string, result: TriageResult): Promise<void> {
		const current = this.currentStatus(runId);
		if (current === null || isFinal(current)) return;
		this.ctx.storage.sql.exec(
			"UPDATE runs SET status = 'verdict_ready', result = ?, updated_at = ? WHERE run_id = ?",
			JSON.stringify(result),
			new Date().toISOString(),
			runId,
		);
	}

	// explanation must be null unless status is "ok" (rejected text is not stored).
	async saveExplanation(
		runId: string,
		status: ExplanationStatus,
		explanation: string | null,
		issues: string[],
	): Promise<void> {
		const current = this.currentStatus(runId);
		if (current === null || isFinal(current)) return;
		this.ctx.storage.sql.exec(
			"UPDATE runs SET explanation_status = ?, explanation = ?, explanation_issues = ?, updated_at = ? WHERE run_id = ?",
			status,
			status === "ok" ? explanation : null,
			JSON.stringify(issues),
			new Date().toISOString(),
			runId,
		);
	}

	// Marks the run complete and adds the short summary to the chat, in one
	// transaction. If the run is already final, nothing happens, so a repeated
	// "finish" step cannot post the summary twice.
	async finishRun(runId: string, chatMessage: string): Promise<void> {
		const current = this.currentStatus(runId);
		if (current === null || isFinal(current)) return;
		this.ctx.storage.transactionSync(() => {
			this.ctx.storage.sql.exec(
				"UPDATE runs SET status = 'complete', updated_at = ? WHERE run_id = ?",
				new Date().toISOString(),
				runId,
			);
			this.insertMessage("assistant", chatMessage);
		});
	}

	async getRun(runId: string): Promise<RunView | null> {
		const row = this.ctx.storage.sql.exec<RunRow>("SELECT * FROM runs WHERE run_id = ?", runId).toArray()[0];
		return row ? rowToRun(row) : null;
	}

	// The newest `limit` runs, oldest first.
	async listRuns(limit = 20): Promise<RunView[]> {
		const safeLimit = Math.min(Math.max(Math.floor(limit), 1), MAX_STORED_RUNS);
		const rows = this.ctx.storage.sql
			.exec<RunRow>("SELECT * FROM runs ORDER BY rowid DESC LIMIT ?", safeLimit)
			.toArray();
		return rows.reverse().map(rowToRun);
	}

	// Deletes all stored data for this session. For SQLite-backed objects,
	// deleteAll() removes the whole database, tables included.
	async reset(): Promise<void> {
		await this.ctx.storage.deleteAll();
		// This object may stay in memory and get more calls, so recreate the empty tables.
		this.createTables();
	}
}
