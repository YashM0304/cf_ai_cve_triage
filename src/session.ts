import { DurableObject } from "cloudflare:workers";
import type { Component, Ecosystem, Inventory, InventoryFile } from "./core/types";

// Keep storage small: only the newest messages per session are kept.
const MAX_STORED_MESSAGES = 50;
// Each upload is capped at 2 MB by the Worker; this caps how many files one session holds.
export const MAX_INVENTORY_FILES = 10;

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

// saveInventory returns this instead of throwing, so the Worker can show a clear 409.
export type SaveInventoryResult = { ok: true } | { ok: false; error: string };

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
	}

	// Public methods are RPC methods: the Worker calls them directly on the stub.
	async addMessage(role: Role, content: string): Promise<void> {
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

	// Stores one parsed file, replacing any earlier upload with the same filename.
	async saveInventory(file: InventoryFile, components: Component[]): Promise<SaveInventoryResult> {
		const sql = this.ctx.storage.sql;

		// Count the other files already stored, to enforce the per-session cap.
		const others = sql
			.exec<{ n: number }>("SELECT COUNT(*) AS n FROM inventory_files WHERE filename != ?", file.filename)
			.one().n;
		if (others >= MAX_INVENTORY_FILES) {
			return { ok: false, error: `A session can hold at most ${MAX_INVENTORY_FILES} files. Start a new session to upload more.` };
		}

		// transactionSync runs the closure as one SQLite transaction: either every
		// delete and insert happens, or none do. A failure halfway cannot leave
		// a file row that points at half of its components.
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
		return { ok: true };
	}

	// Every stored file and component. Used by triage.
	async getInventory(): Promise<Inventory> {
		const sql = this.ctx.storage.sql;
		const files = sql
			.exec<InventoryFileRow>("SELECT * FROM inventory_files ORDER BY uploaded_at, filename")
			.toArray()
			.map(rowToFile);
		const components = sql
			.exec<ComponentRow>("SELECT ecosystem, name, version, source FROM components ORDER BY id")
			.toArray()
			.map((row) => ({
				ecosystem: row.ecosystem as Ecosystem, // only our own parsers write this column
				name: row.name,
				version: row.version,
				source: row.source,
			}));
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

	// Deletes all stored data for this session. For SQLite-backed objects,
	// deleteAll() removes the whole database, tables included.
	async reset(): Promise<void> {
		await this.ctx.storage.deleteAll();
		// This object may stay in memory and get more calls, so recreate the empty tables.
		this.createTables();
	}
}
