import { DurableObject } from "cloudflare:workers";

// Keep storage small: only the newest messages per session are kept.
const MAX_STORED_MESSAGES = 50;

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

	// Deletes all stored data for this session. For SQLite-backed objects,
	// deleteAll() removes the whole database, tables included.
	async reset(): Promise<void> {
		await this.ctx.storage.deleteAll();
		// This object may stay in memory and get more calls, so recreate the empty table.
		this.createTables();
	}
}
