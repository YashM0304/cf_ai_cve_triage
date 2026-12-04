// Chat helpers: finding vulnerability IDs in a message, the fixed reply that
// starts a lookup, and the small context block added to normal chat.
// Pure code, no Cloudflare imports.

import { isValidVulnId } from "./osv";
import type { InventoryFile, RunView } from "./types";

export const MAX_IDS_PER_MESSAGE = 3;

// Loose candidates only. Every match is checked again with the strict
// isValidVulnId before it is used. "CVE-../../x" has no digits after "CVE-",
// so it never matches and the message goes to normal chat.
const CANDIDATE_ID = /\b(?:CVE-\d{4}-\d{4,7}|GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}|PYSEC-\d{4}-\d{1,6})\b/gi;

// Returns the normalized, deduplicated IDs in the order they appear, at most 3.
export function extractVulnIds(message: string): string[] {
	const ids: string[] = [];
	for (const match of message.matchAll(CANDIDATE_ID)) {
		const id = isValidVulnId(match[0]); // also normalizes case
		if (id !== null && !ids.includes(id)) ids.push(id);
		if (ids.length === MAX_IDS_PER_MESSAGE) break;
	}
	return ids;
}

// Deterministic reply stored when a lookup starts.
// One ID: "Checking A against your inventory..."
// Two: "Checking A and B ..."; three: "Checking A, B and C ...".
export function lookupReply(ids: string[]): string {
	const list = ids.length <= 1 ? ids.join("") : `${ids.slice(0, -1).join(", ")} and ${ids[ids.length - 1]}`;
	return `Checking ${list} against your inventory...`;
}

// Same fields as the session's InventorySummary.
export interface InventoryOverview {
	files: InventoryFile[];
	componentCount: number;
	ecosystems: string[];
}

function clip(text: string, max: number): string {
	return text.length > max ? `${text.slice(0, max)}...` : text;
}

// One line per recent run: ID, overall verdict, and the AFFECTED copies with
// installed and fixed versions. Built only from computed result fields; the
// advisory's summary and details are never included.
export function runContextLine(run: RunView): string {
	if (run.result === null) return `${run.vulnId}: no verdict yet (status ${run.status})`;
	const affected = run.result.findings
		.filter((f) => f.verdict === "AFFECTED")
		.slice(0, 5)
		.map((f) => {
			// Decision 20: the one upgrade that fits this copy, not every fixed version.
			const fixed = f.recommendedUpgrade !== null ? `upgrade to ${f.recommendedUpgrade}` : "no fixed version listed";
			return `${clip(f.package, 80)} ${f.installedVersion ?? "unpinned"} (${fixed})`;
		});
	return `${run.vulnId}: ${run.result.overall}${affected.length > 0 ? `; affected: ${affected.join("; ")}` : ""}`;
}

// Compact context appended to the system prompt for normal chat.
export function buildChatContext(inventory: InventoryOverview, recentRuns: RunView[]): string {
	const lines: string[] = ["Session context (from the app, not from the user):"];
	if (inventory.files.length === 0) {
		lines.push("Inventory: none uploaded.");
	} else {
		const files = inventory.files
			.map((f) => `${f.filename} (${f.format}, ${f.complete ? "complete" : "may miss indirect dependencies"}, ${f.componentCount} components)`)
			.join("; ");
		lines.push(`Inventory: ${files}. Total ${inventory.componentCount} components; ecosystems: ${inventory.ecosystems.join(", ") || "none"}.`);
	}
	if (recentRuns.length > 0) {
		lines.push("Recent lookups (computed verdicts):");
		for (const run of recentRuns) lines.push(`- ${runContextLine(run)}`);
	}
	return lines.join("\n");
}
