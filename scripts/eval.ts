// Small end-to-end check of the deterministic engine against the real OSV API.
// Run with: npm run eval
//
// For each case in eval/cases.json: parse the inventory, look up the advisory on
// OSV (with alias following), run triage, and compare with the expected values.
// The expected values were written from the human-facing advisory pages (URL and
// quoted text in the cases file), not from this app's output.
// No LLM is called. Exits with code 1 if any case fails.

import { readFileSync } from "node:fs";
import { triage } from "../src/core/match";
import { resolveAdvisory } from "../src/core/osv";
import { parseInventory } from "../src/core/parsers";

interface EvalCase {
	name: string;
	vulnId: string;
	inventory: { filename: string; content: string };
	expect: { overall: string; package: string; verdict: string; upgrade: string | null };
	source: { url: string; affected: string; patched: string };
}

const { cases } = JSON.parse(readFileSync("eval/cases.json", "utf8")) as { cases: EvalCase[] };

let failures = 0;
const rows: string[][] = [];
for (const c of cases) {
	const parsed = parseInventory(c.inventory.filename, c.inventory.content);
	const resolved = await resolveAdvisory(c.vulnId);
	const result = triage(c.vulnId, resolved, { files: [parsed.file], components: parsed.components });
	const finding = result.findings.find((f) => f.package.toLowerCase() === c.expect.package);

	const actual = {
		overall: result.overall,
		verdict: finding?.verdict ?? "(no finding)",
		upgrade: finding?.recommendedUpgrade ?? null,
	};
	const pass =
		actual.overall === c.expect.overall && actual.verdict === c.expect.verdict && actual.upgrade === c.expect.upgrade;
	if (!pass) failures++;

	rows.push([
		pass ? "PASS" : "FAIL",
		c.name,
		c.vulnId,
		`${c.expect.verdict} / ${c.expect.upgrade ?? "-"}`,
		`${actual.verdict} / ${actual.upgrade ?? "-"}`,
		result.lookupError ?? finding?.evidence.slice(0, 90) ?? "",
	]);
}

// Plain-text table: pad each column to its widest cell.
const header = ["Result", "Case", "ID", "Expected (verdict / upgrade)", "Actual", "Evidence"];
const table = [header, ...rows];
const widths = header.map((_, i) => Math.max(...table.map((r) => r[i].length)));
for (const r of table) console.log(r.map((cell, i) => cell.padEnd(widths[i])).join("  "));
console.log(`\n${cases.length - failures} of ${cases.length} cases passed.`);
process.exit(failures > 0 ? 1 : 0);
