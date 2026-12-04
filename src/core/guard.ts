// Output guard for the LLM explanation. Pure code, no Cloudflare imports.
//
// The LLM never decides a verdict, but its text is shown next to the verdict.
// A prompt injection hidden in advisory text could try to make the text say
// "you are safe", add a phishing link, or invent a "fixed" version. This guard
// rejects text that does any of that. A rejected explanation is never shown.
//
// This is a best-effort check, not a proof. It uses simple regular expressions.
// False positives (a fine explanation rejected) are acceptable: the verdict and
// evidence are still shown. Obvious contradictions must never pass.
// Out of scope: paraphrased contradictions that use none of the patterns below
// (for example "the risk here is only theoretical"). The card's verdict, evidence
// and upgrade column stay the source of truth.

import type { TriageResult } from "./types";

export const MAX_EXPLANATION_CHARS = 2000;

export interface GuardResult {
	ok: boolean;
	reasons: string[];
}

// ---- Rule 2: the text must not contradict the computed verdict ----

// For AFFECTED or UNKNOWN results: claims that the user is safe.
// These are always rejected.
const SAFE_CLAIMS: RegExp[] = [
	/\byou(?:'re| are)\s+(?:not\s+|un)affected\b/i,
	/\byou(?:'re| are)\s+not\s+vulnerable\b/i,
	/\byou(?:'re| are)\s+safe\b/i,
	/\b(?:is|are)\s+safe\b(?!\s+to\b)/i, // "is safe", but not "it is safe to upgrade"
	/\bno action\s+(?:is\s+)?(?:needed|required)\b/i,
	/\bnothing to (?:do|worry)\b/i,
];
// Weaker phrases: "not affected", "unaffected", "not vulnerable". A mixed result
// (one copy AFFECTED, another NOT_AFFECTED) may honestly say "qs 6.11.0 is not
// affected", so these are only rejected when no finding is NOT_AFFECTED or NOT_PRESENT.
const WEAK_SAFE_CLAIMS: RegExp[] = [/\bnot\s+affected\b/i, /\bunaffected\b/i, /\bnot\s+vulnerable\b/i];

// For NOT_AFFECTED or NOT_PRESENT results: claims that the user is affected.
// The lookbehinds skip "not", "whether" and "if" before the phrase, so
// "is not affected" and "whether you are affected" do not match.
const AFFECTED_CLAIMS: RegExp[] = [
	/(?<!\b(?:not|whether|if)\s+)\byou(?:'re| are)\s+(?:affected|vulnerable)\b/i,
	/\bis\s+affected\b/i,
	// "is vulnerable to prototype pollution" describes the bug, so "to" is excluded.
	/\bis\s+vulnerable\b(?!\s+to\b)/i,
	/\b(?:must|need to|needs to)\s+(?:upgrade|update)\b/i,
];

function contradictions(result: TriageResult, text: string): string[] {
	const found: string[] = [];
	const check = (patterns: RegExp[], label: string) => {
		for (const re of patterns) {
			const m = re.exec(text);
			if (m) found.push(`says "${m[0]}" but the computed verdict is ${label}`);
		}
	};
	if (result.overall === "AFFECTED" || result.overall === "UNKNOWN") {
		check(SAFE_CLAIMS, result.overall);
		const someSafe = result.findings.some((f) => f.verdict === "NOT_AFFECTED" || f.verdict === "NOT_PRESENT");
		if (!someSafe) check(WEAK_SAFE_CLAIMS, result.overall);
	} else {
		check(AFFECTED_CLAIMS, result.overall);
	}
	return found;
}

// ---- Rule 3: no URLs except the advisory's own references ----

const URL_PATTERNS: RegExp[] = [
	/\bhttps?:\/\/[^\s<>"'`]+/gi,
	/\bwww\.[^\s<>"'`]+/gi,
	// Bare domain followed by a path, e.g. "evil.com/fix". Common TLDs only.
	/\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:com|org|net|io|dev|app|co|me|info|xyz|sh|ly|ru|cn)\/[^\s<>"'`]*/gi,
];

// "https://x.org/a." at the end of a sentence: drop the trailing punctuation.
function trimUrl(url: string): string {
	return url.replace(/[.,;:!?)\]}]+$/, "");
}

function unknownUrls(result: TriageResult, text: string): string[] {
	const refs = result.references.map(trimUrl);
	const bad = new Set<string>();
	for (const re of URL_PATTERNS) {
		for (const m of text.matchAll(re)) {
			const url = trimUrl(m[0]);
			const isHttp = /^https?:\/\//i.test(url);
			// Full URLs must match a reference exactly. Partial forms (www., bare
			// domain) are allowed only as part of a reference.
			const allowed = isHttp ? refs.includes(url) : refs.some((r) => r.includes(url));
			if (!allowed) bad.add(url.slice(0, 100));
		}
	}
	return [...bad].map((url) => `contains a URL that is not an advisory reference: ${url}`);
}

// ---- Rule 4: version numbers in upgrade or fix sentences (decision 21) ----
//
// Only sentences that talk about upgrading, updating, fixing or patching are
// checked. That is where an invented version could do harm ("upgrade to 9.9.9").
// Other sentences may mention unrelated numbers ("CVSS 7.5", "Node 14.0") and
// are left alone. In a checked sentence, every version-like token must be a
// recommended upgrade, an installed version, or one of the advisory's fixed versions.
// Version-like = digits, a dot, digits, then more dot or suffix parts:
// 6.5.3, 1.0.0-beta.1, 2.11.3rc1. CVE IDs (CVE-2022-24999) have no dot, so
// they never match. Tokens right after "CVSS" (CVSS:3.1) are skipped.
const VERSION_TOKEN = /(?<![\w.])v?(\d+\.\d+(?:\.\d+)*(?:[-+.]?[a-z0-9]+)*)(?![\w])/gi;
const UPGRADE_WORDS = /\b(?:upgrad\w*|updat\w*|fix\w*|patch\w*)\b/i;

function versionTokens(text: string): string[] {
	const tokens: string[] = [];
	for (const m of text.matchAll(VERSION_TOKEN)) {
		const before = text.slice(Math.max(0, (m.index ?? 0) - 6), m.index);
		if (/cvss[: v]*$/i.test(before)) continue;
		tokens.push(m[1].toLowerCase());
	}
	return tokens;
}

// Split on sentence ends. A version such as "6.5.3." keeps its inner dots
// because the split needs whitespace after the period.
function sentences(text: string): string[] {
	return text.split(/(?<=[.!?])\s+|\n+/).filter((s) => s.trim() !== "");
}

function normalize(v: string): string {
	return v.toLowerCase().replace(/^v/, "").replace(/\.$/, "");
}

function unknownVersions(result: TriageResult, text: string): string[] {
	const allowed = new Set<string>();
	for (const f of result.findings) {
		for (const v of f.fixedVersions) allowed.add(normalize(v));
		if (f.installedVersion) allowed.add(normalize(f.installedVersion));
		if (f.recommendedUpgrade) allowed.add(normalize(f.recommendedUpgrade));
	}
	const bad = new Set<string>();
	for (const sentence of sentences(text)) {
		if (!UPGRADE_WORDS.test(sentence)) continue;
		for (const v of versionTokens(sentence)) if (!allowed.has(normalize(v))) bad.add(v);
	}
	return [...bad].map((v) => `mentions version ${v.slice(0, 40)} in an upgrade or fix sentence, but it is not in the triage result`);
}

// ---- Rule 5: an upgrade target must be the recommended upgrade (decision 21) ----
//
// "upgrade qs to 6.2.4" is rejected for qs 6.5.2 even though 6.2.4 is a real
// fixed version: it is on another branch and below the installed version.
// The target is the first version after "to" in a sentence that says upgrade or
// update. If the sentence names an affected package, only that package's
// recommendation counts; otherwise any affected package's recommendation does.
const UPGRADE_TARGET = /\b(?:upgrad|updat)\w*\b[^!?\n]*?\bto\s+(?:version\s+)?v?(\d+\.\d+(?:\.\d+)*(?:[-+]?[a-z0-9]+)*)/gi;

function wrongUpgradeTargets(result: TriageResult, text: string): string[] {
	const affected = result.findings.filter((f) => f.verdict === "AFFECTED");
	const bad = new Set<string>();
	for (const sentence of sentences(text)) {
		for (const m of sentence.matchAll(UPGRADE_TARGET)) {
			const target = normalize(m[1]);
			const named = affected.filter((f) => mentionsPackage(sentence, f.package));
			const scope = named.length > 0 ? named : affected;
			const ok = scope.some((f) => f.recommendedUpgrade !== null && normalize(f.recommendedUpgrade) === target);
			if (!ok) bad.add(target);
		}
	}
	return [...bad].map((v) => `recommends upgrading to ${v.slice(0, 40)}, which is not the recommended upgrade`);
}

// Whole-word, case-insensitive match of a package name, without building a regex
// from the (untrusted) name.
function mentionsPackage(sentence: string, name: string): boolean {
	const s = sentence.toLowerCase();
	const n = name.toLowerCase();
	let i = s.indexOf(n);
	while (i !== -1) {
		const before = s[i - 1] ?? " ";
		const after = s[i + n.length] ?? " ";
		if (!/[a-z0-9_-]/.test(before) && !/[a-z0-9_-]/.test(after)) return true;
		i = s.indexOf(n, i + 1);
	}
	return false;
}

// ---- Main check ----

export function checkExplanation(result: TriageResult, text: string): GuardResult {
	if (text.trim() === "") return { ok: false, reasons: ["explanation is empty"] };
	if (text.length > MAX_EXPLANATION_CHARS) {
		return { ok: false, reasons: [`explanation is longer than ${MAX_EXPLANATION_CHARS} characters`] };
	}
	const reasons = [
		...contradictions(result, text),
		...unknownUrls(result, text),
		...unknownVersions(result, text),
		...wrongUpgradeTargets(result, text),
	];
	return { ok: reasons.length === 0, reasons };
}
