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

// ---- Rule 4: no version numbers that are not in the result ----
//
// Rule: every version-like token in the text must appear in the result, as a
// fixed version, an installed version, or inside a finding's evidence string
// (which holds the advisory's range bounds). This catches an invented
// "upgrade to 9.9.9" without having to parse the sentence around it.
// Version-like = digits, a dot, digits, then more dot or suffix parts:
// 6.5.3, 1.0.0-beta.1, 2.11.3rc1. CVE IDs (CVE-2022-24999) have no dot, so
// they never match. Tokens right after "CVSS" (CVSS:3.1) are skipped.
const VERSION_TOKEN = /(?<![\w.])v?(\d+\.\d+(?:\.\d+)*(?:[-+.]?[a-z0-9]+)*)(?![\w])/gi;

function versionTokens(text: string): string[] {
	const tokens: string[] = [];
	for (const m of text.matchAll(VERSION_TOKEN)) {
		const before = text.slice(Math.max(0, (m.index ?? 0) - 6), m.index);
		if (/cvss[: v]*$/i.test(before)) continue;
		tokens.push(m[1].toLowerCase());
	}
	return tokens;
}

function unknownVersions(result: TriageResult, text: string): string[] {
	const allowed = new Set<string>();
	for (const f of result.findings) {
		for (const v of f.fixedVersions) allowed.add(v.toLowerCase().replace(/^v/, ""));
		if (f.installedVersion) allowed.add(f.installedVersion.toLowerCase().replace(/^v/, ""));
		for (const v of versionTokens(f.evidence)) allowed.add(v);
	}
	const bad = [...new Set(versionTokens(text))].filter((v) => !allowed.has(v));
	return bad.map((v) => `mentions version ${v.slice(0, 40)}, which is not in the triage result`);
}

// ---- Main check ----

export function checkExplanation(result: TriageResult, text: string): GuardResult {
	if (text.trim() === "") return { ok: false, reasons: ["explanation is empty"] };
	if (text.length > MAX_EXPLANATION_CHARS) {
		return { ok: false, reasons: [`explanation is longer than ${MAX_EXPLANATION_CHARS} characters`] };
	}
	const reasons = [...contradictions(result, text), ...unknownUrls(result, text), ...unknownVersions(result, text)];
	return { ok: reasons.length === 0, reasons };
}
