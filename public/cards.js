// Result cards for vulnerability checks.
// app.js creates an <article> per run and calls renderRunCard() each time the
// run changes. Both files are classic scripts, so the functions below are
// globals; their names start with "card" or "renderRunCard" to avoid clashes.
// SECURITY: every value comes from the server, and parts of it (summary,
// explanation, references) come from untrusted advisory text or the LLM.
// Everything is built with createElement + textContent, never parsed as HTML.
"use strict";

const CARD_MAX_LINKS = 10;

// Badge text and a short meaning for each verdict. The word is always shown,
// so the verdict never depends on color alone.
const CARD_VERDICTS = {
	AFFECTED: "an installed version is in a vulnerable range.",
	NOT_AFFECTED: "the package is installed, but outside every vulnerable range.",
	NOT_PRESENT: "the package is not in your complete lockfile.",
	UNKNOWN: "the evidence is not enough to decide. Do not treat this as safe.",
};

// Status line while the check is still working.
const CARD_STATUS_TEXT = {
	queued: "Queued. Waiting to start...",
	running: "Looking up the advisory and matching it against your inventory...",
};

// ---- Small helpers ----

// Create an element with an optional class and text.
function cardEl(tag, className, text) {
	const el = document.createElement(tag);
	if (className) el.className = className;
	if (text !== undefined) el.textContent = String(text);
	return el;
}

function cardStr(value) {
	return typeof value === "string" ? value : "";
}

// Keep only the strings from a value that should be a string array.
function cardStrings(value) {
	return Array.isArray(value) ? value.filter((v) => typeof v === "string") : [];
}

// Unknown or missing verdicts are shown as UNKNOWN, never as a safe verdict.
function cardVerdict(value) {
	return Object.hasOwn(CARD_VERDICTS, value) ? value : "UNKNOWN";
}

// A verdict badge: real text inside a colored box.
function cardBadge(verdict) {
	return cardEl("span", "badge badge-" + verdict.toLowerCase().replace("_", "-"), verdict);
}

// Return a parsed http(s) URL, or null for anything else (javascript:, data:, junk).
function cardSafeUrl(text) {
	try {
		const url = new URL(text);
		return url.protocol === "http:" || url.protocol === "https:" ? url : null;
	} catch {
		return null;
	}
}

// ---- Card sections ----

function cardVerdictLine(result) {
	const verdict = cardVerdict(result.overall);
	const line = cardEl("p", "verdict-line");
	line.append(cardBadge(verdict), cardEl("span", "verdict-meaning", CARD_VERDICTS[verdict]));
	return line;
}

// The AI explanation. Its text is shown ONLY when the server accepted it (status "ok").
function cardExplanation(run) {
	const box = cardEl("section", "explanation");
	box.append(cardEl("h3", "explanation-label", "AI explanation (does not affect the verdict)"));

	const status = run.explanationStatus;
	if (status === "ok" && typeof run.explanation === "string") {
		box.append(cardEl("p", "explanation-text", run.explanation));
	} else if (status === "rejected") {
		box.append(cardEl("p", "muted", "The AI explanation was withheld because it did not match the computed result."));
	} else if (status === "failed") {
		box.append(cardEl("p", "muted", "The AI explanation is unavailable."));
	} else {
		box.append(cardEl("p", "muted", "Explaining..."));
	}
	return box;
}

// Text for the "Installed" column.
function cardInstalled(finding) {
	if (typeof finding.installedVersion === "string") return finding.installedVersion;
	return finding.source === null ? "not installed" : "version not pinned";
}

// "Upgrade to" column (decision 20): the fix for the range this copy is in.
// Only AFFECTED copies get one; the others show a dash.
function cardUpgrade(finding) {
	if (cardVerdict(finding.verdict) !== "AFFECTED") return "-";
	return typeof finding.recommendedUpgrade === "string" ? finding.recommendedUpgrade : "no fixed version listed";
}

function cardFindingsTable(findings) {
	// The wrapper scrolls sideways on narrow screens. tabindex lets keyboard
	// users scroll it too, and role + label tell screen readers what it is.
	const wrap = cardEl("div", "table-wrap");
	wrap.tabIndex = 0;
	wrap.setAttribute("role", "region");
	wrap.setAttribute("aria-label", "Findings");

	const table = cardEl("table", "findings");
	const headRow = table.createTHead().insertRow();
	for (const name of ["Package", "Installed", "Verdict", "Upgrade to", "Evidence", "All fixed versions", "Source"]) {
		const th = cardEl("th", "", name);
		th.scope = "col";
		headRow.append(th);
	}

	const body = table.createTBody();
	for (const f of findings) {
		if (!f || typeof f !== "object") continue;
		const row = body.insertRow();
		const fixed = cardStrings(f.fixedVersions);
		row.insertCell().textContent = cardStr(f.ecosystem) + " " + cardStr(f.package);
		row.insertCell().textContent = cardInstalled(f);
		row.insertCell().append(cardBadge(cardVerdict(f.verdict)));
		row.insertCell().textContent = cardUpgrade(f);
		row.insertCell().textContent = cardStr(f.evidence);
		row.insertCell().textContent = fixed.length > 0 ? fixed.join(", ") : "no fix listed";
		row.insertCell().textContent = typeof f.source === "string" ? f.source : "not in inventory";
	}
	wrap.append(table);
	return wrap;
}

function cardList(items) {
	const list = cardEl("ul", "card-list");
	for (const item of items) list.append(cardEl("li", "", item));
	return list;
}

// Reference links: only http(s), at most CARD_MAX_LINKS, opened in a new tab.
function cardReferences(urls) {
	const list = cardEl("ul", "card-list references");
	let shown = 0;
	for (const text of urls) {
		if (shown >= CARD_MAX_LINKS) break;
		const url = cardSafeUrl(text);
		if (!url) continue;
		const a = cardEl("a", "", text);
		a.href = url.href;
		a.rel = "noopener noreferrer"; // the new tab cannot control this page or see where it came from
		a.target = "_blank";
		const li = cardEl("li");
		li.append(a);
		list.append(li);
		shown++;
	}
	return shown > 0 ? list : null;
}

// Everything that comes from the TriageResult.
function cardResult(run, result) {
	const parts = [cardVerdictLine(result)];

	if (typeof result.withdrawn === "string") {
		parts.push(cardEl("p", "banner banner-warning", "Advisory withdrawn on " + result.withdrawn + ". Verdicts are still shown."));
	}
	if (typeof result.lookupError === "string") {
		parts.push(cardEl("p", "banner banner-error", "Advisory lookup problem: " + result.lookupError));
	}
	if (cardStr(result.summary)) parts.push(cardEl("p", "summary", result.summary));

	const severity = cardStrings(result.severity);
	if (severity.length > 0) parts.push(cardEl("p", "small", "Severity: " + severity.join(", ")));

	parts.push(cardExplanation(run));

	const findings = Array.isArray(result.findings) ? result.findings : [];
	parts.push(cardEl("h3", "", "Findings"));
	parts.push(findings.length > 0 ? cardFindingsTable(findings) : cardEl("p", "muted", "No findings."));

	const gaps = cardStrings(result.coverageGaps);
	if (gaps.length > 0) parts.push(cardEl("h3", "", "Not checked"), cardList(gaps));

	if (cardStr(result.note)) parts.push(cardEl("p", "note", result.note));

	const records = cardStrings(result.recordsUsed);
	if (records.length > 0) parts.push(cardEl("p", "small", "Records used: " + records.join(", ")));

	const links = cardReferences(cardStrings(result.references));
	if (links) parts.push(cardEl("h3", "", "References"), links);

	return parts;
}

// ---- Public API used by app.js ----

// A short string that changes only when something visible changes.
// app.js re-renders a card only when this changes, so screen readers
// (the message list is an aria-live region) are not flooded on every poll.
function runCardSignature(run, timedOut) {
	return [run.status, run.explanationStatus, run.result ? "r" : "-", timedOut ? "t" : "-"].join("|");
}

// Replace the contents of an <article> with the current state of one run.
// run: the object from GET /api/runs/<id>. timedOut: polling gave up.
function renderRunCard(article, run, timedOut) {
	const vulnId = cardStr(run.vulnId) || "Unknown ID";
	article.className = "card";
	article.setAttribute("aria-label", "Check result for " + vulnId);

	const parts = [cardEl("h2", "card-title", vulnId)];
	const result = run.result && typeof run.result === "object" ? run.result : null;

	if (run.status === "failed") {
		parts.push(cardEl("p", "banner banner-error", "This check failed: " + (cardStr(run.error) || "unknown error.")));
	} else if (!result) {
		parts.push(cardEl("p", "card-status", CARD_STATUS_TEXT[run.status] || "Working..."));
	}

	if (result) parts.push(...cardResult(run, result));

	if (timedOut) {
		parts.push(cardEl("p", "banner banner-warning", "Still running after 90 seconds. Reload the page later to see the result."));
	}
	article.replaceChildren(...parts);
}
