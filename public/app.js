// Chat UI for the CVE Triage Assistant.
// Loaded as a classic script with "defer", so the DOM is ready when this runs.
// cards.js loads first and provides renderRunCard() and runCardSignature().
// SECURITY: all message text is shown with textContent, never parsed as HTML.
"use strict";

const SESSION_KEY = "cveTriageSessionId";
const MAX_LEN = 2000;
// Same limit the server enforces (decision 18: keeps parsing inside the free
// plan's CPU budget).
const MAX_UPLOAD_BYTES = 150 * 1024;
const MAX_UPLOAD_LABEL = "150 KB";
const MAX_WARNINGS_SHOWN = 5;
const POLL_INTERVAL_MS = 1500;
const POLL_TIMEOUT_MS = 90 * 1000;
// Strict UUID v4 shape (the version digit is 4, the variant digit is 8, 9, a or b).
const UUID_V4 = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

const messagesEl = document.getElementById("messages");
const thinkingEl = document.getElementById("thinking");
const form = document.getElementById("chat-form");
const input = document.getElementById("message-input");
const sendBtn = document.getElementById("send-btn");
const newSessionBtn = document.getElementById("new-session-btn");
const uploadBtn = document.getElementById("upload-btn");
const sampleBtn = document.getElementById("sample-btn");
const fileInput = document.getElementById("file-input");
const inventorySummaryEl = document.getElementById("inventory-summary");
const inventoryHintEl = document.getElementById("inventory-hint");

let sessionId = loadOrCreateSessionId();
let busy = false;
// Active polls, keyed by runId. Each entry: { article, vulnId, deadline, timer, signature }.
const polls = new Map();

// ---- Session ID ----

// Reuse the stored ID if it is a valid UUID v4, otherwise make a new one.
function loadOrCreateSessionId() {
	let id = null;
	try {
		id = localStorage.getItem(SESSION_KEY);
	} catch {
		// localStorage can be blocked (for example in some private modes). Use a fresh ID.
	}
	if (!id || !UUID_V4.test(id)) {
		id = crypto.randomUUID();
		saveSessionId(id);
	}
	return id;
}

function saveSessionId(id) {
	try {
		localStorage.setItem(SESSION_KEY, id);
	} catch {
		// Not fatal: the chat still works, it just will not survive a reload.
	}
}

// ---- Rendering ----

const LABELS = { user: "You", assistant: "Assistant", info: "Inventory", error: "Error" };

// True when the list is scrolled (nearly) to the bottom.
function isNearBottom() {
	return messagesEl.scrollHeight - messagesEl.scrollTop - messagesEl.clientHeight < 80;
}

// Add one message bubble. kind is "user", "assistant", "info" or "error".
function addMessage(kind, text) {
	const item = document.createElement("div");
	item.className = "message message-" + kind;

	const label = document.createElement("span");
	label.className = "message-label";
	label.textContent = LABELS[kind] || "Error";

	const body = document.createElement("span");
	body.textContent = String(text); // text only, so any HTML in it is shown, not run

	item.append(label, body);
	messagesEl.append(item);
	messagesEl.scrollTop = messagesEl.scrollHeight; // keep the newest message in view
}

function clearMessages() {
	stopAllPolling();
	messagesEl.replaceChildren();
}

// Lock or unlock the controls while a request is in flight.
function setBusy(value) {
	busy = value;
	sendBtn.disabled = value;
	newSessionBtn.disabled = value;
	uploadBtn.disabled = value;
	sampleBtn.disabled = value;
	thinkingEl.hidden = !value;
	if (!value) input.focus();
}

// ---- API helpers ----

// Call the API and return parsed JSON. Throws an Error with a readable message on failure.
async function callApi(url, options) {
	let res;
	try {
		res = await fetch(url, options);
	} catch {
		throw new Error("Network error. Check your connection and try again.");
	}

	let data = null;
	try {
		data = await res.json();
	} catch {
		// Body was not JSON (for example an HTML error page). Handled below.
	}

	if (!res.ok) {
		const msg = data && typeof data.error === "string" ? data.error : "Request failed (HTTP " + res.status + ").";
		const err = new Error(msg);
		err.status = res.status; // lets polling tell "not found" apart from a passing failure
		throw err;
	}
	if (data === null) {
		throw new Error("Unexpected response from the server.");
	}
	return data;
}

function postJson(url, body) {
	return callApi(url, {
		method: "POST",
		headers: { "Content-Type": "application/json" },
		body: JSON.stringify(body),
	});
}

// ---- Actions ----

// Milliseconds since 1970 for an ISO timestamp. Missing or bad values sort last.
function timeOf(iso) {
	const t = Date.parse(iso);
	return Number.isNaN(t) ? Infinity : t;
}

// Rebuild the chat after a reload: messages and run cards in time order.
// A run card goes right after the messages created at or before it (on a tie
// the message comes first, so "Checking X..." sits above its card).
async function loadHistory() {
	setBusy(true);
	try {
		const query = "?sessionId=" + encodeURIComponent(sessionId);
		const [history, runData] = await Promise.all([callApi("/api/history" + query), callApi("/api/runs" + query)]);
		// Only known roles are rendered. Anything else is skipped.
		const messages = (Array.isArray(history.messages) ? history.messages : []).filter(
			(m) => m && (m.role === "user" || m.role === "assistant") && typeof m.content === "string",
		);
		const runs = (Array.isArray(runData.runs) ? runData.runs : []).filter((r) => r && typeof r.runId === "string");

		const deadline = Date.now() + POLL_TIMEOUT_MS; // measured from page load
		let next = 0; // index of the next message to show
		for (const run of runs) {
			while (next < messages.length && timeOf(messages[next].createdAt) <= timeOf(run.createdAt)) {
				addMessage(messages[next].role, messages[next].content);
				next++;
			}
			addRunCard(run, deadline);
		}
		for (; next < messages.length; next++) addMessage(messages[next].role, messages[next].content);
	} catch (err) {
		addMessage("error", "Could not load history: " + err.message);
	} finally {
		setBusy(false);
	}
}

// ---- Run cards and polling ----

function isFinished(run) {
	return run.status === "complete" || run.status === "failed";
}

// Add a card for a run, and poll it if it is not finished yet.
function addRunCard(run, deadline) {
	const stick = isNearBottom();
	const article = document.createElement("article");
	renderRunCard(article, run, false);
	messagesEl.append(article);
	if (stick) messagesEl.scrollTop = messagesEl.scrollHeight;
	if (isFinished(run)) return;

	const poll = { article, vulnId: run.vulnId, deadline, timer: 0, signature: runCardSignature(run, false) };
	polls.set(run.runId, poll);
	schedulePoll(run.runId, poll, 0); // first check right away
}

// Each run has its own chain of timeouts. The next request is scheduled only
// after the previous one finished, so requests never pile up.
function schedulePoll(runId, poll, delay) {
	poll.timer = setTimeout(() => pollRun(runId, poll), delay);
}

async function pollRun(runId, poll) {
	const sid = sessionId;
	let run = null;
	let stop = false;
	try {
		run = await callApi("/api/runs/" + encodeURIComponent(runId) + "?sessionId=" + encodeURIComponent(sid));
	} catch (err) {
		// 404 will not fix itself. Other errors (network, 5xx) are retried until the deadline.
		if (err.status === 404) {
			stop = true;
			run = { runId, vulnId: poll.vulnId, status: "failed", error: "this check was not found." };
		}
	}
	// Ignore the answer if this poll was cancelled meanwhile (new session, or stopped).
	if (polls.get(runId) !== poll || sid !== sessionId) return;

	const timedOut = Date.now() >= poll.deadline;
	if (run) updateCard(poll, run, timedOut && !isFinished(run));
	else if (timedOut) poll.article.append(timeoutNote());

	if (stop || timedOut || (run && isFinished(run))) {
		polls.delete(runId);
	} else {
		schedulePoll(runId, poll, POLL_INTERVAL_MS);
	}
}

// Re-render a card only when something visible changed (see runCardSignature).
function updateCard(poll, run, timedOut) {
	const signature = runCardSignature(run, timedOut);
	if (signature === poll.signature) return;
	poll.signature = signature;
	const stick = isNearBottom();
	renderRunCard(poll.article, run, timedOut);
	if (stick) messagesEl.scrollTop = messagesEl.scrollHeight;
}

// Used when the last poll failed and the deadline passed, so there is no fresh run to render.
function timeoutNote() {
	const p = document.createElement("p");
	p.className = "banner banner-warning";
	p.textContent = "Still running after 90 seconds. Reload the page later to see the result.";
	return p;
}

// Cancel every pending poll (used by "New session").
function stopAllPolling() {
	for (const poll of polls.values()) clearTimeout(poll.timer);
	polls.clear();
}

// ---- Inventory ----

// Text for the header, for example "Inventory: 2 files, 845 components (npm, PyPI)".
function describeSummary(data) {
	const files = Array.isArray(data.files) ? data.files.length : 0;
	if (files === 0) return "No inventory uploaded";
	const count = typeof data.componentCount === "number" ? data.componentCount : 0;
	const ecosystems = Array.isArray(data.ecosystems) ? data.ecosystems.filter((e) => typeof e === "string") : [];
	let text = "Inventory: " + files + (files === 1 ? " file, " : " files, ") + count + (count === 1 ? " component" : " components");
	if (ecosystems.length > 0) text += " (" + ecosystems.join(", ") + ")";
	return text;
}

async function refreshInventorySummary() {
	try {
		const data = await callApi("/api/inventory?sessionId=" + encodeURIComponent(sessionId));
		inventorySummaryEl.textContent = describeSummary(data);
		// Nudge the user to upload first: without an inventory most verdicts are UNKNOWN.
		inventoryHintEl.hidden = Array.isArray(data.files) && data.files.length > 0;
	} catch (err) {
		inventorySummaryEl.textContent = "Inventory: unavailable (" + err.message + ")";
		inventoryHintEl.hidden = true;
	}
}

// Chat line after a successful upload, for example
// "Loaded package-lock.json: 812 components (npm, complete)".
function describeUpload(file) {
	const coverage =
		file.format === "requirements"
			? "PyPI, incomplete: may not list indirect dependencies"
			: "npm, complete";
	const lines = ["Loaded " + file.filename + ": " + file.componentCount + " components (" + coverage + ")"];

	const warnings = Array.isArray(file.warnings) ? file.warnings : [];
	if (warnings.length > 0) {
		lines.push("Warnings (" + warnings.length + "):");
		for (const w of warnings.slice(0, MAX_WARNINGS_SHOWN)) {
			lines.push("- " + String(w));
		}
		if (warnings.length > MAX_WARNINGS_SHOWN) {
			lines.push("...and " + (warnings.length - MAX_WARNINGS_SHOWN) + " more");
		}
	}
	return lines.join("\n");
}

// Sends one file's text to the server. Throws with a readable message on failure.
async function uploadText(filename, content) {
	// The file goes as the raw request body, not wrapped in JSON, so the server
	// never has to decode a large JSON string. IDs go in the query string.
	const url = "/api/inventory?sessionId=" + encodeURIComponent(sessionId) + "&filename=" + encodeURIComponent(filename);
	const data = await callApi(url, {
		method: "POST",
		headers: { "Content-Type": "text/plain; charset=utf-8" },
		body: content,
	});
	if (!data.file || typeof data.file.filename !== "string") throw new Error("Unexpected response from the server.");
	addMessage("info", describeUpload(data.file));
}

async function uploadFile(file) {
	if (busy) return;
	if (file.size > MAX_UPLOAD_BYTES) {
		addMessage("error", file.name + " is too large (max " + MAX_UPLOAD_LABEL + "). Larger files would exceed the free plan's CPU limit; upload a smaller lockfile or split requirements files.");
		return;
	}
	setBusy(true);
	try {
		await uploadText(file.name, await file.text()); // read as UTF-8 text in the browser
	} catch (err) {
		addMessage("error", "Upload failed: " + err.message);
	} finally {
		setBusy(false);
	}
	await refreshInventorySummary();
}

// "Try a sample": uploads the two demo files served from /samples/, then
// suggests a first question. Same upload path as a real file.
const SAMPLE_FILES = ["package-lock.json", "requirements.txt"];
const SAMPLE_QUESTION = "Am I affected by CVE-2022-24999?";

async function loadSamples() {
	if (busy) return;
	setBusy(true);
	try {
		for (const name of SAMPLE_FILES) {
			const res = await fetch("/samples/" + name);
			if (!res.ok) throw new Error("could not load sample " + name);
			await uploadText(name, await res.text());
		}
		addMessage("info", "Sample loaded. Try: " + SAMPLE_QUESTION + "\nOther IDs to try: CVE-2024-22195 (Jinja2), CVE-2021-23337 (lodash).");
		input.value = SAMPLE_QUESTION; // ready to send with Enter
	} catch (err) {
		addMessage("error", "Sample failed: " + err.message);
	} finally {
		setBusy(false);
	}
	await refreshInventorySummary();
}

async function sendMessage() {
	if (busy) return;
	const message = input.value.trim();
	if (message.length === 0) return; // ignore empty or whitespace-only input
	if (message.length > MAX_LEN) {
		addMessage("error", "Message is too long (max " + MAX_LEN + " characters).");
		return;
	}

	addMessage("user", message);
	input.value = "";
	setBusy(true);
	try {
		const data = await postJson("/api/chat", { sessionId, message });
		if (typeof data.reply !== "string") throw new Error("Unexpected response from the server.");
		addMessage("assistant", data.reply);
		// One card per vulnerability check the server started. Each polls on its own.
		const runs = Array.isArray(data.runs) ? data.runs : [];
		for (const r of runs) {
			if (!r || typeof r.runId !== "string") continue;
			const run = { runId: r.runId, vulnId: r.vulnId, status: "queued", result: null, explanationStatus: "pending" };
			addRunCard(run, Date.now() + POLL_TIMEOUT_MS);
		}
	} catch (err) {
		addMessage("error", err.message);
	} finally {
		setBusy(false);
	}
}

// Reset the old session on the server, then always switch to a new ID.
// If the reset fails we still switch: the user asked for a clean start, and a
// new ID guarantees the old history is never shown or used again. The error
// line tells them the old data may still be stored on the server.
async function startNewSession() {
	if (busy) return;
	setBusy(true);
	let resetError = null;
	try {
		await postJson("/api/session/reset", { sessionId });
	} catch (err) {
		resetError = err.message;
	}

	sessionId = crypto.randomUUID();
	saveSessionId(sessionId);
	clearMessages();
	if (resetError) {
		addMessage("error", "Could not clear the old session on the server (" + resetError + "). Started a new session anyway.");
	}
	setBusy(false);
	await refreshInventorySummary();
}

// ---- Event wiring ----

form.addEventListener("submit", (event) => {
	event.preventDefault(); // stay on the page, send with fetch instead
	sendMessage();
});

input.addEventListener("keydown", (event) => {
	// Enter sends. Shift+Enter inserts a new line.
	// isComposing is true while an IME (for example Japanese input) is building a word.
	if (event.key === "Enter" && !event.shiftKey && !event.isComposing) {
		event.preventDefault();
		sendMessage();
	}
});

newSessionBtn.addEventListener("click", startNewSession);

// The visible button opens the hidden file picker.
sampleBtn.addEventListener("click", loadSamples);

uploadBtn.addEventListener("click", () => {
	if (!busy) fileInput.click();
});

fileInput.addEventListener("change", () => {
	const file = fileInput.files && fileInput.files[0];
	// Clear the value so choosing the same file again still fires "change".
	fileInput.value = "";
	if (file) uploadFile(file);
});

loadHistory();
refreshInventorySummary();
