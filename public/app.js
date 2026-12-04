// Chat UI for the CVE Triage Assistant.
// Loaded as a classic script with "defer", so the DOM is ready when this runs.
// SECURITY: all message text is shown with textContent, never parsed as HTML.
"use strict";

const SESSION_KEY = "cveTriageSessionId";
const MAX_LEN = 2000;
// Strict UUID v4 shape (the version digit is 4, the variant digit is 8, 9, a or b).
const UUID_V4 = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

const messagesEl = document.getElementById("messages");
const thinkingEl = document.getElementById("thinking");
const form = document.getElementById("chat-form");
const input = document.getElementById("message-input");
const sendBtn = document.getElementById("send-btn");
const newSessionBtn = document.getElementById("new-session-btn");

let sessionId = loadOrCreateSessionId();
let busy = false;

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

// Add one message bubble. kind is "user", "assistant" or "error".
function addMessage(kind, text) {
	const item = document.createElement("div");
	item.className = "message message-" + kind;

	const label = document.createElement("span");
	label.className = "message-label";
	label.textContent = kind === "user" ? "You" : kind === "assistant" ? "Assistant" : "Error";

	const body = document.createElement("span");
	body.textContent = String(text); // text only, so any HTML in it is shown, not run

	item.append(label, body);
	messagesEl.append(item);
	messagesEl.scrollTop = messagesEl.scrollHeight; // keep the newest message in view
}

function clearMessages() {
	messagesEl.replaceChildren();
}

// Lock or unlock the controls while a request is in flight.
function setBusy(value) {
	busy = value;
	sendBtn.disabled = value;
	newSessionBtn.disabled = value;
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
		throw new Error(msg);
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

async function loadHistory() {
	setBusy(true);
	try {
		const data = await callApi("/api/history?sessionId=" + encodeURIComponent(sessionId));
		const list = Array.isArray(data.messages) ? data.messages : [];
		for (const m of list) {
			// Only known roles are rendered. Anything else is skipped.
			if (m && (m.role === "user" || m.role === "assistant") && typeof m.content === "string") {
				addMessage(m.role, m.content);
			}
		}
	} catch (err) {
		addMessage("error", "Could not load history: " + err.message);
	} finally {
		setBusy(false);
	}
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

loadHistory();
