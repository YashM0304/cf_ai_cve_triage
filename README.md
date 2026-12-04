# cf_ai_cve_triage

This project is a chat app that helps answer "Am I affected by this vulnerability?" You will upload a list of your project's dependencies and ask about a CVE or GHSA ID. Tested code will compare your versions with the public OSV advisory and choose the verdict. Llama 3.3 on Cloudflare Workers AI will only explain that verdict, never decide it. When evidence is missing, the answer will be UNKNOWN.

Status: work in progress.

## What works now

- A chat page in the browser, served by the Worker.
- Each browser gets its own chat session. The conversation is saved, so it is still there after a page reload or a server restart.
- Llama 3.3 answers using the last 10 messages of the conversation, so follow-up questions work.
- "New session" deletes the saved conversation and starts a fresh one.
- Not yet: uploading dependency files and checking vulnerabilities. Those come in later stages.

## Run it (Windows PowerShell)

You need Node.js 22.12 or newer and a free Cloudflare account. Run these commands in this folder.

1. Install the packages:

```powershell
npm install
```

2. Log in to Cloudflare. Your browser will open:

```powershell
npx wrangler login
```

3. Start the Worker:

```powershell
npx wrangler dev
```

4. Open the chat page at http://localhost:8787 in your browser.

Press Ctrl+C in the PowerShell window to stop the Worker.

**Quota note:** Workers AI calls use your real Cloudflare account quota, even in local development.

### Test the API from PowerShell (optional)

Open a second PowerShell window while `npx wrangler dev` is running.

Make a session ID:

```powershell
$sid = [guid]::NewGuid().ToString()
```

Send a chat message:

```powershell
Invoke-RestMethod -Uri http://localhost:8787/api/chat -Method Post -ContentType "application/json" -Body (@{ sessionId = $sid; message = "What is a CVE?" } | ConvertTo-Json)
```

Read the saved conversation:

```powershell
(Invoke-RestMethod -Uri "http://localhost:8787/api/history?sessionId=$sid").messages
```

Delete the conversation:

```powershell
Invoke-RestMethod -Uri http://localhost:8787/api/session/reset -Method Post -ContentType "application/json" -Body (@{ sessionId = $sid } | ConvertTo-Json)
```

## API

| Method and path | Body or query | Success response |
| --- | --- | --- |
| `POST /api/chat` | `{"sessionId", "message"}` (message 1 to 2000 characters) | `{"reply": "..."}` |
| `GET /api/history` | `?sessionId=<uuid>` | `{"messages": [{"role", "content", "createdAt"}]}`, oldest first |
| `POST /api/session/reset` | `{"sessionId"}` | `{"ok": true}` |

Errors are JSON `{"error": "..."}`:

- 400: bad input, including a session ID that is not a UUID v4.
- 404: unknown API path.
- 405: wrong HTTP method.
- 502: the AI service failed.

## Architecture so far

```
Browser (public/index.html, app.js, style.css)
   |  fetch /api/...
   v
Worker (src/index.ts): checks input, routes requests
   |                               |
   |  RPC: addMessage, getHistory  |  env.AI.run(...)
   v                               v
TriageSession Durable Object      Workers AI (Llama 3.3)
(src/session.ts), one per session,
with its own SQLite database
```

- **Static assets:** Cloudflare serves the files in `public/` directly. Requests that match no file, such as `/api/chat`, go to the Worker.
- **Worker:** checks every request and turns the session ID into the matching Durable Object.
- **Durable Object:** stores the newest 50 messages in SQLite and deletes older ones.
- **Workers AI:** gets a short system prompt plus the last 10 messages.

## Security notes

- **The session ID works like a password.** The browser makes a random ID and keeps it in localStorage. Anyone who knows that ID can read or delete the session. This is acceptable for a demo. A production version would need real login and checks on who may open each session.
- **Message text is shown as plain text in the browser, never as HTML.** A Content Security Policy also blocks inline scripts.
- **Bad input is rejected before it reaches the database or the AI.** Session IDs must match a strict UUID v4 pattern, and messages are limited to 2000 characters.
