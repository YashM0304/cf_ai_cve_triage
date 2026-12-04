# Prompts

This project was built with Claude Code in staged prompts.

## Orientation

Summary: Create the project folder on the Desktop, check the computer's tools, and confirm facts in the Cloudflare docs. Save the project background, design rules, architecture, and working agreement in CLAUDE.md. Do not write application code. End with an orientation report.

## Stage 1

````text
Read CLAUDE.md first. This is Stage 1.

## Step 0: record decisions in CLAUDE.md
Move the "Open suggestions" section into a "Decisions (approved)" section with these rulings:
1. Follow OSV aliases/related IDs (GHSA, PYSEC, etc.) when the queried record has no package-level data. Merge affected data and list every record ID used as evidence.
2. Evaluate every affected entry and range for a package before deciding. Report each installed copy separately.
3. Every AFFECTED / NOT_AFFECTED result carries the note: "Version-based only. Does not confirm whether the vulnerable code path is reachable."
4. CPU budget: parse uploads once and store a compact inventory, cap uploads at 2 MB, and test with a large lockfile early (Stage 3).
5. Keep LLM prompts short, call the LLM once per triage, and use a fake AI binding in tests.
6. If OSV fails or returns no usable package data, the verdict is UNKNOWN with an explicit reason ("lookup failed" vs "no package data").
7. NOT_PRESENT is only allowed from complete lockfiles (package-lock.json). A package missing from requirements.txt is UNKNOWN with reason "file may not list indirect dependencies".

## Stage 1 goal
A TypeScript Worker, scaffolded in THIS folder, that can call Llama 3.3 on Workers AI.

## Tasks
1. Scaffold a Hello World TypeScript Worker into the current folder with create-cloudflare (C3). The folder already has CLAUDE.md; preserve it. If C3 refuses a non-empty folder, scaffold into a temp subfolder and move the files up, then delete the temp folder. Use wrangler.jsonc. Do not deploy. Skip C3's git step; we will do git ourselves.
2. Set the Worker name to cf-ai-cve-triage. Add the Workers AI binding named AI and a var LLM_MODEL = "@cf/meta/llama-3.3-70b-instruct-fp8-fast". Generate binding types with `npx wrangler types` if the template uses it.
3. Route POST /api/ask with JSON {"question": "..."}. Send it to the model with a short system prompt (a security assistant that answers briefly and says when it is unsure). Return {"answer": "..."}.
   Input validation: 400 for non-JSON, missing/non-string question, empty question, or over 2000 chars. 405 for wrong method on /api/ask. If the AI call throws, return 502 with a generic error message (log the details, do not leak them).
4. All other paths return plain text "cf_ai_cve_triage is running" (the chat UI comes in Stage 2).
5. Keep the code small and readable: put the route handler in src/index.ts and nothing fancy. Add short comments explaining the Cloudflare-specific parts.
6. README.md: one paragraph on what the project is, a "Status: work in progress" line, and run instructions for Windows PowerShell (npm install, npx wrangler login, npx wrangler dev, and a test request). Note that Workers AI calls use my real account quota even in local dev. No em dashes.
7. PROMPTS.md: a short intro line saying the project was built with Claude Code in staged prompts, then the orientation prompt summary under "## Orientation" and this full Stage 1 prompt under "## Stage 1".
8. Typecheck (npx tsc --noEmit) and fix errors.
9. If I am logged in to Cloudflare, start `npx wrangler dev`, send one real test request to /api/ask plus one invalid request, show me both responses, then stop the dev server. If I am not logged in, skip this and tell me.
10. git init, confirm .gitignore covers node_modules, .wrangler, .dev.vars. Commit: "Stage 1: Worker scaffold with Workers AI".

## Teaching section for the report
Explain in plain language, using this project's actual code:
- What wrangler.jsonc is and what each setting in it does
- What a binding is, and why the AI is reached through env.AI instead of an API key
- What the env and request objects are in the fetch handler
- The full path of one /api/ask request, from my PowerShell command to the model and back

## Report format (end with exactly this)
### Stage 1 Report
- Files created/changed (one-line purpose each)
- Test results (the two requests and responses, or why skipped)
- Typecheck result
- Commands for me to try myself (PowerShell syntax)
- Teaching section
- Problems, workarounds, or anything you were unsure about
- Git commit hash
````

## Stage 2

````text
Read CLAUDE.md first. Stage 1 is complete and verified by me: a real /api/ask call to Llama 3.3 returned an answer, and an empty question returned 400.

## Step 0: record more decisions in CLAUDE.md
Add these to "Decisions (approved)" and remove them from the "no ruling" list:
8. Withdrawn advisories: still compute verdicts, but mark the result clearly "Advisory withdrawn on <date>" in both the data and the UI.
9. OSV `versions` list: an exact match of the installed version counts as AFFECTED.
10. `last_affected`: inclusive upper bound (that version is still affected).
11. `limit`: ignore for SEMVER/ECOSYSTEM ranges (it only applies to GIT ranges).

## Stage 2 goal
Session memory with a Durable Object, and a working chat UI. No vulnerability logic yet (that is Stage 3).

## API contract (both subagents must follow this exactly)
- Session ID: the browser generates it with crypto.randomUUID() and stores it in localStorage. The server validates it as a UUID v4 (strict regex) on every request; invalid = 400.
- POST /api/chat
  body: {"sessionId": "<uuid>", "message": "<string, 1 to 2000 chars after trim>"}
  200: {"reply": "<string>"}
  errors: {"error": "<message>"} with 400 (bad input), 405 (wrong method), 502 (AI failed, generic message, details only in logs)
- GET /api/history?sessionId=<uuid>
  200: {"messages": [{"role": "user" | "assistant", "content": "<string>", "createdAt": "<ISO timestamp>"}]}  (oldest first)
- POST /api/session/reset
  body: {"sessionId": "<uuid>"}
  200: {"ok": true}  (deletes that session's stored data)
- Unknown /api/* paths: 404 JSON {"error": "not found"}.
- Remove the Stage 1 /api/ask route; /api/chat replaces it.

## Work split: run two subagents in parallel
### Subagent A: backend
- Add a SQLite-backed Durable Object class TriageSession (export it from src/index.ts or src/session.ts). Configure it in wrangler.jsonc following the CURRENT Cloudflare docs (the orientation found the docs may now prefer a newer setup over `migrations`; verify, use what the docs recommend, and explain the choice in the report).
- One Durable Object per session: the Worker derives the DO ID from the sessionId (idFromName or the current recommended equivalent).
- Use the DO's SQLite storage with a messages table (id, role, content, created_at). Use RPC methods on the DO class (e.g. addMessage, getHistory, reset) rather than fetch-based routing inside the DO.
- Keep at most the last 50 messages per session (delete older rows). Send only the last 10 messages plus the system prompt to the LLM.
- System prompt: a security triage assistant for this app; answer briefly; say when unsure; explain that vulnerability lookups will be supported via uploaded inventories (feature arriving soon). Keep it short.
- On /api/chat: validate, store the user message, call the LLM with recent history, store the assistant reply, return it. If the AI call fails, store nothing for the assistant and return 502.
- Add "remote": true to the AI binding in wrangler.jsonc to silence the local-dev warning, if the current wrangler supports it.
- Regenerate types (npx wrangler types) after config changes.

### Subagent B: frontend
- Static files in /public: index.html, app.js, style.css. Plain HTML/CSS/JS, no framework, no build step, no external CDNs.
- Configure Workers static assets in wrangler.jsonc (assets directory ./public). Coordinate this one wrangler.jsonc edit with the backend work so neither overwrites the other; the main agent merges if needed.
- Layout: header with app name "CVE Triage Assistant" and a one-line description, a scrollable message list, an input box with Send button (Enter sends, Shift+Enter makes a newline), and a "New session" button that calls reset, creates a new UUID, and clears the screen.
- On load: read or create the session ID, then call GET /api/history and render past messages.
- Show a "thinking..." indicator while waiting, disable Send while a request is in flight, and show API errors in the chat as a clearly styled error line.
- SECURITY: render all message content with textContent, never innerHTML. Preserve line breaks with CSS (white-space: pre-wrap).
- Leave a clearly marked, disabled "Upload inventory (coming soon)" button in the header area for Stage 3.
- Clean, readable, works on desktop and mobile widths.

## Main agent, after both subagents finish
1. Merge and review both parts for consistency with the API contract.
2. Typecheck (npx tsc --noEmit) and run a wrangler dry-run build.
3. I am logged in to Cloudflare now. Start `npx wrangler dev` and test with real requests:
   a) GET /api/history for a new session returns an empty list
   b) POST /api/chat with a real message returns a reply
   c) GET /api/history now shows 2 messages
   d) a second /api/chat message that refers to the first ("what did I just ask?") shows the model saw the history
   e) invalid sessionId returns 400; empty message returns 400; GET on /api/chat returns 405; /api/nope returns 404
   f) stop and restart wrangler dev, then GET /api/history still returns the messages (proves persistence)
   g) POST /api/session/reset, then history is empty
   h) GET / serves the chat page
   Show me each request and response briefly. Keep real AI calls to 3 or fewer.
4. Update README.md: what works now, how to run, how to open the chat UI in the browser, and a short "Architecture so far" section. Mention that the session ID acts like a bearer token (anyone with it can read that session) and that this is acceptable for a demo but would need real auth in production. No em dashes.
5. Append this full Stage 2 prompt to PROMPTS.md under "## Stage 2".
6. Commit "Stage 2: Durable Object session memory and chat UI" and run `git push` (the remote origin is already set up).

## Teaching section for the report
Explain in plain language, using this project's actual code:
- What a Durable Object is, and why state cannot just live in a global variable in a Worker
- Why we use one Durable Object per session, and how the sessionId becomes a DO instance
- What RPC methods on a DO are, and how the Worker calls them
- How the SQLite storage inside the DO works, and where local dev keeps that data
- How a request for "/" ends up serving index.html without running the Worker code
- The full path of one chat message, from typing in the browser to the reply on screen

## Report format (end with exactly this)
### Stage 2 Report
- What each subagent built (files, one-line purpose each)
- Durable Object config choice and why (with doc URL)
- Test results a) to h) (request and response, short)
- Typecheck and dry-run results
- Teaching section
- Problems, workarounds, or anything you were unsure about
- Git commit hash and push result
````
