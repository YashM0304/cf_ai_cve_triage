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

## Stage 3

````text
Read CLAUDE.md first. Stage 2 is complete and approved.

## Stage 3 goal
The deterministic vulnerability engine: inventory upload and parsing, OSV client with alias following, version comparison, range evaluation, verdicts, and unit tests. No Workflow and no LLM explanation yet (Stage 4). The LLM is not involved in any Stage 3 logic.

## Scope limits
- Ecosystems: npm (package-lock.json v2/v3; v1 if easy) and PyPI (requirements.txt). Nothing else this stage. Any other ecosystem in an advisory = UNKNOWN "ecosystem not covered by inventory".
- Keep code readable over clever. Each core module should be understandable on its own. Pure functions in src/core/ with no Cloudflare imports, so they can be unit tested in plain Node.

## Step 1 (main agent, before subagents): shared types
Create src/core/types.ts with the shared contract, then spawn subagents. Suggested shape (adjust if needed, but all subagents must use this file):
- Component { ecosystem: "npm" | "PyPI"; name: string (normalized: npm lowercase, PyPI PEP 503 normalized); version: string | null; source: string (e.g. "package-lock.json: node_modules/express/node_modules/qs") }
- InventoryFile { filename; format: "package-lock" | "requirements"; complete: boolean (true only for package-lock); componentCount; warnings: string[]; uploadedAt }
- Minimal OSV types: OsvRecord { id, aliases?, related?, summary?, details?, withdrawn?, affected?, severity?, references?, database_specific? }, OsvAffected { package?: {ecosystem, name}, ranges?, versions? }, OsvRange { type, events }, OsvEvent { introduced?, fixed?, last_affected?, limit? }
- Verdict = "AFFECTED" | "NOT_AFFECTED" | "NOT_PRESENT" | "UNKNOWN"
- Finding { verdict, ecosystem, package, installedVersion, source, evidence (deterministic human-readable reason), fixedVersions: string[] }
- TriageResult { queryId, recordsUsed: string[], aliases, summary, severity: string[], withdrawn: string | null (date), overall: Verdict, findings: Finding[], coverageGaps: string[], references: string[], lookupError: string | null, note: "Version-based only. Does not confirm whether the vulnerable code path is reachable.", completedAt }

## Step 2: three subagents in parallel

### Subagent A: inventory parsing and storage
- src/core/parsers.ts:
  - package-lock.json v2/v3: read the "packages" map. Skip the root "" entry and "link": true entries. Derive the package name from the LAST "node_modules/" segment of the path (handle scoped names like node_modules/@babel/core), or use entry.name if present. Keep every installed copy (the same package can appear at several paths with different versions). v1 "dependencies" tree support if straightforward. format "package-lock", complete true.
  - requirements.txt: one requirement per line; ignore blanks, comments, and option lines starting with "-" (record a warning for -r/-c includes, not followed). Strip environment markers (";...") and extras ("[...]"). Only "==" pins give a version; anything else (>=, ~=, unpinned) gives version null plus a warning. Normalize names per PEP 503. format "requirements", complete false.
  - Detect the format from filename plus content. Unsupported or malformed files throw a clear error.
- Durable Object (src/session.ts): add tables for components and inventory files. Uploading a file with the same filename replaces that file's components. Add RPC methods: saveInventory(file, components), getInventory() -> { files, components }, and make reset() clear them too.
- Worker routes (src/index.ts):
  - POST /api/inventory body {sessionId, filename, content (string)}: reject content over 2 MB (check before parsing) with 413, parse, store, return {file: InventoryFile} with warnings.
  - GET /api/inventory?sessionId= returns {files, componentCount, ecosystems}. Do not return the full component list (could be huge).
- Frontend: enable the upload button (file picker, read as text, POST it), show a short line in the chat like "Loaded package-lock.json: 812 components (npm, complete)" plus any warnings, and show the current inventory summary in the header. textContent only.
- Unit tests for both parsers using small fixture files in test/fixtures/, including a nested duplicate copy, a scoped package, a link entry, and requirements lines with extras, markers, comments, unpinned specs, and -r.

### Subagent B: version comparison and matching
- src/core/versions.ts:
  - compareNpm(a, b) using the "semver" package. Return null if either version does not parse.
  - comparePypi(a, b): implement PEP 440 ordering (epoch, release with trailing zeros ignored, pre-release a/b/rc, post, dev, with dev-only releases sorting before pre-releases). Return null if unparseable. Do not use an external library unless it is tiny and well known; explain the choice.
  - compareVersions(ecosystem, a, b) dispatches; null for any other ecosystem.
- src/core/match.ts:
  - evaluateRange(ecosystem, version, range), following the OSV schema algorithm: sort events by version ("0" is lowest), walk them; introduced sets affected when v >= introduced; fixed clears it when v >= fixed; last_affected clears it when v > last_affected (inclusive bound, decision 10); ignore limit (decision 11). Only SEMVER and ECOSYSTEM range types are evaluable; GIT ranges are not. Any comparison that returns null makes the range result unknown, never false.
  - Exact match in the affected entry's "versions" list = AFFECTED (decision 9).
  - triage(queryId, records, inventory) -> TriageResult. Group affected entries by (ecosystem, normalized name) across ALL merged records and evaluate EVERY entry and range before deciding (decision 2). Verdict rules:
    - Any range says affected -> AFFECTED.
    - Else any range unknown (unparseable version, only GIT ranges, no ranges and no versions list) -> UNKNOWN with the reason.
    - Else -> NOT_AFFECTED.
    - Package installed with version null -> UNKNOWN "version not pinned".
    - Package not in inventory: if that ecosystem is covered by a complete file (package-lock) -> NOT_PRESENT; if only by an incomplete file (requirements.txt) -> UNKNOWN "file may not list indirect dependencies" (decision 7); if the ecosystem is not covered at all -> UNKNOWN "ecosystem not covered by inventory".
    - One Finding per installed copy (decision 2).
    - overall = worst across findings, order AFFECTED > UNKNOWN > NOT_AFFECTED > NOT_PRESENT; no findings -> UNKNOWN.
    - evidence strings must name the range, e.g. "6.5.2 is inside affected range >=6.5.0 <6.5.3".
    - coverageGaps always includes the fixed text about vendored code, OS packages, container images and runtimes not being checked, plus any specific gaps found.
    - withdrawn: set from the record and keep computing verdicts (decision 8).
- Thorough unit tests with SYNTHETIC OSV fixtures (do not claim they are real advisories): multiple ranges for one package (backport branches), introduced "0", last_affected, limit ignored, versions list, GIT-only ranges, unparseable versions, prerelease ordering, PEP 440 cases (1.0.dev1 < 1.0a1 < 1.0b2 < 1.0rc1 < 1.0 < 1.0.post1, 1.0 == 1.0.0, epochs), two installed copies with different verdicts, NOT_PRESENT vs UNKNOWN for complete vs incomplete files.

### Subagent C: OSV client
- src/core/osv.ts:
  - isValidVulnId(id): strict allowlist regex for CVE-YYYY-NNNN+, GHSA-xxxx-xxxx-xxxx (GHSA alphabet), PYSEC-YYYY-N+. Reject everything else. Normalize case where the format allows it.
  - fetchOsvRecord(id, fetchFn = fetch): GET https://api.osv.dev/v1/vulns/{id} with a timeout (AbortSignal.timeout, about 8 s). Only ever this host. 404 -> null. Other failures throw a typed error.
  - resolveAdvisory(id, fetchFn): fetch the record; collect its aliases and related IDs that pass isValidVulnId; fetch them in parallel (cap at 5); merge. Return { records: [the ones with usable data], lookupError: string | null }. If the main record is missing and no alias has package data, set lookupError so triage returns UNKNOWN "lookup failed" or "no package data" (decision 6), with the exact reason distinguished.
  - Trim each record before returning: keep only the fields in OsvRecord, truncate details to 2000 chars (untrusted text, stays data).
  - The fetch function is injectable so tests never hit the network.
- Unit tests with a fake fetch: CVE record with only GIT ranges whose GHSA alias has npm data (models the real CVE-2022-24999 case the orientation found), 404, timeout/network error, invalid IDs (including path traversal attempts like "../" and URL-encoded tricks), alias cap.

## Step 3: main agent integration
1. Testing setup: add vitest as a dev dependency for plain Node tests of src/core (no Workers test pool needed). Stage 1 hit an npm 10.9.2 crash with the template's test packages. If installing vitest crashes, try `npm install --legacy-peer-deps` and report. Do NOT upgrade global npm without asking me. Add "test": "vitest run" to package.json.
2. Temporary route POST /api/triage body {sessionId, vulnId}: validate the ID, resolveAdvisory, load inventory from the DO, triage, return the TriageResult. Mark it in a comment as temporary (Stage 4 moves this into a Workflow). Do not call the LLM.
3. Small fix from Stage 2 review: when trimming chat history for the LLM, drop leading assistant messages so the history sent always starts with a user message.
4. CPU check: generate a large synthetic package-lock.json (about 2,000 packages, close to 2 MB), time parsing plus a full triage in Node, and report the milliseconds. Note that the free plan allows 10 ms CPU per request and that wrangler dev does not enforce it.
5. Run all tests, typecheck, wrangler dry-run.
6. Live checks with `npx wrangler dev` (real OSV calls, no AI calls). Create small test inventories and run /api/triage:
   a) CVE-2022-24999 (qs) with qs 6.5.2 installed. I expect AFFECTED. Verify against the actual OSV record and tell me which records were used.
   b) Same CVE with qs 6.5.3 (I believe this is a patched backport). Expect NOT_AFFECTED. Again verify against the record, not my belief.
   c) Same CVE, package-lock with no qs -> NOT_PRESENT.
   d) Same CVE, only a requirements.txt uploaded -> UNKNOWN with the "ecosystem not covered" reason.
   e) A PyPI advisory of your choice from OSV with a requirements.txt that pins an affected version -> AFFECTED; and an unpinned line for the same package -> UNKNOWN.
   f) An invalid ID (e.g. "../etc") -> 400, no outbound request made.
   g) A well-formed but nonexistent ID -> UNKNOWN with lookupError.
   If any result disagrees with my expectations, trust the OSV data, explain the difference, and tell me.
7. Test deploy: run `npx wrangler deploy` (I approve this deploy). Then on the live workers.dev URL: load the page, call GET /api/history for a new session, upload a tiny inventory, and run one /api/triage (no AI calls). Report the URL. This verifies the Durable Object exports config works in production before we build further on it.
8. Update README (what works now, how to test triage from PowerShell, verdict meanings table, limitations). No em dashes.
9. Append this full prompt to PROMPTS.md under "## Stage 3".
10. Commit "Stage 3: deterministic vulnerability engine" and git push.

## Teaching section for the report
Explain in plain language, using this project's code:
- How OSV represents affected versions (ranges, events, versions list), using the real qs record as the example
- Walk through evaluateRange step by step for qs 6.5.2 and 6.5.3
- Why PEP 440 needs its own comparison and one example where naive string or semver comparison gives the wrong answer
- Why a package missing from requirements.txt is UNKNOWN but missing from package-lock.json is NOT_PRESENT
- Why the LLM is kept out of the verdict entirely
- How the ID allowlist and fixed host prevent SSRF and path tricks

## Report format (end with exactly this)
### Stage 3 Report
- Files created/changed per subagent (one-line purpose each)
- Test summary (counts per file, all passing?)
- CPU measurement results
- Live check results a) to g) (verdict, evidence line, records used)
- Deploy result and live URL, plus the production check results
- Typecheck and dry-run results
- Teaching section
- Problems, disagreements with my expectations, open questions
- Git commit hash and push result
````
