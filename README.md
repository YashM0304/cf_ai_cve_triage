# cf_ai_cve_triage

This project is a chat app that helps answer "Am I affected by this vulnerability?" You upload a list of your project's dependencies and ask about a CVE, GHSA or PYSEC ID. Tested code compares your versions with the public OSV advisory and chooses the verdict. Llama 3.3 on Cloudflare Workers AI will only explain that verdict, never decide it. When evidence is missing, the answer is UNKNOWN.

Status: work in progress.

## What works now

- A chat page in the browser, with saved per-browser sessions and Llama 3.3 chat.
- Uploading `package-lock.json` (npm, lockfile v1, v2 and v3) or `requirements.txt` (PyPI). The header shows a summary of what is loaded.
- A deterministic triage engine, called through `POST /api/triage`:
  - looks up the advisory on OSV and follows aliases when needed;
  - compares versions (npm semver and Python PEP 440);
  - returns one verdict per installed copy, with evidence, fixed versions and coverage gaps.
- 128 unit tests for the engine.
- Not yet:
  - Triage from the chat box. Stage 4 moves triage into a Workflow and adds the LLM explanation.
  - CycloneDX SBOMs and other ecosystems.

## Run it (Windows PowerShell)

You need Node.js 22.12 or newer and a free Cloudflare account. Run these commands in this folder.

1. Install the packages:

```powershell
npm install
```

2. Run the unit tests. They need no account and make no network calls:

```powershell
npm test
```

3. Log in to Cloudflare. Your browser will open:

```powershell
npx wrangler login
```

4. Start the Worker:

```powershell
npx wrangler dev
```

5. Open the chat page at http://localhost:8787 in your browser.

Press Ctrl+C in the PowerShell window to stop the Worker.

**Quota note:** Workers AI calls use your real Cloudflare account quota, even in local development. Triage makes no AI calls.

## Test triage from PowerShell

Open a second PowerShell window while `npx wrangler dev` is running.

Make a session ID:

```powershell
$sid = [guid]::NewGuid().ToString()
```

Build a tiny lockfile with one vulnerable package:

```powershell
$lock = '{"lockfileVersion":3,"packages":{"":{"name":"demo"},"node_modules/qs":{"version":"6.5.2"}}}'
```

Upload it:

```powershell
Invoke-RestMethod -Uri http://localhost:8787/api/inventory -Method Post -ContentType "application/json" -Body (@{ sessionId = $sid; filename = "package-lock.json"; content = $lock } | ConvertTo-Json)
```

Run the triage:

```powershell
$r = Invoke-RestMethod -Uri http://localhost:8787/api/triage -Method Post -ContentType "application/json" -Body (@{ sessionId = $sid; vulnId = "CVE-2022-24999" } | ConvertTo-Json)
```

Show the overall verdict and the findings:

```powershell
$r.overall
$r.findings | Format-List
```

Expected result: `AFFECTED`, with the evidence "6.5.2 is inside affected range >=6.5.0 <6.5.3 (GHSA-hrpp-h998-j3pp)".

To upload a real file, use the "Upload inventory" button on the chat page. You can also replace `$lock` with the file contents:

```powershell
$lock = Get-Content .\package-lock.json -Raw
```

## Verdicts

| Verdict | Meaning |
| --- | --- |
| AFFECTED | The installed version is inside a vulnerable range, or is listed as an affected version |
| NOT_AFFECTED | The package is installed, and its version is outside every vulnerable range |
| NOT_PRESENT | A complete lockfile (`package-lock.json`) covers that ecosystem, and the package is not in it |
| UNKNOWN | The app cannot decide. See the reasons below |

Reasons for UNKNOWN:

- The version is not pinned, or cannot be parsed.
- The ecosystem is not covered by the uploaded files.
- The package is missing from `requirements.txt`, which may not list indirect dependencies.
- The advisory only gives GIT commit ranges.
- The OSV lookup failed, or the advisory has no package data.

Every result:

- Lists the OSV records it used (`recordsUsed`).
- Lists what was not checked (`coverageGaps`).
- Carries this note: "Version-based only. Does not confirm whether the vulnerable code path is reachable."
- Shows withdrawn advisories in the `withdrawn` field, with verdicts still computed.

## API

| Method and path | Body or query | Success response |
| --- | --- | --- |
| `POST /api/chat` | `{"sessionId", "message"}` | `{"reply"}` |
| `GET /api/history` | `?sessionId=` | `{"messages": [...]}` |
| `POST /api/inventory` | `{"sessionId", "filename", "content"}` (content at most 2 MB) | `{"file": {...}}` with warnings |
| `GET /api/inventory` | `?sessionId=` | `{"files", "componentCount", "ecosystems"}` |
| `POST /api/triage` (temporary) | `{"sessionId", "vulnId"}` | a triage result |
| `POST /api/session/reset` | `{"sessionId"}` | `{"ok": true}` |

Errors are JSON `{"error": "..."}`:

- 400: bad input.
- 404: unknown API path.
- 405: wrong method.
- 409: more than 10 files in a session.
- 413: upload too large.
- 502: the AI service failed.

## Architecture so far

```
Browser (public/)
   |  fetch /api/...
   v
Worker (src/index.ts): checks input, routes requests
   |                         |                          |
   | RPC                     | fetch (fixed host)       | env.AI.run (chat only)
   v                         v                          v
TriageSession Durable     api.osv.dev               Workers AI (Llama 3.3)
Object (src/session.ts):
messages, inventory files
and components in SQLite

src/core/ (pure TypeScript, no Cloudflare imports, unit tested):
  parsers.ts   package-lock.json and requirements.txt
  osv.ts       ID allowlist, OSV client, alias following
  versions.ts  npm semver and PEP 440 comparison
  match.ts     range evaluation and verdicts
```

## Limitations

- **Versions only.** The app does not check whether your code actually calls the vulnerable function.
- **Two ecosystems.** Only npm and PyPI are supported. Other ecosystems in an advisory become UNKNOWN.
- **`requirements.txt` is incomplete by nature.** Only exact `==` pins can be checked, and included files (`-r`) are not followed.
- **Not checked at all:** vendored code, OS packages, container images and language runtimes.
- **Large uploads use more CPU than the free plan allows.** A 2 MB lockfile used about 40 to 55 ms of Worker CPU in production. The free plan's limit is 10 ms per request. The requests succeeded in testing, but this is a known risk.

## Security notes

- **The session ID works like a password.** Anyone who knows a session ID can read or delete that session. This is acceptable for a demo. A production version would need real login.
- **Output is always shown as text, never as HTML.** A Content Security Policy also blocks inline scripts.
- **Advisory IDs are allowlisted.** Only CVE, GHSA and PYSEC IDs that match a strict pattern are accepted.
- **The app only ever calls `https://api.osv.dev`.** Redirects are not followed.
- **OSV text is untrusted data.** It is trimmed and length-capped.
- **The LLM never decides or changes a verdict.**
