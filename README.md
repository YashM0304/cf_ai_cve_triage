# cf_ai_cve_triage

A chat app on Cloudflare that answers "Am I affected by this vulnerability?" You upload your project's dependency file, then type a CVE, GHSA or PYSEC ID. The app looks up the advisory on OSV and compares its affected version ranges with your installed versions. Tested, deterministic code decides each verdict; Llama 3.3 on Workers AI only explains it. When evidence is missing, the verdict is UNKNOWN, never "safe".

Live demo: https://cf-ai-cve-triage.yash-malpathak.workers.dev

Status: work in progress (Stage 4 of 5).

## What works now

- **Upload an inventory.** `package-lock.json` (npm, lockfile v1, v2, v3) or `requirements.txt` (PyPI), up to 150 KB each.
- **Type a vulnerability ID in the chat.** For example "Am I affected by CVE-2022-24999?". Up to 3 IDs per message. Each ID starts a Cloudflare Workflow run and shows a result card that updates live:
  - the verdict per installed copy, with evidence and fixed versions;
  - what was not checked;
  - the OSV records used, and references;
  - an AI explanation in a separate, clearly labeled box.
- **Ask follow-up questions without an ID.** The chat model sees your inventory summary and the verdicts of your last 3 lookups. It never sees the advisory text.
- **Sessions are saved.** Reloading the page rebuilds the chat and the result cards.
- **191 unit tests** cover the parsers, version comparison, matching, the OSV client, the pipeline steps and the explanation guard.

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

4. Start the Worker. Workflows and Durable Objects run locally; Workers AI always runs on Cloudflare:

```powershell
npx wrangler dev
```

5. Open http://localhost:8787. Click "Upload inventory", choose a `package-lock.json` or `requirements.txt`, and type a CVE, GHSA or PYSEC ID.

Press Ctrl+C in the PowerShell window to stop the Worker.

**Quota note:** Workers AI calls use your real Cloudflare account quota, even in local development. Each lookup makes exactly one AI call, for the explanation. Each normal chat message makes one AI call.

To deploy to your own account:

```powershell
npx wrangler deploy
```

## Try it from PowerShell

Open a second PowerShell window while `npx wrangler dev` is running.

Make a session ID:

```powershell
$sid = [guid]::NewGuid().ToString()
```

Upload a tiny lockfile with one vulnerable package. The file is sent as the raw request body:

```powershell
Invoke-RestMethod -Uri "http://localhost:8787/api/inventory?sessionId=$sid&filename=package-lock.json" -Method Post -ContentType "text/plain" -Body '{"lockfileVersion":3,"packages":{"":{"name":"demo"},"node_modules/qs":{"version":"6.5.2"}}}'
```

Ask about a CVE. This starts a Workflow run:

```powershell
$chat = Invoke-RestMethod -Uri http://localhost:8787/api/chat -Method Post -ContentType "application/json" -Body (@{ sessionId = $sid; message = "Am I affected by CVE-2022-24999?" } | ConvertTo-Json)
```

Wait a few seconds, then read the result:

```powershell
$run = Invoke-RestMethod -Uri "http://localhost:8787/api/runs/$($chat.runs[0].runId)?sessionId=$sid"
```

```powershell
$run.status; $run.result.overall; $run.result.findings | Format-List; $run.explanation
```

Expected result: status `complete`, overall `AFFECTED`, and the evidence "6.5.2 is inside affected range >=6.5.0 <6.5.3 (GHSA-hrpp-h998-j3pp)".

## Verdicts

| Verdict | Meaning |
| --- | --- |
| AFFECTED | An installed version is inside a vulnerable range, or is listed as an affected version |
| NOT_AFFECTED | The package is installed, and its version is outside every vulnerable range |
| NOT_PRESENT | A complete lockfile (`package-lock.json`) covers that ecosystem, and the package is not in it |
| UNKNOWN | The app cannot decide. See the reasons below. Never treat it as safe |

Reasons for UNKNOWN:

- The version is not pinned, or cannot be parsed.
- The ecosystem is not covered by your files.
- The package is missing from `requirements.txt`, which may not list indirect dependencies.
- The advisory only has GIT commit ranges.
- The advisory lists affected versions without any range, so later releases may also be affected.
- The OSV lookup failed, or the advisory has no package data.

Every result:

- Lists the OSV records it used.
- Lists what was not checked.
- Carries the note: "Version-based only. Does not confirm whether the vulnerable code path is reachable."
- Is still computed for withdrawn advisories, which get a banner.

## Architecture

```mermaid
flowchart LR
  B[Browser<br/>public/] -->|fetch /api/*| W[Worker<br/>src/index.ts]
  W -->|RPC| DO[(TriageSession<br/>Durable Object<br/>SQLite)]
  W -->|create instance| WF[TriageWorkflow<br/>src/workflow.ts]
  W -->|normal chat| AI[Workers AI<br/>Llama 3.3]
  WF -->|RPC| DO
  WF -->|fetch, fixed host| OSV[api.osv.dev]
  WF -->|explanation only| AI
```

| Part | File | Role |
| --- | --- | --- |
| Static assets | `public/` | Chat page, result cards, polling. Served without running the Worker |
| Worker | `src/index.ts` | Validates every request, routes the API, starts Workflow runs |
| Durable Object | `src/session.ts` | One per chat session. Its SQLite database holds messages, uploaded files, components and runs. It parses uploads |
| Workflow | `src/workflow.ts` | One instance per lookup. Thin wrapper around `src/core/pipeline.ts` |
| Engine | `src/core/` | Pure TypeScript with no Cloudflare imports, unit tested in Node. Parsers, OSV client, version comparison, matcher, explanation prompt, guard |

### How one lookup flows

1. **Chat message.** You type "Am I affected by CVE-2022-24999?". The Worker extracts IDs with a regex, then checks each with a strict allowlist. It stores your message and the reply "Checking CVE-2022-24999 against your inventory...". It records a run as `queued` in the Durable Object and starts a Workflow instance whose ID is the run ID. It does not call the LLM.
2. **Workflow steps.** Each step is a `step.do`. Its result is saved, and a failing step retries on its own:
   1. **mark running**
   2. **resolve advisory:** fetch the OSV record, and follow its aliases when it has no package data. Retried 3 times with exponential backoff. If OSV is still unavailable, the run continues with UNKNOWN "lookup failed".
   3. **load components:** only the components the advisory names, plus which ecosystems your files cover.
   4. **triage:** the deterministic verdict.
   5. **save verdict:** status `verdict_ready`. The card can show the verdict now.
   6. **explain:** one LLM call, retried twice. If it fails, the run still completes without an explanation.
   7. **check explanation:** the guard accepts the text or withholds it.
   8. **finish:** status `complete`, plus a short chat line such as "CVE-2022-24999: AFFECTED (qs 6.5.2)" for follow-up questions.
3. **Browser.** It polls `GET /api/runs/<runId>` every 1.5 seconds and redraws the card when the status changes.

## Security design

- **The LLM never decides or changes a verdict.**
  - Verdicts come only from `src/core/match.ts`, which has unit tests.
  - The LLM gets the finished result and writes an explanation shown in a separate box: "AI explanation (does not affect the verdict)".
- **Advisory text is untrusted.**
  - OSV text is trimmed and truncated to 1500 characters. It is placed inside `<advisory_text>` tags, and any copy of those tags inside the text is neutralized first.
  - The system prompt tells the model to ignore instructions in that block.
  - Normal chat never sees advisory text.
- **The output guard (`src/core/guard.ts`) checks every explanation before it is shown.** It rejects text that:
  - contradicts the computed verdict (for example "you are not affected" when the result is AFFECTED);
  - contains a URL that is not one of the advisory's references;
  - names a version that is not in the result;
  - is empty or longer than 2000 characters.
  - Rejected text is never displayed. This is a best-effort check, not a proof.
- **Output is always shown as text, never as HTML.**
  - The page uses `textContent` only, plus a strict Content Security Policy.
  - Links are limited to http and https, with `rel="noopener noreferrer"`.
- **Only known ID formats reach the network.**
  - Only CVE, GHSA and PYSEC IDs matching strict patterns are used.
  - The client only ever calls `https://api.osv.dev`, does not follow redirects, and caps response size.
- **CPU design.**
  - Uploads are sent as the raw request body and parsed inside the Durable Object, so no large JSON string is decoded twice.
  - A lookup loads only the components the advisory names, never the whole inventory.

## Limitations

- **Upload size is capped at 150 KB because of the free plan's CPU limit.**
  - The free plan allows 10 ms of CPU per request. Parsing a lockfile costs CPU in proportion to its size.
  - Measured in production with `wrangler tail`, Durable Object CPU per upload was:

    | Upload size | Durable Object CPU |
    | --- | --- |
    | 150 KB | about 6 ms (5 to 14) |
    | 200 KB | about 12 ms (7 to 14) |
    | 1 MB | 30 to 84 ms |
    | 2 MB | 58 to 104 ms |

  - With raw uploads, Worker CPU was 1 to 3 ms for small files.
  - 150 KB is roughly a few hundred npm packages, so many real projects' lockfiles are larger.
  - On the Workers Paid plan (30 seconds of CPU per request by default) this constraint goes away, and the cap could go back to 2 MB.
- **Versions only.** The app does not check whether your code reaches the vulnerable function.
- **Two ecosystems.** Only npm and PyPI. Other ecosystems in an advisory become UNKNOWN.
- **`requirements.txt` is incomplete by nature.** Only exact `==` pins can be checked, and included files (`-r`) are not followed.
- **Not checked at all:** vendored code, OS packages, container images and language runtimes.
- **The guard is best effort.** It can withhold a correct explanation (for example one that mentions "Node 14.0"). It cannot catch every misleading sentence; the verdict, evidence and fixed versions shown in the card are the source of truth.
- **The session ID works like a password.** Anyone with a session ID can read and delete that session. This is fine for a demo; production would need real login.

## API

| Method and path | Body or query | Response |
| --- | --- | --- |
| `POST /api/chat` | `{"sessionId", "message"}` | `{"reply", "runs": [{"runId", "vulnId"}]}` |
| `GET /api/runs/<runId>` | `?sessionId=` | `{runId, vulnId, status, result, explanation, explanationStatus, explanationIssues, error, createdAt}` |
| `GET /api/runs` | `?sessionId=` | `{"runs": [...]}`, the last 20, oldest first |
| `POST /api/inventory` | `?sessionId=&filename=`, raw file as the body (at most 150 KB) | `{"file": {...}}` with warnings |
| `GET /api/inventory` | `?sessionId=` | `{"files", "componentCount", "ecosystems"}` |
| `GET /api/history` | `?sessionId=` | `{"messages": [...]}` |
| `POST /api/session/reset` | `{"sessionId"}` | `{"ok": true}` |

Errors are JSON `{"error": "..."}`:

- 400: bad input.
- 404: not found, including another session's run.
- 405: wrong method.
- 409: more than 10 files in a session.
- 413: upload too large.
- 502: the chat AI failed.
