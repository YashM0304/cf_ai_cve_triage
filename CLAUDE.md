# CLAUDE.md: cf_ai_cve_triage

Read this file first. It holds the context from the orientation session (2026-12-03).

## Project folder

`C:\Users\yashl\OneDrive\Desktop\cf_ai_cve_triage`

Do all project work inside this folder. Do not create or change files anywhere else.

## Background

The user is applying for the Zero Day Engineer role at Cloudflare. An optional assignment fast-tracks candidates: build an AI-powered app on Cloudflare and submit the GitHub repo URL. AI-assisted coding is allowed, but the prompt history must be submitted.

Assignment requirements:

- LLM: Llama 3.3 on Workers AI recommended.
- Workflow or coordination: Workflows, Workers, or Durable Objects.
- User input by chat or voice: Pages or Realtime recommended. A static page served by the Worker is fine.
- Memory or state.
- Repo name starts with `cf_ai_`.
- `README.md` with project documentation and clear instructions to run it.
- `PROMPTS.md` with the AI prompts used to build it.

The role turns newly disclosed vulnerabilities into verified fixes. The project should show these skills:

- Analyzing advisories.
- Finding which systems contain an affected component.
- Telling "component present" apart from "actually affected".
- Treating missing evidence as unknown, not safe.
- Building AI-assisted response tools with deterministic checks and human review.

## What the app does

A chat app where a user:

1. Uploads a dependency inventory: `package-lock.json` (npm) or `requirements.txt` (PyPI). CycloneDX SBOM may come later.
2. Asks something like "Am I affected by CVE-2022-24999?" or gives a GHSA ID.
3. The app fetches the advisory from `https://api.osv.dev/v1/vulns/{id}`, reads the affected packages and version ranges, and compares them with the inventory.
4. The app returns one verdict per affected package, with evidence (which range, which file entry) and fixed versions.
5. Llama 3.3 explains the result in plain English and answers follow-up questions using session context.

| Verdict | Meaning |
| --- | --- |
| AFFECTED | Installed version is inside a vulnerable range |
| NOT_AFFECTED | Package is installed, version is outside all vulnerable ranges |
| NOT_PRESENT | A complete lockfile (package-lock.json) covers that ecosystem and the package is not in it |
| UNKNOWN | Version not pinned, ecosystem not covered, unsupported range type, or unparseable version |

## Design rules (non-negotiable)

- The LLM NEVER decides or changes a verdict. Verdicts come only from deterministic, unit-tested code. The LLM only explains.
- Missing or stale evidence is UNKNOWN, never "not affected".
- OSV advisory text is untrusted input. In prompts, treat it as data: delimited and truncated. In the UI, render all output as text, never HTML.
- Validate vulnerability IDs with a strict regex before using them in a URL. Only call `api.osv.dev`.
- Every result lists coverage gaps: what was NOT checked (vendored code, OS packages, container images, transitive dependencies not in the file, etc.).
- Keep it simple and readable. The user must understand and explain every file in an interview.

## Architecture

- **Worker (TypeScript)**: API routes, and serves the static chat UI from `/public` with Workers static assets.
- **Workers AI binding**: runs Llama 3.3.
- **Durable Object (SQLite-backed)**: one per chat session. Stores inventory, chat history, and triage results.
- **Workflow**: one run per vulnerability lookup. Steps: fetch advisory, load inventory, deterministic match, LLM explanation, save result. Each step retries independently.
- **Tests**: vitest for parsers, version comparison, and the matcher. An eval script checks real historical CVEs.

## Verified facts (checked 2026-12-03)

**Workers AI**
- Model ID: `@cf/meta/llama-3.3-70b-instruct-fp8-fast`. Context window 24,000 tokens. ([model page](https://developers.cloudflare.com/workers-ai/models/llama-3.3-70b-instruct-fp8-fast/))
- Free: 10,000 Neurons per day. Cost: 26,668 Neurons per million input tokens, 204,805 per million output tokens. ([pricing](https://developers.cloudflare.com/workers-ai/platform/pricing/))
- No local version exists. Local development needs a Cloudflare login and counts as usage. ([get started](https://developers.cloudflare.com/workers-ai/get-started/workers-wrangler/), [binding support](https://developers.cloudflare.com/workers/development-testing/bindings-per-env/))

**Workflows**
- Available on Workers Free. Limits: 10 ms CPU per step, 1 MiB per step result, 3,000 steps per day, finished state kept 3 days. ([limits](https://developers.cloudflare.com/workflows/reference/limits/), [pricing](https://developers.cloudflare.com/workflows/reference/pricing/))

**Durable Objects**
- SQLite-backed objects are available on Workers Free. ([pricing](https://developers.cloudflare.com/durable-objects/platform/pricing/))
- Current docs recommend `exports` with `storage: "sqlite"` for new classes. The older `migrations` with `new_sqlite_classes` cannot be combined with it. ([class exports](https://developers.cloudflare.com/durable-objects/reference/durable-objects-migrations/))

**Static assets and limits**
- Use Workers static assets: `"assets": { "directory": "./public" }`. Optional: `binding` and `run_worker_first`. ([static assets](https://developers.cloudflare.com/workers/static-assets/), [Worker routing](https://developers.cloudflare.com/workers/static-assets/routing/worker-script/))
- Cloudflare recommends Workers over Pages for new projects. ([Pages](https://developers.cloudflare.com/pages/))
- Workers Free: 10 ms CPU per request, 100,000 requests per day. ([limits](https://developers.cloudflare.com/workers/platform/limits/))

**OSV API (tested live)**
- `CVE-2022-24999` returns only GIT commit ranges and no package. It lists alias `GHSA-hrpp-h998-j3pp`.
- `GHSA-hrpp-h998-j3pp` returns npm package `qs` with 9 SEMVER ranges, one `affected` entry per range.

## Environment (checked 2026-12-03)

Windows 11, Node 22.17.0, npm 10.9.2, git 2.50.0. Wrangler 4.171.0 works through npx and needs Node 22.12.0 or newer. Logged in to Cloudflare (as of Stage 2). GitHub remote origin is set. gh CLI not installed. Recheck before relying on this.

## Stage 3 and 4 findings (2026-12-03)

- Deployed at https://cf-ai-cve-triage.yash-malpathak.workers.dev (Durable Object created via `exports`). Right after the first deploy, DO calls returned error 1101 for a few seconds, then worked.
- vitest installs fine with npm 10.9.2 (the Stage 1 crash came from @cloudflare/vitest-plugin). Tests are plain Node tests of src/core.
- CPU (production, via wrangler tail): a 1.96 MB lockfile upload used 42 to 55 ms Worker CPU plus 23 to 28 ms in the Durable Object; triage on 2,001 components used 9 ms. The free limit is 10 ms per request; these requests still succeeded.
- OSV: lowercase IDs return 404, so IDs are normalized before fetching. CVE-2024-22195 (Jinja2) also needs alias following (GHSA-h5c8-rqwp-cp95, PYSEC-2026-1473).

## Working agreement

- Work in stages. The user gives one stage prompt at a time. Do only what it asks.
- Use subagents in parallel when a stage has independent pieces of work. Do not use them for small sequential tasks.
- End each stage with a report in the format the prompt asks for, then stop and wait.
- End each stage with a git commit named `Stage N: ...`.
- Explain concepts along the way. The user is a security engineer who is new to the Cloudflare developer platform and wants to learn.
- After each stage, append that stage's prompt to `PROMPTS.md`.
- Do not log in to Cloudflare or GitHub, deploy, or push unless a stage explicitly asks. Give the user the command instead.
- Do not use em dashes in docs or README text.

Planned stages:

1. Scaffold and Workers AI call.
2. Durable Object memory and chat UI.
3. Core engine: parsers, OSV client, version matching, tests.
4. Workflow pipeline, LLM explanation, prompt-injection guard.
5. Eval against real CVEs, docs, deploy.

## Decisions (approved)

1. Follow OSV aliases/related IDs (GHSA, PYSEC, etc.) when the queried record has no package-level data. Merge affected data and list every record ID used as evidence.
2. Evaluate every affected entry and range for a package before deciding. Report each installed copy separately.
3. Every AFFECTED / NOT_AFFECTED result carries the note: "Version-based only. Does not confirm whether the vulnerable code path is reachable."
4. CPU budget: parse uploads once and store a compact inventory, cap uploads at 2 MB, and test with a large lockfile early (Stage 3).
5. Keep LLM prompts short, call the LLM once per triage, and use a fake AI binding in tests.
6. If OSV fails or returns no usable package data, the verdict is UNKNOWN with an explicit reason ("lookup failed" vs "no package data").
7. NOT_PRESENT is only allowed from complete lockfiles (package-lock.json). A package missing from requirements.txt is UNKNOWN with reason "file may not list indirect dependencies".
8. Withdrawn advisories: still compute verdicts, but mark the result clearly "Advisory withdrawn on <date>" in both the data and the UI.
9. OSV `versions` list: an exact match of the installed version counts as AFFECTED.
10. `last_affected`: inclusive upper bound (that version is still affected).
11. `limit`: ignore for SEMVER/ECOSYSTEM ranges (it only applies to GIT ranges).
12. GIT ranges alongside SEMVER/ECOSYSTEM ranges: use the version ranges and add a coverage gap. UNKNOWN only when GIT ranges are all there is.
13. An affected entry with only a `versions` list and no evaluable ranges: an installed version NOT in the list is UNKNOWN ("advisory enumerates affected versions without ranges; later releases may also be affected"), not NOT_AFFECTED.
14. OSV fetch uses redirect "manual"; any 3xx response is treated as an error (unit tested).
15. Upload limits: 5 MB request cap, 10 files per session, empty requirements.txt rejected. (The 5 MB request cap no longer applies: since decision 16 the body is the raw file, so the request cap equals the file cap from decision 18.)
16. CPU design: uploads are sent as the raw request body (no JSON wrapping); the Worker validates sessionId, filename and size, and the Durable Object parses and stores (parsers stay pure in src/core). Triage loads only the components named in the advisory (getComponentsByNames) plus coverage info, never the full inventory.
17. Partial alias failure: if any alias fetch fails, add a coverage gap naming it.
18. Upload cap 150 KB (was 2 MB), chosen from production CPU measurements on 2026-12-03 after parsing moved into the Durable Object (raw body upload). DO CPU per upload: 150 KB about 6 ms (5 to 14), 200 KB about 12 ms (7 to 14), 1 MB 30 to 84 ms, 2 MB 58 to 104 ms; Worker CPU is now 1 to 3 ms for small files and 14 to 19 ms at 2 MB. Free plan CPU limit is 10 ms per request; the Workers Paid plan would remove this constraint. The README states this.
19. Keep the 150 KB upload cap. Document it honestly in the README with the measured numbers. Reviewers get sample files (samples/, public/samples/) instead of needing their own.
20. Deterministic "upgrade to": for each AFFECTED installed copy, recommendedUpgrade is the fixed version of the range that copy is inside. If that range has no fix, "no fixed version listed". The model receives only recommendedUpgrade, not the full fixed-version list.
21. Guard version rule: only check version numbers in sentences that mention upgrade/update/fix/patch. Also reject an explanation that recommends an upgrade version that is not the recommendedUpgrade.
22. If starting the Workflow throws, mark the run failed with "could not start lookup".
Stage 5 is the final stage: keep it simple, no new architecture.
