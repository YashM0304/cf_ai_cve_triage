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
