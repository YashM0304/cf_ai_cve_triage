# cf_ai_cve_triage

This project is a chat app that helps answer "Am I affected by this vulnerability?" You will upload a list of your project's dependencies and ask about a CVE or GHSA ID. Tested code will compare your versions with the public OSV advisory and choose the verdict. Llama 3.3 on Cloudflare Workers AI will only explain that verdict, never decide it. When evidence is missing, the answer will be UNKNOWN.

Status: work in progress. Right now, the Worker can send one question to Llama 3.3 and return the answer.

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

4. Open a second PowerShell window and send a test request:

```powershell
Invoke-RestMethod -Uri http://localhost:8787/api/ask -Method Post -ContentType "application/json" -Body '{"question":"What is a CVE?"}'
```

Press Ctrl+C in the first window to stop the Worker.

**Quota note:** Workers AI calls use your real Cloudflare account quota, even in local development.
