# Launch Kit for `envshroud`

Ready-to-paste, authentic, zero-hype copy for launching `envshroud`.

---

## 1. Before posting (2-minute checklist)
1. Publish to npm once your account is set up:
   ```powershell
   cd C:\Users\aless\.gemini\antigravity\scratch\envshroud
   npm.cmd login
   npm.cmd publish --access public
   ```
   *(Optional: add `NPM_TOKEN` in GitHub Settings → Secrets and variables → Actions so future `v*` tags publish automatically with provenance.)*
2. List the GitHub Action on the Marketplace:
   Open the latest release → **Edit** → check **Publish this Action to the GitHub Marketplace** → pick **Security** & **Continuous Integration** → Save.
3. Update `npx github:alessiocapelli9-max/envshroud` in `README.md` to `npx envshroud` after publishing.

---

## 2. Show HN

**Title:** `Show HN: envshroud – Zero-dep CLI & MCP server to keep .env secrets out of AI agents`

**Body:**
> When using Claude Code / Cursor / Codex on local repos, the same annoyance kept coming up: agents want to know which env vars exist and run test commands, but reading `.env` or crash logs leaks plaintext secrets into context windows.
>
> I built **envshroud** (zero runtime dependencies, pure Node.js >= 20, MIT):
>
> - `envshroud mcp`: stdio MCP server with 6 safe tools (`schema`, `check`, `diff`, `scan`, `redact`, `doctor`). Path-traversal confined to cwd by default — agents see variable names, inferred types, and coarse length buckets, never values.
> - `envshroud run -- <cmd>`: injects `.env` (with optional `--allow` filtering) and redacts stdout/stderr in real time across stream chunk boundaries, including URL-encoded, Base64, JSON-escaped, URI password, and PEM-line variants.
> - `envshroud scan`: 26 credential patterns + opt-in Shannon entropy detection, with `text`, `json`, SARIF 2.1.0, and `--format github` inline PR annotations.
> - `envshroud hook install`: managed git pre-commit hook that preserves existing hooks.
> - Reusable composite GitHub Action (`action.yml`).
>
> Repo: https://github.com/alessiocapelli9-max/envshroud
>
> Note: it prevents *accidental* leakage in logs, repos, and agent contexts — it's not an OS sandbox. Happy to hear what token formats or agent integrations would be most useful next!

---

## 3. Reddit (`r/ClaudeCode`, `r/node`, `r/LocalLLaMA`)

**Title:** `Built a zero-dependency MCP server + CLI so AI coding agents can inspect .env schemas and scan logs without seeing plaintext secrets`

**Body:**
> I kept running into the tradeoff where coding agents need to know *what* env vars exist (or run tests with `.env`), without leaking actual API keys into transcripts and logs.
>
> So I built **envshroud** (MIT, zero deps, Node 20+, tested on Linux/macOS/Windows):
> - **MCP server (`envshroud mcp`)**: gives Claude Code / Claude Desktop / Cursor / Windsurf / Cline 6 secret-safe tools (`schema`, `check`, `diff`, `scan`, `redact`, `doctor`) with cwd path-traversal protection enabled by default.
> - **Live redaction (`envshroud run -- npm test`)**: scrubs exact values, URL-encoded, Base64, JSON-escaped, URI passwords, `Authorization` headers, and chunk-split tokens from stdout/stderr.
> - **Repo scanner + pre-commit hook (`envshroud scan`, `envshroud hook install`)**: 26 patterns + opt-in entropy mode + SARIF 2.1.0 & inline GitHub annotations.
> - **Safe env tooling**: `diff` (SHA-256 hash comparison), `init` (safe `.env.example` generator), `doctor` (`.gitignore` & drift checks).
>
> GitHub: https://github.com/alessiocapelli9-max/envshroud
>
> Would love feedback on false positives, missing provider patterns, or editor MCP quirks!

---

## 4. Awesome-list PR candidates (submit clean PRs after publishing to npm!)

- **MCP servers:** `https://github.com/punkpeye/awesome-mcp-servers` (~100k stars — follow their exact `CONTRIBUTING.md` alphabetical/category format)
- **MCP servers (alt):** `https://github.com/appcypher/awesome-mcp-servers` (~5.8k stars)
- **Security tools:** `https://github.com/sbilly/awesome-security` (~15k stars)
