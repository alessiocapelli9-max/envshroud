# envshroud

[![CI](https://github.com/alessiocapelli9-max/envshroud/actions/workflows/ci.yml/badge.svg)](https://github.com/alessiocapelli9-max/envshroud/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](./LICENSE)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](#)

Zero-dependency CLI, **stdio MCP server**, **reusable GitHub Action**, and streaming library to run commands, scrub logs, scan repositories for leaked credentials, manage pre-commit hooks, diff env files, and audit configs **without exposing secrets** to terminals, CI artifacts, or AI coding agent context windows.

- **Zero dependencies** — pure Node.js ESM (`>= 20`)
- **Built-in MCP server (`envshroud mcp`)** — let Claude Code, Claude Desktop, Cursor, or Cline safely inspect `.env` schemas, diff env files, scan repos, and redact logs without ever reading raw `.env` values (with path-traversal protection enabled by default)
- **Git pre-commit hook (`envshroud hook install`)** — blocks commits with leaked secrets using `envshroud scan --staged` while preserving existing hooks
- **Reusable GitHub Action (`action.yml`)** — drop into any repo's workflow with optional SARIF 2.1.0 Code Scanning output
- **26 built-in credential patterns** — Anthropic, OpenAI, Stripe, GitHub, GitLab, AWS, Slack, Google, SendGrid, npm, PyPI, Hugging Face, Replicate, Resend, Linear, Supabase, PlanetScale, DigitalOcean, Doppler, Databricks, JWT, PEM private keys, `Authorization: Bearer`/`Basic` headers, and URI credentials
- **Chunk-boundary-safe streaming redaction** — catches secrets even when split across arbitrary chunks or encoded as URL-encoded, Base64, or JSON-escaped strings
- **TypeScript declarations included**

## Quickstart

```bash
# Run any command with .env injected and live stdout/stderr redaction
envshroud run -- npm test

# Inject only allowed keys (all .env secrets stay redacted in output)
envshroud run -e .env -e .env.local --allow DATABASE_URL,API_KEY -- node server.js

# Scrub piped output from any tool
my-tool 2>&1 | envshroud redact --mode hash

# Scan a repository (or only staged files) for leaked secrets
envshroud scan .
envshroud scan --staged
envshroud scan . --entropy --format sarif > envshroud.sarif

# Install a zero-dependency git pre-commit hook
envshroud hook install
envshroud hook status

# Start the secret-safe stdio MCP server for AI coding agents
envshroud mcp

# Inspect a safe .env manifest (no secret values or comments ever printed)
envshroud schema .env
envshroud schema .env --json

# Compare staging vs production without exposing values (SHA-256 hash comparison)
envshroud diff .env.staging .env.production

# Generate a safe .env.example from an existing .env
envshroud init .env --out .env.example

# Validate .env against .env.example in CI
envshroud check .env --example .env.example --strict
envshroud check .env --example .env.example --format sarif

# Check repository env hygiene (.gitignore, .env.example drift, config)
envshroud doctor
```

## Use as an MCP Server (Claude Code / Claude Desktop / Cursor / Windsurf / Cline)

Give your coding agent safe visibility into your project's `.env` structure and secret scans **without letting it read plaintext secrets**. See [docs/mcp.md](./docs/mcp.md) for full setup snippets for Claude Code, Claude Desktop, Cursor, Windsurf, and Cline.

```json
{
  "mcpServers": {
    "envshroud": {
      "command": "envshroud",
      "args": ["mcp"]
    }
  }
}
```

Exposed MCP tools (all restricted to the project root by default unless `--allow-outside-cwd` is passed):
- `envshroud_schema` — inspect keys, inferred types, sensitivity flags, and coarse length buckets
- `envshroud_check` — validate `.env` against `.env.example` and detect real secrets in example files
- `envshroud_diff` — compare two env files by key presence, type, and SHA-256 fingerprint
- `envshroud_scan` — scan files/directories and return redacted hashed previews only
- `envshroud_redact` — scrub log snippets against `.env` and built-in credential patterns
- `envshroud_doctor` — check `.gitignore`, `.env.example` drift, and config presence

## Use as a GitHub Action

```yaml
- uses: actions/checkout@v5
- uses: alessiocapelli9-max/envshroud@v0.3.0
  with:
    path: '.'
    format: 'sarif'
    sarif-file: 'envshroud.sarif'
    exit-zero: 'true'
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: envshroud.sarif
```

## Redaction modes

| Mode | Output example | Use case |
| --- | --- | --- |
| `label` (default) | `[REDACTED:API_KEY]` | Debug which variable leaked without exposing its value |
| `mask` | `[REDACTED]` | Uniform scrubbing |
| `hash` | `[REDACTED:API_KEY#a1b2c3d4]` | Correlate repeated occurrences of the same secret safely |

## Configuration (`.envshroudrc.json`)

```json
{
  "mode": "hash",
  "minLength": 4,
  "entropy": false,
  "strict": false,
  "maskKeys": ["INTERNAL_SIGNING_VALUE"],
  "ignoreKeys": ["PUBLIC_APP_ID"],
  "ignorePaths": ["test/fixtures/"]
}
```

## Ignoring intentional test fixtures in `scan`

Add an inline comment on the same line:

```js
const sample = "ghp_..."; // envshroud-ignore
```

Or add paths/globs to `.envshroudignore`:

```text
fixtures/
*.snap
```

## Programmatic API

```js
import {
  parseEnv,
  loadEnvFile,
  createRedactor,
  describeEnv,
  checkEnv,
  scanText,
  scanPaths,
  diffEnv,
  generateExampleEnv,
  runDoctor,
  scanToSarif,
  checkToSarif,
  loadConfig,
  MCP_TOOLS,
  callMcpTool,
  handleMcpMessage,
  startMcpServer,
  getHookStatus,
  installHook,
  uninstallHook,
  getStagedFiles,
  runWithRedaction,
} from 'envshroud';
```

## Try the interactive demo

```bash
node examples/demo.js
```

## Threat model & limitations

`envshroud` reduces accidental secret exposure in terminal output, piped logs, source repositories, CI artifacts, and AI coding agent contexts. It is **not** an OS-level sandbox: a child process that deliberately encrypts, reverses, or writes a secret to an arbitrary file can bypass stdout/stderr redaction.

## License

[MIT](./LICENSE) © 2026 Alessio Capelli
