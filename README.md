# envshroud

[![CI](https://github.com/alessiocapelli9-max/envshroud/actions/workflows/ci.yml/badge.svg)](https://github.com/alessiocapelli9-max/envshroud/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](./LICENSE)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](#)
[![Node >= 20](https://img.shields.io/badge/node-%3E%3D20-339933.svg)](https://nodejs.org)

**Stop AI coding agents, terminal logs, and CI artifacts from leaking your `.env` secrets.**

`envshroud` is a **zero-dependency** Node.js CLI, **stdio MCP server**, **reusable GitHub Action**, and streaming redaction library (`~31 kB`, pure ESM).

<p align="center">
  <img src="./docs/assets/demo.svg" alt="envshroud terminal demo showing live secret redaction, safe .env schema manifest, and repo scan" width="820" />
</p>

## Why?

| Without `envshroud` | With `envshroud` |
| --- | --- |
| AI agent reads `.env` to check variable names → plaintext secrets enter context & logs | `envshroud schema .env` / `envshroud mcp` exposes keys, types, and length buckets — **zero values** |
| Child process prints a DB password, Base64 token, or `Bearer` header in a crash log | `envshroud run -- <cmd>` scrubs stdout/stderr **in real time** across stream chunk boundaries |
| Developer accidentally commits an API key or forgets to update `.env.example` | `envshroud hook install`, `envshroud scan`, and `envshroud check` catch leaks before push/merge |

## Instant Quickstart

Try it right now with zero install (works directly from GitHub, or via `npx envshroud` once published to npm):

```bash
# Run any command with .env injected and live stdout/stderr redaction
npx github:alessiocapelli9-max/envshroud run -- npm test

# Inspect a safe .env manifest (zero secret values or comments ever printed)
npx github:alessiocapelli9-max/envshroud schema .env

# Scan a repository for leaked credentials (text, json, sarif, or inline github annotations)
npx github:alessiocapelli9-max/envshroud scan .

# Install a zero-dependency git pre-commit hook (preserves existing hooks)
npx github:alessiocapelli9-max/envshroud hook install
```

## Key Features

- **Zero runtime dependencies** — pure Node.js ESM (`>= 20`), tested on **Ubuntu, Windows, and macOS**
- **Built-in stdio MCP server (`envshroud mcp`)** — 6 secret-safe tools for **Claude Code, Claude Desktop, Cursor, Windsurf, and Cline** with default project-root path-traversal protection ([setup guide](./docs/mcp.md), [`server.json`](./server.json), [`llms.txt`](./llms.txt))
- **Chunk-boundary-safe streaming redaction** — catches exact values, URL-encoded, JSON-escaped, Base64, URI passwords, and multiline PEM keys even when split across arbitrary stream chunks
- **26 built-in credential patterns** — Anthropic, OpenAI, Stripe, GitHub, GitLab, AWS, Slack, Google, SendGrid, npm, PyPI, Hugging Face, Replicate, Resend, Linear, Supabase, PlanetScale, DigitalOcean, Doppler, Databricks, JWT, PEM private keys, `Authorization: Bearer`/`Basic` headers, and URI credentials — plus opt-in Shannon entropy detection (`--entropy`)
- **CI-native output** — `text`, `json`, **SARIF 2.1.0** (GitHub Code Scanning), and **`github`** inline PR annotations
- **Reusable GitHub Action (`action.yml`)** — drop into any workflow in 5 lines
- **TypeScript declarations included** (`types/index.d.ts`)

## Use as an MCP Server

See **[docs/mcp.md](./docs/mcp.md)** for copy-paste configs for **Claude Code, Claude Desktop, Cursor, Windsurf, and Cline**.

```json
{
  "mcpServers": {
    "envshroud": {
      "command": "npx",
      "args": ["-y", "github:alessiocapelli9-max/envshroud", "mcp"]
    }
  }
}
```

## Use as a GitHub Action

```yaml
- uses: actions/checkout@v7
- uses: alessiocapelli9-max/envshroud@v0.5.1
  with:
    path: '.'
    # diff: 'origin/main'  # uncomment with fetch-depth: 0 to scan PR diffs only
    format: 'sarif'
    sarif-file: 'envshroud.sarif'
    exit-zero: 'true'
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: envshroud.sarif
```

## All Commands

| Command | Description |
| --- | --- |
| `envshroud run [opts] -- <cmd>` | Inject `.env` (with optional `--allow`) and redact stdout/stderr live |
| `envshroud redact [opts]` | Stream-scrub piped stdin to stdout (`label`, `mask`, or `hash` mode) |
| `envshroud scan [path...]` | Recursively scan files (or `--staged`, or `--diff <ref>`) for leaked credentials |
| `envshroud schema [file]` | Print a safe `.env` manifest (names, inferred types, sensitivity, length buckets) |
| `envshroud check [file]` | Validate `.env` vs `.env.example` and catch real secrets in example files |
| `envshroud diff <a> <b>` | Compare two env files safely via SHA-256 fingerprint & type mismatches (`text`, `json`, or `markdown`) |
| `envshroud init [sourceEnv]` | Generate a safe `.env.example` template with typed placeholders |
| `envshroud doctor` | Check `.gitignore` coverage, `.env.example` drift, and config presence |
| `envshroud hook <install\|uninstall\|status>` | Manage a lightweight git pre-commit secret-scan hook |
| `envshroud mcp` | Start the secret-safe stdio MCP server for AI coding agents |

`check` reports an `EMPTY_VALUE` warning for each blank `.env` value by default. If your project intentionally leaves optional keys blank, use `envshroud check --strict --no-empty-check` to suppress those warnings. Strict mode still fails on all other warnings and errors. In the API, use `checkEnv({ envParsed, exampleParsed, strict: true, emptyCheck: false })`.

`scan --diff <ref>` scans only the files changed on the current branch since it left `<ref>` (`git diff <ref>...HEAD`), for example `envshroud scan --diff origin/main` in a pull request job. Git needs the history of both branches for this, so set `fetch-depth: 0` on `actions/checkout`.

## Exit codes

Every command exits `0` on success. A usage error, an unknown command or option, a missing file, or an invalid `--format` prints `envshroud error: ...` to stderr and exits `1`, for every command. `--help`, `--version`, and running with no command exit `0`.

| Command | Exit `0` | Non-zero |
| --- | --- | --- |
| `run` | The child command exits `0` | The child command's own exit code. A child killed by a signal, or one that cannot start, exits `1` |
| `redact` | stdin is fully streamed to stdout | `1` on a stream or setup error |
| `scan` | No error-level findings (warnings alone still pass), or no staged/changed files to scan | `1` when error-level findings exist. `--exit-zero` makes findings exit `0` instead, for advisory CI runs; usage errors still exit `1` |
| `schema` | The manifest is printed | `1` when the env file is missing or the format is invalid |
| `check` | No errors. Warnings alone still pass | `1` on errors. With `--strict`, warnings also exit `1` |
| `diff` | The two files have no key, value, or type drift | `1` when drift exists, or on a missing file or invalid format |
| `init` | The template is written | `1` when the source is missing, or the output exists without `--force` |
| `doctor` | No failed checks (warnings alone still pass) | `1` when any check fails |
| `hook` | `install`, `uninstall`, and `status` complete, including "not installed" status | `1` on an unknown hook subcommand or a filesystem error |
| `mcp` | The server shuts down normally when its stdio transport closes | `1` on a startup error |

## Configuration (`.envshroudrc.json`)

```json
{
  "mode": "hash",
  "minLength": 4,
  "entropy": false,
  "strict": false,
  "maskKeys": ["INTERNAL_SIGNING_VALUE"],
  "ignoreKeys": ["PUBLIC_APP_ID"],
  "ignorePaths": ["test/fixtures/"],
  "customPatterns": [
    {
      "name": "ACME_TOKEN",
      "regex": "\\bacme_[a-z0-9]{16,}\\b",
      "prefix": "acme_"
    }
  ]
}
```

`customPatterns` works across `scan`, `redact`, `run`, and `mcp` (including chunk-boundary holdback when `prefix` is specified). Add `// envshroud-ignore` on intentional synthetic test fixtures, or list paths/globs in `.envshroudignore`.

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
  scanToGithubAnnotations,
  checkToGithubAnnotations,
  loadConfig,
  compileCustomPatterns,
  MCP_TOOLS,
  callMcpTool,
  handleMcpMessage,
  startMcpServer,
  getHookStatus,
  installHook,
  uninstallHook,
  getStagedFiles,
  getChangedFiles,
  runWithRedaction,
} from 'envshroud';
```

## Contributing

Contributions are welcome! Check the **[good first issues](https://github.com/alessiocapelli9-max/envshroud/labels/good%20first%20issue)** and [CONTRIBUTING.md](./CONTRIBUTING.md).

## Threat model & limitations

`envshroud` reduces accidental secret exposure in terminal output, piped logs, source repositories, CI artifacts, and AI coding agent contexts. It is **not** an OS-level sandbox: a child process that deliberately encrypts, reverses, or writes a secret to an arbitrary file can bypass stdout/stderr redaction.

## License

[MIT](./LICENSE) © 2026 Alessio Capelli
