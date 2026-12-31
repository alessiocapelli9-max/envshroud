# envshroud

[![CI](https://github.com/alessiocapelli9-max/envshroud/actions/workflows/ci.yml/badge.svg)](https://github.com/alessiocapelli9-max/envshroud/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](./LICENSE)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](#)

Zero-dependency CLI and streaming library to run commands, scrub logs, scan repositories for leaked credentials, diff env files, generate safe `.env.example` templates, and audit configs **without leaking secrets** into terminal output, CI artifacts, or AI coding agent context windows.

- **Zero dependencies** — pure Node.js ESM (`>= 20`), ~26 kB packed
- **26 built-in credential patterns** — Anthropic, OpenAI, Stripe, GitHub, GitLab, AWS, Slack, Google, SendGrid, npm, PyPI, Hugging Face, Replicate, Resend, Linear, Supabase, PlanetScale, DigitalOcean, Doppler, Databricks, JWT, PEM private keys, `Authorization: Bearer`/`Basic` headers, and URI credentials
- **Chunk-boundary-safe streaming redaction** — catches secrets even when split across arbitrary chunks or encoded as URL-encoded, Base64, or JSON-escaped strings
- **Repo secret scanner with SARIF 2.1.0** — upload findings straight to GitHub Code Scanning, with `.envshroudignore`, inline `envshroud-ignore` comments, and opt-in Shannon entropy detection (`--entropy`)
- **Agent-safe `.env` tooling** — `schema`, `diff`, `init`, `check`, and `doctor` never print raw secret values
- **Project config support** — `.envshroudrc.json` / `envshroud.config.json`
- **TypeScript declarations included**

## Quickstart

```bash
# Run any command with .env injected and live stdout/stderr redaction
envshroud run -- npm test

# Inject only allowed keys (all .env secrets stay redacted in output)
envshroud run -e .env -e .env.local --allow DATABASE_URL,API_KEY -- node server.js

# Scrub piped output from any tool
my-tool 2>&1 | envshroud redact --mode hash

# Scan a repository for leaked secrets (text, json, or SARIF 2.1.0)
envshroud scan .
envshroud scan . --entropy --format sarif > envshroud.sarif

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

## GitHub Actions (SARIF Code Scanning)

```yaml
- name: Scan for leaked secrets
  run: npx envshroud scan . --format sarif --exit-zero > envshroud.sarif
- name: Upload SARIF
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: envshroud.sarif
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
  runWithRedaction,
} from 'envshroud';

const redactor = createRedactor(
  {
    API_KEY: 'example-secret-1234',
    DATABASE_URL: 'postgres://app:password@localhost:5432/mydb',
  },
  { mode: 'label' },
);

console.log(redactor.redact('Failed connecting with password'));
// Failed connecting with [REDACTED:DATABASE_URL]

// Streaming transform (chunk-boundary-safe)
process.stdin.pipe(redactor.createStream()).pipe(process.stdout);
```

## Try the interactive demo

```bash
node examples/demo.js
```

## Threat model & limitations

`envshroud` reduces accidental secret exposure in terminal output, piped logs, source repositories, CI artifacts, and AI coding agent contexts. It is **not** an OS-level sandbox: a child process that deliberately encrypts, reverses, or writes a secret to an arbitrary file can bypass stdout/stderr redaction.

## License

[MIT](./LICENSE) © 2026 Alessio Capelli
