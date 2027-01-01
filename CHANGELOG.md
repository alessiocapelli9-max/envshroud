# Changelog

All notable changes to `envshroud` are documented here.

## 0.5.1 — 2026-12-31

### Added
- **`envshroud scan --diff <ref>`** and **`getChangedFiles(baseRef, options)`** API with `-z` + `--relative` (handling Unicode paths & subdirectory scans), empty-ref check, and leading-`-` option-injection guard — thank you `@uniplanck` (#21)!
- **GitHub Action `diff` input** in `action.yml` for PR-diff scanning in CI (plus `github` format documented in input description)

### Security
- Hardened `action.yml` to pass all action inputs via `env:` and bash arrays instead of interpolating `${{ inputs.* }}` directly into shell commands

## 0.5.0 — 2026-12-31

### Added
- **Custom secret patterns (`customPatterns` in `.envshroudrc.json` and programmatic API)** via `compileCustomPatterns()`, with strict validation rejecting invalid names, bad regexes, and zero-length matches; supported in `scan`, `redact`, `run`, and `mcp` including chunk-boundary prefix holdback
- **`envshroud diff --format markdown`** (or `md`) for PR- and incident-ready env drift tables with zero raw secret values
- **MCP `emptyCheck` option on `envshroud_check`** exposing `--no-empty-check` to AI coding agents
- **Docker `--env-file` compatibility test suite** and empty inline-comment parser fix (`KEY= # comment`) — thank you `@techkayacodes` (#19)!
- **`--no-empty-check` flag on `envshroud check`** (`emptyCheck?: boolean` API option) — thank you `@Phoenix0531-sudo` (#20)!
- **`server.json`** MCP Registry manifest and **`llms.txt`** concise AI-agent guide

## 0.4.1 — 2026-12-31

### Added
- Animated terminal demo SVG (`docs/assets/demo.svg`) embedded in `README.md`
- Launch-ready README rewrite highlighting the problem/solution matrix and instant GitHub/npm usage
- Ready-to-paste Show HN / Reddit / awesome-list launch kit (`docs/LAUNCH_KIT.md`)
- 10 new well-scoped `good first issue` roadmap tickets for contributors

## 0.4.0 — 2026-12-31

### Added
- `--format github` workflow command annotations on `envshroud scan` and `envshroud check` for inline PR annotations without Code Scanning (closes #4)
- Multi-client MCP setup guide at `docs/mcp.md` covering Claude Code, Claude Desktop, Cursor, Windsurf, and Cline (closes #5)
- Streaming throughput benchmark script at `examples/bench.js` using `node:perf_hooks` (closes #7)
- Merged Dependabot updates bumping `actions/checkout` and `actions/setup-node` to `v7`

## 0.3.1 — 2026-12-31

### Added
- Cross-platform CI matrix covering Ubuntu (`20.x`, `22.x`, `24.x`), Windows (`24.x`), and macOS (`24.x`)
- Tag-triggered npm release workflow (`.github/workflows/release.yml`) with provenance when `NPM_TOKEN` is configured
- Weekly scheduled security scan workflow (`.github/workflows/security.yml`)
- Dependabot config (`.github/dependabot.yml`) for weekly GitHub Actions updates
- `CODE_OF_CONDUCT.md` and `PUBLISHING.md`

## 0.3.0 — 2026-12-31

### Added
- Built-in zero-dependency stdio **MCP server** (`envshroud mcp`) exposing 6 secret-safe tools (`envshroud_schema`, `envshroud_check`, `envshroud_diff`, `envshroud_scan`, `envshroud_redact`, `envshroud_doctor`) with project-root path-traversal protection enabled by default
- Zero-dependency git pre-commit hook manager (`envshroud hook install|uninstall|status`) that preserves existing user hook commands
- `envshroud scan --staged` for scanning only git-staged files
- Reusable composite GitHub Action (`action.yml`) with SARIF 2.1.0 support
- Upgraded CI workflow to `actions/checkout@v5` and `actions/setup-node@v5` (clearing Node 20 runner deprecation warnings) and self-tests `./` composite action

## 0.2.0 — 2026-12-31

### Added
- `envshroud scan` recursive repository secret scanner with `.envshroudignore`, inline `envshroud-ignore` comments, binary/vendor skipping, and `--exit-zero`
- Opt-in Shannon entropy secret detection (`--entropy`)
- `envshroud diff <a> <b>` safe env comparison using SHA-256 hash comparison and type mismatch detection
- `envshroud init` safe `.env.example` generator with typed placeholders
- `envshroud doctor` repository env-hygiene checker (`.gitignore`, `.env.example` drift, config)
- SARIF 2.1.0 output (`--format sarif`) for `scan` and `check`
- Project configuration file support (`.envshroudrc.json` / `envshroud.config.json`)
- Expanded built-in secret patterns (26 total), including GitLab, SendGrid, npm, PyPI, Hugging Face, Replicate, Resend, Linear, Supabase, PlanetScale, DigitalOcean, Doppler, Databricks, and `Authorization: Bearer`/`Basic` headers
- `examples/demo.js`, `SECURITY.md`, GitHub issue/PR templates, and full TypeScript declarations

### Fixed
- Fixed `runWithRedaction` mutating `childEnv` when adding filtered `--allow` secrets to the redactor
- Fixed `ASSIGNMENT_RE` in `src/scanner.js` so bare camelCase names like `apiKey` match in entropy scan mode

## 0.1.0 — 2026-12-31

### Added
- Initial release with `run`, `redact`, `schema`, and `check` CLI commands
- Zero-dependency `.env` parser, key/value classifier, chunk-boundary-safe streaming redactor, and test suite
