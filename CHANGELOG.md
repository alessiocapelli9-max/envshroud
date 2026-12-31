# Changelog

All notable changes to `envshroud` are documented here.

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
