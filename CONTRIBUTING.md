# Contributing to envshroud

Contributions, bug reports, and ideas are welcome!

## Local development

No install or build step is required (`envshroud` has zero runtime or dev dependencies).

```bash
node --version   # Node.js >= 20
npm test
```

## Guidelines

- Keep runtime dependencies at **zero**.
- Never include real secret values in test fixtures, error messages, or diagnostics.
- Add tests under `test/` for any new parser behavior, redaction rule, or CLI flag.
- Update `types/index.d.ts` when changing public exports or option shapes.

## Ideas for contributors

- Additional token/provider patterns (with low false-positive rates and unit tests)
- SARIF output format for `envshroud check`
- Support for `--env-json` / Docker env-file formats
- Integration guides for CI providers and MCP servers
