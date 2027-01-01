# MCP Setup Guide

`envshroud mcp` starts a zero-dependency stdio **Model Context Protocol (MCP)** server so AI coding agents can inspect `.env` schemas, diff env files, scan repos for leaked credentials, and redact log snippets **without ever reading plaintext `.env` values**.

## Security model

- By default, all file-based MCP tools are confined to the server's working directory (`cwd`). Paths escaping the project root (such as `../other/.env` or `/etc/passwd`) are rejected with `Access denied`.
- Pass `--allow-outside-cwd` only if you intentionally want tools to read paths outside the workspace.
- Raw secret values and `.env` comments are never returned by `envshroud_schema`, `envshroud_check`, `envshroud_diff`, `envshroud_scan`, or `envshroud_doctor`.

## Claude Code

```bash
claude mcp add envshroud -- npx -y envshroud mcp
```

Or in `.mcp.json` at the root of your project:

```json
{
  "mcpServers": {
    "envshroud": {
      "command": "npx",
      "args": ["-y", "envshroud", "mcp"]
    }
  }
}
```

## Claude Desktop

Add to `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "envshroud": {
      "command": "npx",
      "args": ["-y", "envshroud", "mcp"]
    }
  }
}
```

## Cursor

Add to `.cursor/mcp.json` (project-local) or `~/.cursor/mcp.json` (global):

```json
{
  "mcpServers": {
    "envshroud": {
      "command": "npx",
      "args": ["-y", "envshroud", "mcp"]
    }
  }
}
```

## Windsurf

Add to `~/.codeium/windsurf/mcp_config.json`:

```json
{
  "mcpServers": {
    "envshroud": {
      "command": "npx",
      "args": ["-y", "envshroud", "mcp"]
    }
  }
}
```

## Cline (VS Code)

Add under `mcpServers` in Cline's MCP settings JSON:

```json
{
  "mcpServers": {
    "envshroud": {
      "command": "npx",
      "args": ["-y", "envshroud", "mcp"]
    }
  }
}
```

## Zed

Add under `context_servers` in Zed's `settings.json`:

```json
{
  "context_servers": {
    "envshroud": {
      "command": "npx",
      "args": ["-y", "envshroud", "mcp"]
    }
  }
}
```

> **Note:** File-based tools are confined to the server's `cwd` by default—paths escaping the project root are rejected (`Access denied`) to prevent path traversal (see [Security model](#security-model)).

## VS Code Copilot

Create `.vscode/mcp.json` in your project root:

```json
{
  "servers": {
    "envshroud": {
      "type": "stdio",
      "command": "npx",
      "args": ["-y", "envshroud", "mcp"]
    }
  }
}
```

> **Note:** File-based tools are confined to the server's `cwd` by default—paths escaping the project root are rejected (`Access denied`) to prevent path traversal (see [Security model](#security-model)).

## Exposed tools

| Tool | Purpose |
| --- | --- |
| `envshroud_schema` | Safe `.env` manifest (names, inferred types, sensitivity, length buckets) |
| `envshroud_check` | Validate `.env` vs `.env.example` and flag leaked secrets in example files |
| `envshroud_diff` | Compare two env files safely via SHA-256 fingerprint |
| `envshroud_scan` | Scan files/dirs for leaked credentials (hashed redacted previews only) |
| `envshroud_redact` | Scrub secrets and credential patterns from arbitrary log text |
| `envshroud_doctor` | Check `.gitignore` coverage, `.env.example` drift, and config presence |

## Local (unpublished) usage

If running directly from a clone instead of npm:

```json
{
  "mcpServers": {
    "envshroud": {
      "command": "node",
      "args": ["/absolute/path/to/envshroud/src/cli.js", "mcp"]
    }
  }
}
```
