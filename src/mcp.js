import { existsSync, readFileSync } from 'node:fs';
import { relative, resolve, isAbsolute } from 'node:path';
import { createInterface } from 'node:readline';
import { loadEnvFile } from './env-parser.js';
import { describeEnv, checkEnv } from './audit.js';
import { scanPaths } from './scanner.js';
import { diffEnv, runDoctor } from './diff.js';
import { createRedactor } from './redactor.js';
import { loadConfig } from './config.js';

const PKG_VERSION = JSON.parse(
  readFileSync(new URL('../package.json', import.meta.url), 'utf8'),
).version;

const SUPPORTED_PROTOCOL_VERSIONS = ['2025-03-26', '2024-11-05'];

export const MCP_TOOLS = [
  {
    name: 'envshroud_schema',
    description:
      'Inspect a .env file structure (variable names, inferred types, sensitivity flags, coarse length buckets, syntax errors) without ever returning raw secret values.',
    inputSchema: {
      type: 'object',
      properties: {
        file: {
          type: 'string',
          description: 'Path to the .env file relative to the project root (default: ".env").',
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'envshroud_check',
    description:
      'Audit a .env file against .env.example for missing keys, undocumented keys, empty values, duplicates, syntax errors, and accidental real secrets in the example file.',
    inputSchema: {
      type: 'object',
      properties: {
        envFile: {
          type: 'string',
          description: 'Path to .env file relative to project root (default: ".env").',
        },
        exampleFile: {
          type: 'string',
          description: 'Path to example file relative to project root (default: ".env.example").',
        },
        strict: {
          type: 'boolean',
          description: 'Treat warnings as failures.',
        },
        emptyCheck: {
          type: 'boolean',
          description: 'Report EMPTY_VALUE warnings for blank .env values (default: true).',
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'envshroud_diff',
    description:
      'Safely compare two env files by key presence, inferred type, and SHA-256 value fingerprint without revealing raw secret values.',
    inputSchema: {
      type: 'object',
      properties: {
        leftFile: { type: 'string', description: 'First env file path.' },
        rightFile: { type: 'string', description: 'Second env file path.' },
      },
      required: ['leftFile', 'rightFile'],
      additionalProperties: false,
    },
  },
  {
    name: 'envshroud_scan',
    description:
      'Scan files or directories for accidentally committed credentials and auth headers. Returns file/line/column and hashed redacted previews only (never raw secrets).',
    inputSchema: {
      type: 'object',
      properties: {
        targets: {
          type: 'array',
          items: { type: 'string' },
          description: 'Relative paths to scan (default: ["."]).',
        },
        entropy: {
          type: 'boolean',
          description: 'Enable opt-in high-entropy secret detection.',
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'envshroud_redact',
    description:
      'Scrub sensitive values and known credential patterns from arbitrary log text using the project .env file (without exposing the .env values themselves).',
    inputSchema: {
      type: 'object',
      properties: {
        text: { type: 'string', description: 'Log or output text to redact.' },
        mode: {
          type: 'string',
          enum: ['label', 'mask', 'hash'],
          description: 'Placeholder style (default: "label").',
        },
      },
      required: ['text'],
      additionalProperties: false,
    },
  },
  {
    name: 'envshroud_doctor',
    description:
      'Run repository env-hygiene checks (.gitignore coverage, .env.example drift, and config presence).',
    inputSchema: {
      type: 'object',
      properties: {},
      additionalProperties: false,
    },
  },
];

function resolveSafePath(cwd, inputPath, allowOutsideCwd) {
  const full = resolve(cwd, inputPath);
  if (allowOutsideCwd) return full;
  const rel = relative(cwd, full);
  if (rel.startsWith('..') || isAbsolute(rel)) {
    throw new Error(`Access denied: "${inputPath}" escapes the project root.`);
  }
  return full;
}

/**
 * Execute a single MCP tool call safely inside `cwd`.
 *
 * @param {string} name
 * @param {Record<string, any>} args
 * @param {{ cwd?: string, allowOutsideCwd?: boolean }} [options]
 */
export function callMcpTool(name, args = {}, options = {}) {
  const cwd = resolve(options.cwd ?? process.cwd());
  const allowOutsideCwd = options.allowOutsideCwd === true;
  const config = loadConfig({ cwd });

  switch (name) {
    case 'envshroud_schema': {
      const target = resolveSafePath(cwd, args.file ?? '.env', allowOutsideCwd);
      if (!existsSync(target)) {
        throw new Error(`Env file not found: ${args.file ?? '.env'}`);
      }
      return describeEnv(loadEnvFile(target), {
        maskKeys: config.maskKeys,
        ignoreKeys: config.ignoreKeys,
      });
    }

    case 'envshroud_check': {
      const envRel = args.envFile ?? '.env';
      const exampleRel = args.exampleFile ?? '.env.example';
      const envFull = resolveSafePath(cwd, envRel, allowOutsideCwd);
      const exampleFull = resolveSafePath(cwd, exampleRel, allowOutsideCwd);
      const envParsed = existsSync(envFull) ? loadEnvFile(envFull) : null;
      const exampleParsed = existsSync(exampleFull) ? loadEnvFile(exampleFull) : null;
      if (!envParsed && !exampleParsed) {
        throw new Error(`Neither ${envRel} nor ${exampleRel} was found.`);
      }
      return checkEnv({
        envParsed,
        exampleParsed,
        strict: args.strict ?? config.strict ?? false,
        emptyCheck: args.emptyCheck ?? true,
        maskKeys: config.maskKeys,
        ignoreKeys: config.ignoreKeys,
      });
    }

    case 'envshroud_diff': {
      if (!args.leftFile || !args.rightFile) {
        throw new Error('Both "leftFile" and "rightFile" are required.');
      }
      const leftFull = resolveSafePath(cwd, args.leftFile, allowOutsideCwd);
      const rightFull = resolveSafePath(cwd, args.rightFile, allowOutsideCwd);
      if (!existsSync(leftFull)) throw new Error(`File not found: ${args.leftFile}`);
      if (!existsSync(rightFull)) throw new Error(`File not found: ${args.rightFile}`);
      return diffEnv(loadEnvFile(leftFull), loadEnvFile(rightFull), {
        maskKeys: config.maskKeys,
        ignoreKeys: config.ignoreKeys,
      });
    }

    case 'envshroud_scan': {
      const rawTargets = Array.isArray(args.targets) && args.targets.length > 0 ? args.targets : ['.'];
      const safeTargets = rawTargets.map((t) => {
        const full = resolveSafePath(cwd, t, allowOutsideCwd);
        return allowOutsideCwd ? full : relative(cwd, full) || '.';
      });
      return scanPaths(safeTargets, {
        cwd,
        ignorePaths: config.ignorePaths,
        entropy: args.entropy ?? config.entropy ?? false,
        customPatterns: config.customPatterns,
      });
    }

    case 'envshroud_redact': {
      if (typeof args.text !== 'string') {
        throw new Error('"text" must be a string.');
      }
      const envFull = resolveSafePath(cwd, '.env', allowOutsideCwd);
      const envValues = existsSync(envFull) ? loadEnvFile(envFull).values : {};
      const redactor = createRedactor(envValues, {
        mode: args.mode ?? config.mode ?? 'label',
        minLength: config.minLength ?? 4,
        patterns: config.patterns ?? true,
        variants: config.variants ?? true,
        customPatterns: config.customPatterns,
        maskKeys: config.maskKeys,
        ignoreKeys: config.ignoreKeys,
      });
      return {
        redacted: redactor.redact(args.text),
        secretCount: redactor.secretCount,
      };
    }

    case 'envshroud_doctor': {
      return runDoctor({ cwd, configPath: config.path });
    }

    default:
      throw new Error(`Unknown tool: ${name}`);
  }
}

/**
 * Handle a single parsed JSON-RPC 2.0 request for the MCP stdio server.
 * Returns a response object, or `null` for notifications.
 *
 * @param {any} message
 * @param {{ cwd?: string, allowOutsideCwd?: boolean }} [options]
 */
export function handleMcpMessage(message, options = {}) {
  if (!message || typeof message !== 'object' || message.jsonrpc !== '2.0') {
    return {
      jsonrpc: '2.0',
      id: message?.id ?? null,
      error: { code: -32600, message: 'Invalid JSON-RPC 2.0 request.' },
    };
  }

  const hasId = Object.prototype.hasOwnProperty.call(message, 'id');
  const { id, method, params } = message;

  // Notifications carry no id and expect no reply
  if (!hasId) {
    return null;
  }

  if (method === 'initialize') {
    const requested = params?.protocolVersion;
    const protocolVersion = SUPPORTED_PROTOCOL_VERSIONS.includes(requested)
      ? requested
      : SUPPORTED_PROTOCOL_VERSIONS[0];
    return {
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion,
        capabilities: { tools: {} },
        serverInfo: {
          name: 'envshroud',
          version: PKG_VERSION,
        },
      },
    };
  }

  if (method === 'ping') {
    return { jsonrpc: '2.0', id, result: {} };
  }

  if (method === 'tools/list') {
    return {
      jsonrpc: '2.0',
      id,
      result: { tools: MCP_TOOLS },
    };
  }

  if (method === 'tools/call') {
    const toolName = params?.name;
    const toolArgs = params?.arguments ?? {};
    try {
      const data = callMcpTool(toolName, toolArgs, options);
      return {
        jsonrpc: '2.0',
        id,
        result: {
          content: [{ type: 'text', text: JSON.stringify(data, null, 2) }],
          isError: false,
        },
      };
    } catch (err) {
      return {
        jsonrpc: '2.0',
        id,
        result: {
          content: [{ type: 'text', text: err.message }],
          isError: true,
        },
      };
    }
  }

  return {
    jsonrpc: '2.0',
    id,
    error: { code: -32601, message: `Method not found: ${method}` },
  };
}

/**
 * Start the stdio MCP server loop reading newline-delimited JSON-RPC 2.0
 * messages from `input` and writing responses to `output`.
 *
 * @param {{
 *   cwd?: string,
 *   allowOutsideCwd?: boolean,
 *   input?: NodeJS.ReadableStream,
 *   output?: NodeJS.WritableStream,
 * }} [options]
 */
export async function startMcpServer(options = {}) {
  const input = options.input ?? process.stdin;
  const output = options.output ?? process.stdout;
  const rl = createInterface({ input, crlfDelay: Infinity });

  for await (const line of rl) {
    const trimmed = line.trim();
    if (!trimmed) continue;

    let msg;
    try {
      msg = JSON.parse(trimmed);
    } catch {
      output.write(
        `${JSON.stringify({
          jsonrpc: '2.0',
          id: null,
          error: { code: -32700, message: 'Parse error: invalid JSON.' },
        })}\n`,
      );
      continue;
    }

    const response = handleMcpMessage(msg, options);
    if (response !== null) {
      output.write(`${JSON.stringify(response)}\n`);
    }
  }
}
