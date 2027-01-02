#!/usr/bin/env node
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { pipeline } from 'node:stream/promises';
import { loadEnvFile, loadEnvJsonFile } from './env-parser.js';
import { createRedactor } from './redactor.js';
import { checkEnv, describeEnv } from './audit.js';
import { scanPaths } from './scanner.js';
import { diffEnv, generateExampleEnv, runDoctor } from './diff.js';
import {
  checkToGithubAnnotations,
  checkToSarif,
  scanToGithubAnnotations,
  scanToSarif,
} from './sarif.js';
import { loadConfig } from './config.js';
import { startMcpServer } from './mcp.js';
import {
  getChangedFiles,
  getHookStatus,
  getStagedFiles,
  installHook,
  uninstallHook,
} from './hooks.js';
import { runWithRedaction } from './runner.js';

const PKG_VERSION = JSON.parse(
  readFileSync(new URL('../package.json', import.meta.url), 'utf8'),
).version;

const HELP_TEXT = `envshroud v${PKG_VERSION}
Run commands, scrub piped logs, scan repositories, manage pre-commit hooks,
and expose secret-safe MCP tools without leaking credentials to AI agents.

Usage:
  envshroud run [options] -- <command> [args...]
  envshroud redact [options]
  envshroud scan [path...] [options]
  envshroud schema [file] [options]
  envshroud check [file] [options]
  envshroud diff <fileA> <fileB> [options]
  envshroud init [sourceEnv] [options]
  envshroud doctor [options]
  envshroud hook <install|uninstall|status> [options]
  envshroud mcp [options]

Commands:
  run       Load .env file(s), inject into a child command, and redact stdout/stderr live
  redact    Read stdin and stream redacted text to stdout
  scan      Recursively scan files/directories (or --staged / --diff) for leaked credentials
  schema    Print a safe manifest of env variable names/types/length buckets (no values)
  check     Validate .env against .env.example and scan example files for leaked secrets
  diff      Compare two env files safely (key drift, hash mismatch, type mismatch)
  init      Generate a safe .env.example template from an existing .env file
  doctor    Check repository env hygiene (.gitignore, .env.example drift, config)
  hook      Install, uninstall, or inspect the git pre-commit secret-scan hook
  mcp       Start a zero-dependency stdio MCP server for AI coding agents

Options:
  -e, --env-file <path>    Env file to load (repeatable; defaults to .env if present)
      --env-json <path>    Flat JSON object of secrets to load (repeatable; e.g. a Vault export)
      --example <path>     Example file for 'check' (defaults to .env.example if present)
  -o, --out <path>         Output file path for 'init' (defaults to .env.example)
      --config <path>      Config file path (.envshroudrc.json / envshroud.config.json)
      --mode <mode>        Redaction format: label (default), mask, or hash
      --format <fmt>       Output format: text (default), json, sarif, or github
      --allow <keys>       Comma-separated env keys to inject into child ('run' only)
      --mask <keys>        Comma-separated extra keys to force-mask
      --ignore <keys>      Comma-separated keys to never mask
      --ignore-path <p>    Path/glob to ignore in 'scan' (repeatable)
      --staged             Scan only git-staged files ('scan' only)
      --diff <ref>         Scan only files changed since <ref>, e.g. origin/main ('scan' only)
      --entropy            Enable opt-in high-entropy secret detection ('scan' / 'hook')
      --include-env        Include .env files when running 'scan'
      --placeholder-all    Replace all values (not just sensitive ones) in 'init'
      --force              Overwrite existing output file in 'init'
      --allow-outside-cwd  Allow MCP tools to access paths outside cwd (off by default)
      --no-inherit-mask    Do not auto-mask sensitive keys already in process.env
      --no-patterns        Disable built-in token/API-key pattern redaction
      --no-variants        Disable URL-encoded, JSON-escaped, and Base64 variants
      --min-length <n>     Minimum secret length to redact (default: 4)
      --shell              Run command via the system shell ('run' only)
      --strict             Fail 'check' on warnings as well as errors
      --no-empty-check     Suppress EMPTY_VALUE warnings for blank .env values ('check' only)
      --exit-zero          Always exit 0 from 'scan' (advisory CI mode)
      --json               Shorthand for --format json
  -h, --help               Show this help message
  -v, --version            Show version number

Examples:
  envshroud run -- npm test
  envshroud scan . --format sarif > envshroud.sarif
  envshroud scan --staged
  envshroud scan --diff origin/main
  envshroud hook install
  envshroud mcp
  envshroud diff .env.staging .env.production
  envshroud init .env --out .env.example
  envshroud doctor
`;

function splitCsv(raw) {
  return raw
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
}

function parseCliArgs(argv) {
  const dashDashIdx = argv.indexOf('--');
  const flagArgs = dashDashIdx === -1 ? argv : argv.slice(0, dashDashIdx);
  const commandArgs = dashDashIdx === -1 ? [] : argv.slice(dashDashIdx + 1);

  const opts = {
    envFiles: [],
    envJsonFiles: [],
    example: null,
    out: null,
    configPath: null,
    mode: undefined,
    format: 'text',
    allow: [],
    mask: [],
    ignore: [],
    ignorePaths: [],
    staged: false,
    diffRef: null,
    entropy: undefined,
    includeEnv: false,
    placeholderAll: false,
    force: false,
    allowOutsideCwd: false,
    inheritMask: undefined,
    patterns: undefined,
    variants: undefined,
    minLength: undefined,
    shell: false,
    strict: undefined,
    emptyCheck: true,
    exitZero: false,
    help: false,
    version: false,
    positionals: [],
  };

  for (let i = 0; i < flagArgs.length; i++) {
    const arg = flagArgs[i];

    const takeValue = (name) => {
      i++;
      if (i >= flagArgs.length) {
        throw new Error(`Option ${name} requires a value.`);
      }
      return flagArgs[i];
    };

    if (arg === '-h' || arg === '--help') {
      opts.help = true;
    } else if (arg === '-v' || arg === '--version') {
      opts.version = true;
    } else if (arg === '-e' || arg === '--env-file') {
      opts.envFiles.push(takeValue(arg));
    } else if (arg.startsWith('--env-file=')) {
      opts.envFiles.push(arg.slice('--env-file='.length));
    } else if (arg === '--env-json') {
      opts.envJsonFiles.push(takeValue(arg));
    } else if (arg.startsWith('--env-json=')) {
      opts.envJsonFiles.push(arg.slice('--env-json='.length));
    } else if (arg === '--example') {
      opts.example = takeValue(arg);
    } else if (arg.startsWith('--example=')) {
      opts.example = arg.slice('--example='.length);
    } else if (arg === '-o' || arg === '--out') {
      opts.out = takeValue(arg);
    } else if (arg.startsWith('--out=')) {
      opts.out = arg.slice('--out='.length);
    } else if (arg === '--config') {
      opts.configPath = takeValue(arg);
    } else if (arg.startsWith('--config=')) {
      opts.configPath = arg.slice('--config='.length);
    } else if (arg === '--mode') {
      opts.mode = takeValue(arg);
    } else if (arg.startsWith('--mode=')) {
      opts.mode = arg.slice('--mode='.length);
    } else if (arg === '--format') {
      opts.format = takeValue(arg);
    } else if (arg.startsWith('--format=')) {
      opts.format = arg.slice('--format='.length);
    } else if (arg === '--json') {
      opts.format = 'json';
    } else if (arg === '--allow') {
      opts.allow.push(...splitCsv(takeValue(arg)));
    } else if (arg.startsWith('--allow=')) {
      opts.allow.push(...splitCsv(arg.slice('--allow='.length)));
    } else if (arg === '--mask') {
      opts.mask.push(...splitCsv(takeValue(arg)));
    } else if (arg.startsWith('--mask=')) {
      opts.mask.push(...splitCsv(arg.slice('--mask='.length)));
    } else if (arg === '--ignore') {
      opts.ignore.push(...splitCsv(takeValue(arg)));
    } else if (arg.startsWith('--ignore=')) {
      opts.ignore.push(...splitCsv(arg.slice('--ignore='.length)));
    } else if (arg === '--ignore-path') {
      opts.ignorePaths.push(takeValue(arg));
    } else if (arg.startsWith('--ignore-path=')) {
      opts.ignorePaths.push(arg.slice('--ignore-path='.length));
    } else if (arg === '--staged') {
      opts.staged = true;
    } else if (arg === '--diff') {
      opts.diffRef = takeValue(arg);
    } else if (arg.startsWith('--diff=')) {
      opts.diffRef = arg.slice('--diff='.length);
    } else if (arg === '--entropy') {
      opts.entropy = true;
    } else if (arg === '--include-env') {
      opts.includeEnv = true;
    } else if (arg === '--placeholder-all') {
      opts.placeholderAll = true;
    } else if (arg === '--force') {
      opts.force = true;
    } else if (arg === '--allow-outside-cwd') {
      opts.allowOutsideCwd = true;
    } else if (arg === '--no-inherit-mask') {
      opts.inheritMask = false;
    } else if (arg === '--no-patterns') {
      opts.patterns = false;
    } else if (arg === '--no-variants') {
      opts.variants = false;
    } else if (arg === '--min-length') {
      const n = Number(takeValue(arg));
      if (!Number.isInteger(n) || n < 1) {
        throw new Error('--min-length must be a positive integer.');
      }
      opts.minLength = n;
    } else if (arg.startsWith('--min-length=')) {
      const n = Number(arg.slice('--min-length='.length));
      if (!Number.isInteger(n) || n < 1) {
        throw new Error('--min-length must be a positive integer.');
      }
      opts.minLength = n;
    } else if (arg === '--shell') {
      opts.shell = true;
    } else if (arg === '--strict') {
      opts.strict = true;
    } else if (arg === '--no-empty-check') {
      opts.emptyCheck = false;
    } else if (arg === '--exit-zero') {
      opts.exitZero = true;
    } else if (arg.startsWith('-')) {
      throw new Error(`Unknown option: ${arg}`);
    } else {
      opts.positionals.push(arg);
    }
  }

  return { opts, commandArgs };
}

function mergeWithConfig(opts, config) {
  return {
    ...opts,
    mode: opts.mode ?? config.mode ?? 'label',
    minLength: opts.minLength ?? config.minLength ?? 4,
    patterns: opts.patterns ?? config.patterns ?? true,
    variants: opts.variants ?? config.variants ?? true,
    inheritMask: opts.inheritMask ?? config.inheritMask ?? true,
    strict: opts.strict ?? config.strict ?? false,
    entropy: opts.entropy ?? config.entropy ?? false,
    mask: [...config.maskKeys, ...opts.mask],
    ignore: [...config.ignoreKeys, ...opts.ignore],
    ignorePaths: [...config.ignorePaths, ...opts.ignorePaths],
  };
}

function loadEnvFiles(paths, required = false, jsonPaths = []) {
  const merged = Object.create(null);

  if (paths.length === 0 && jsonPaths.length === 0) {
    const defaultPath = resolve('.env');
    if (existsSync(defaultPath)) {
      Object.assign(merged, loadEnvFile(defaultPath).values);
    } else if (required) {
      throw new Error('No .env file found. Specify a file path or use -e/--env-file.');
    }
    return merged;
  }

  for (const p of paths) {
    const full = resolve(p);
    if (!existsSync(full)) {
      throw new Error(`Env file not found: ${p}`);
    }
    Object.assign(merged, loadEnvFile(full).values);
  }

  for (const p of jsonPaths) {
    const full = resolve(p);
    if (!existsSync(full)) {
      throw new Error(`Env JSON file not found: ${p}`);
    }
    Object.assign(merged, loadEnvJsonFile(full).values);
  }

  return merged;
}

function formatSchemaText(manifest) {
  const lines = [
    `File: ${manifest.file}`,
    `Variables: ${manifest.variableCount} (${manifest.sensitiveCount} sensitive, ${manifest.emptyCount} empty)`,
    '',
  ];

  if (manifest.variables.length === 0) {
    lines.push('(no variables defined)');
    return lines.join('\n') + '\n';
  }

  const keyWidth = Math.max(3, ...manifest.variables.map((v) => v.key.length));
  const typeWidth = Math.max(4, ...manifest.variables.map((v) => v.type.length));

  lines.push(`${'KEY'.padEnd(keyWidth)}  ${'TYPE'.padEnd(typeWidth)}  LENGTH  FLAGS`);
  lines.push(`${'-'.repeat(keyWidth)}  ${'-'.repeat(typeWidth)}  ------  -----`);

  for (const v of manifest.variables) {
    const flags = [];
    if (v.sensitive) flags.push('sensitive');
    if (v.patternMatch) flags.push(`pattern:${v.patternMatch}`);
    if (v.isEmpty) flags.push('empty');
    if (v.duplicate) flags.push('duplicate');
    lines.push(
      `${v.key.padEnd(keyWidth)}  ${v.type.padEnd(typeWidth)}  ${v.lengthBucket.padEnd(6)}  ${flags.join(', ') || '-'}`,
    );
  }

  if (manifest.errors.length > 0) {
    lines.push('', 'Syntax errors:');
    for (const err of manifest.errors) {
      lines.push(`  Line ${err.line}: ${err.message}`);
    }
  }

  return lines.join('\n') + '\n';
}

function formatCheckText(report) {
  if (report.issues.length === 0) {
    return 'OK: No issues found.\n';
  }
  const lines = [];
  for (const issue of report.issues) {
    const loc = issue.line ? `${issue.file}:${issue.line}` : issue.file;
    lines.push(`${issue.severity.toUpperCase()} [${issue.code}] ${loc} - ${issue.message}`);
  }
  lines.push(
    '',
    `${report.ok ? 'PASS' : 'FAIL'}: ${report.errorCount} error(s), ${report.warningCount} warning(s).`,
  );
  return lines.join('\n') + '\n';
}

function formatScanText(report) {
  const lines = [];
  for (const f of report.findings) {
    lines.push(`${f.severity.toUpperCase()} [${f.ruleId}] ${f.file}:${f.line}:${f.column} - ${f.message}`);
  }
  if (lines.length > 0) lines.push('');
  lines.push(
    `${report.ok ? 'PASS' : 'FAIL'}: Scanned ${report.filesScanned} file(s) (${report.filesSkipped} skipped) — ${report.errorCount} error(s), ${report.warningCount} warning(s).`,
  );
  return lines.join('\n') + '\n';
}

function formatDiffText(report) {
  if (!report.hasDrift) {
    return `OK: No drift detected (${report.identicalCount} identical variable(s)).\n`;
  }
  const lines = [`Diff: ${report.leftFile} vs ${report.rightFile}`, ''];
  if (report.onlyInLeft.length > 0) {
    lines.push(`Only in ${report.leftFile}:`);
    for (const v of report.onlyInLeft) {
      lines.push(`  - ${v.key} (${v.type}${v.sensitive ? ', sensitive' : ''})`);
    }
  }
  if (report.onlyInRight.length > 0) {
    lines.push(`Only in ${report.rightFile}:`);
    for (const v of report.onlyInRight) {
      lines.push(`  + ${v.key} (${v.type}${v.sensitive ? ', sensitive' : ''})`);
    }
  }
  if (report.changed.length > 0) {
    lines.push('Different values (hashes differ):');
    for (const v of report.changed) {
      const types =
        v.leftType === v.rightType ? v.leftType : `${v.leftType} -> ${v.rightType} [TYPE MISMATCH]`;
      lines.push(`  ~ ${v.key} (${types}${v.sensitive ? ', sensitive' : ''})`);
    }
  }
  lines.push('', `Identical: ${report.identicalCount} variable(s).`);
  return lines.join('\n') + '\n';
}

function formatDiffMarkdown(report) {
  if (!report.hasDrift) {
    return `### Env Diff: \`${report.leftFile}\` vs \`${report.rightFile}\`\n\nNo drift detected (${report.identicalCount} identical variable(s)).\n`;
  }
  const lines = [
    `### Env Diff: \`${report.leftFile}\` vs \`${report.rightFile}\``,
    '',
    '| Status | Key | Type | Sensitive |',
    '| --- | --- | --- | --- |',
  ];
  for (const v of report.onlyInLeft) {
    lines.push(`| Removed | \`${v.key}\` | \`${v.type}\` | ${v.sensitive ? 'yes' : 'no'} |`);
  }
  for (const v of report.onlyInRight) {
    lines.push(`| Added | \`${v.key}\` | \`${v.type}\` | ${v.sensitive ? 'yes' : 'no'} |`);
  }
  for (const v of report.changed) {
    const typeCol = v.leftType === v.rightType ? `\`${v.leftType}\`` : `\`${v.leftType}\` -> \`${v.rightType}\``;
    lines.push(`| Changed | \`${v.key}\` | ${typeCol} | ${v.sensitive ? 'yes' : 'no'} |`);
  }
  lines.push('', `Identical: ${report.identicalCount} variable(s). Raw values are never shown.`);
  return lines.join('\n') + '\n';
}

function formatDoctorText(report) {
  const lines = [];
  for (const c of report.checks) {
    const tag = c.status.toUpperCase().padEnd(4);
    lines.push(`[${tag}] ${c.message}`);
    if (c.recommendation) {
      lines.push(`       -> ${c.recommendation}`);
    }
  }
  lines.push('', `${report.ok ? 'PASS' : 'FAIL'}: ${report.failCount} failure(s), ${report.warnCount} warning(s).`);
  return lines.join('\n') + '\n';
}

async function main() {
  const { opts: rawOpts, commandArgs } = parseCliArgs(process.argv.slice(2));

  if (rawOpts.version) {
    process.stdout.write(`${PKG_VERSION}\n`);
    return;
  }

  if (rawOpts.help || rawOpts.positionals.length === 0) {
    process.stdout.write(HELP_TEXT);
    return;
  }

  const config = loadConfig({ configPath: rawOpts.configPath });
  const opts = mergeWithConfig(rawOpts, config);

  const [command, ...rest] = opts.positionals;

  if (command === 'mcp') {
    await startMcpServer({
      cwd: process.cwd(),
      allowOutsideCwd: opts.allowOutsideCwd,
    });
    return;
  }

  if (command === 'hook') {
    const action = rest[0] ?? 'status';
    if (action === 'install') {
      const result = installHook({ cwd: process.cwd(), entropy: opts.entropy });
      process.stdout.write(`Installed pre-commit hook at ${result.hookPath}\n`);
      return;
    }
    if (action === 'uninstall') {
      const result = uninstallHook({ cwd: process.cwd() });
      process.stdout.write(
        result.removed
          ? `Removed envshroud pre-commit hook from ${result.hookPath}\n`
          : 'No envshroud pre-commit hook found to remove.\n',
      );
      return;
    }
    if (action === 'status') {
      const status = getHookStatus({ cwd: process.cwd() });
      if (opts.format === 'json') {
        process.stdout.write(`${JSON.stringify(status, null, 2)}\n`);
      } else if (!status.hasGit) {
        process.stdout.write('No .git directory found.\n');
      } else {
        process.stdout.write(
          status.installed
            ? `Installed: ${status.hookPath}\n`
            : `Not installed (${status.hookPath})\n`,
        );
      }
      return;
    }
    throw new Error(`Unknown hook subcommand "${action}". Expected install, uninstall, or status.`);
  }

  if (command === 'run') {
    if (commandArgs.length === 0) {
      throw new Error('Missing command to run. Usage: envshroud run [options] -- <command> [args...]');
    }
    const merged = loadEnvFiles(opts.envFiles, false, opts.envJsonFiles);
    const result = await runWithRedaction(commandArgs[0], commandArgs.slice(1), {
      envFilesValues: merged,
      allowKeys: opts.allow.length > 0 ? opts.allow : null,
      inheritMask: opts.inheritMask,
      shell: opts.shell,
      mode: opts.mode,
      minLength: opts.minLength,
      patterns: opts.patterns,
      variants: opts.variants,
      maskKeys: opts.mask,
      ignoreKeys: opts.ignore,
      customPatterns: config.customPatterns,
    });
    process.exitCode = result.code;
    return;
  }

  if (command === 'redact') {
    const merged = loadEnvFiles(opts.envFiles, false, opts.envJsonFiles);
    const source = opts.inheritMask ? { ...process.env, ...merged } : merged;
    const redactor = createRedactor(source, {
      mode: opts.mode,
      minLength: opts.minLength,
      patterns: opts.patterns,
      variants: opts.variants,
      maskKeys: opts.mask,
      ignoreKeys: opts.ignore,
      customPatterns: config.customPatterns,
    });
    await pipeline(process.stdin, redactor.createStream(), process.stdout);
    return;
  }

  if (command === 'scan') {
    let targets = rest.length > 0 ? rest : ['.'];
    if (opts.staged && opts.diffRef !== null) {
      throw new Error('Use either --staged or --diff, not both.');
    }
    if (opts.staged || opts.diffRef !== null) {
      const files = opts.staged ? getStagedFiles() : getChangedFiles(opts.diffRef);
      if (files.length === 0) {
        const emptyReport = {
          ok: true,
          filesScanned: 0,
          filesSkipped: 0,
          errorCount: 0,
          warningCount: 0,
          findings: [],
        };
        if (opts.format === 'json') {
          process.stdout.write(`${JSON.stringify(emptyReport, null, 2)}\n`);
        } else if (opts.format === 'sarif') {
          process.stdout.write(`${JSON.stringify(scanToSarif(emptyReport), null, 2)}\n`);
        } else if (opts.format === 'github') {
          // No annotations to emit
        } else {
          process.stdout.write(
            opts.staged
              ? 'PASS: No staged files to scan.\n'
              : `PASS: No files changed since ${opts.diffRef} to scan.\n`,
          );
        }
        return;
      }
      targets = files;
    }

    const report = scanPaths(targets, {
      ignorePaths: opts.ignorePaths,
      entropy: opts.entropy,
      includeEnvFiles: opts.includeEnv,
      customPatterns: config.customPatterns,
    });
    if (opts.format === 'json') {
      process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
    } else if (opts.format === 'sarif') {
      process.stdout.write(`${JSON.stringify(scanToSarif(report), null, 2)}\n`);
    } else if (opts.format === 'github') {
      process.stdout.write(scanToGithubAnnotations(report));
    } else if (opts.format === 'text') {
      process.stdout.write(formatScanText(report));
    } else {
      throw new Error(`Invalid format "${opts.format}". Expected text, json, sarif, or github.`);
    }
    process.exitCode = opts.exitZero || report.ok ? 0 : 1;
    return;
  }

  if (command === 'schema') {
    const targetFile = rest[0] ?? opts.envFiles[0] ?? '.env';
    const full = resolve(targetFile);
    if (!existsSync(full)) {
      throw new Error(`Env file not found: ${targetFile}`);
    }
    const parsed = loadEnvFile(full);
    const manifest = describeEnv(parsed, {
      maskKeys: opts.mask,
      ignoreKeys: opts.ignore,
    });
    if (opts.format === 'json') {
      process.stdout.write(`${JSON.stringify(manifest, null, 2)}\n`);
    } else if (opts.format === 'text') {
      process.stdout.write(formatSchemaText(manifest));
    } else {
      throw new Error(`Invalid format "${opts.format}" for schema. Expected text or json.`);
    }
    return;
  }

  if (command === 'check') {
    const envPath = rest[0] ?? opts.envFiles[0] ?? null;
    let envParsed = null;
    if (envPath) {
      const full = resolve(envPath);
      if (!existsSync(full)) {
        throw new Error(`Env file not found: ${envPath}`);
      }
      envParsed = loadEnvFile(full);
    } else if (existsSync(resolve('.env'))) {
      envParsed = loadEnvFile(resolve('.env'));
    }

    let exampleParsed = null;
    if (opts.example) {
      const fullExample = resolve(opts.example);
      if (!existsSync(fullExample)) {
        throw new Error(`Example file not found: ${opts.example}`);
      }
      exampleParsed = loadEnvFile(fullExample);
    } else if (existsSync(resolve('.env.example'))) {
      exampleParsed = loadEnvFile(resolve('.env.example'));
    }

    if (!envParsed && !exampleParsed) {
      throw new Error('No .env or .env.example file found to check.');
    }

    const report = checkEnv({
      envParsed,
      exampleParsed,
      strict: opts.strict,
      emptyCheck: opts.emptyCheck,
      maskKeys: opts.mask,
      ignoreKeys: opts.ignore,
    });

    if (opts.format === 'json') {
      process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
    } else if (opts.format === 'sarif') {
      process.stdout.write(`${JSON.stringify(checkToSarif(report), null, 2)}\n`);
    } else if (opts.format === 'github') {
      process.stdout.write(checkToGithubAnnotations(report));
    } else if (opts.format === 'text') {
      process.stdout.write(formatCheckText(report));
    } else {
      throw new Error(`Invalid format "${opts.format}". Expected text, json, sarif, or github.`);
    }
    process.exitCode = report.ok ? 0 : 1;
    return;
  }

  if (command === 'diff') {
    if (rest.length !== 2) {
      throw new Error('Usage: envshroud diff <fileA> <fileB> [--json]');
    }
    const leftFull = resolve(rest[0]);
    const rightFull = resolve(rest[1]);
    if (!existsSync(leftFull)) throw new Error(`File not found: ${rest[0]}`);
    if (!existsSync(rightFull)) throw new Error(`File not found: ${rest[1]}`);

    const report = diffEnv(loadEnvFile(leftFull), loadEnvFile(rightFull), {
      maskKeys: opts.mask,
      ignoreKeys: opts.ignore,
    });
    if (opts.format === 'json') {
      process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
    } else if (opts.format === 'markdown' || opts.format === 'md') {
      process.stdout.write(formatDiffMarkdown(report));
    } else if (opts.format === 'text') {
      process.stdout.write(formatDiffText(report));
    } else {
      throw new Error(`Invalid format "${opts.format}" for diff. Expected text, json, or markdown.`);
    }
    process.exitCode = report.hasDrift ? 1 : 0;
    return;
  }

  if (command === 'init') {
    const sourcePath = rest[0] ?? opts.envFiles[0] ?? '.env';
    const fullSource = resolve(sourcePath);
    if (!existsSync(fullSource)) {
      throw new Error(`Source env file not found: ${sourcePath}`);
    }
    const outPath = resolve(opts.out ?? '.env.example');
    if (existsSync(outPath) && !opts.force) {
      throw new Error(`Output file already exists: ${opts.out ?? '.env.example'}. Use --force to overwrite.`);
    }
    const template = generateExampleEnv(loadEnvFile(fullSource), {
      placeholderAll: opts.placeholderAll,
      maskKeys: opts.mask,
      ignoreKeys: opts.ignore,
    });
    writeFileSync(outPath, template, 'utf8');
    process.stdout.write(`Wrote safe template to ${opts.out ?? '.env.example'}\n`);
    return;
  }

  if (command === 'doctor') {
    const report = runDoctor({ configPath: config.path });
    if (opts.format === 'json') {
      process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
    } else if (opts.format === 'text') {
      process.stdout.write(formatDoctorText(report));
    } else {
      throw new Error(`Invalid format "${opts.format}" for doctor. Expected text or json.`);
    }
    process.exitCode = report.ok ? 0 : 1;
    return;
  }

  throw new Error(`Unknown command: ${command}. Run 'envshroud --help' for usage.`);
}

main().catch((err) => {
  process.stderr.write(`envshroud error: ${err.message}\n`);
  process.exitCode = 1;
});
