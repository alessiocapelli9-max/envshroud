import { createHash } from 'node:crypto';
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { basename, extname, join, relative, resolve } from 'node:path';
import { SECRET_PATTERNS, isHighEntropySecret } from './classify.js';
import { compileCustomPatterns } from './config.js';

const DEFAULT_SKIP_DIRS = new Set([
  '.git',
  'node_modules',
  '.next',
  '.nuxt',
  'dist',
  'build',
  'out',
  'coverage',
  '.venv',
  'venv',
  '__pycache__',
  'target',
  '.cargo',
  'vendor',
]);

const BINARY_EXTENSIONS = new Set([
  '.png', '.jpg', '.jpeg', '.gif', '.webp', '.ico', '.svgz', '.bmp', '.tiff',
  '.pdf', '.zip', '.gz', '.tar', '.tgz', '.7z', '.rar', '.bz2', '.xz',
  '.woff', '.woff2', '.ttf', '.eot', '.otf',
  '.mp3', '.mp4', '.mov', '.avi', '.mkv', '.webm', '.wav', '.ogg', '.flac',
  '.exe', '.dll', '.so', '.dylib', '.bin', '.wasm', '.pyc', '.class', '.jar',
  '.sqlite', '.db', '.lockb',
]);

const MAX_FILE_BYTES = 1024 * 1024; // 1 MB
const IGNORE_COMMENT_RE = /envshroud[-:]ignore/i;
const ASSIGNMENT_RE =
  /\b([A-Za-z0-9_.-]*?(?:secret|token|password|passwd|api_?key|private_?key|access_?key|auth_?key|client_?secret|signing_?key)[A-Za-z0-9_.-]*)\s*[:=]\s*['"`]([^'"`\r\n]{24,256})['"`]/gi;

function safePreview(secret) {
  const hash = createHash('sha256').update(secret).digest('hex').slice(0, 8);
  return `[REDACTED#${hash} len=${secret.length}]`;
}

function loadIgnorePatterns(rootDir) {
  const patterns = [];
  for (const filename of ['.envshroudignore']) {
    const full = join(rootDir, filename);
    if (!existsSync(full)) continue;
    for (const line of readFileSync(full, 'utf8').split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith('#')) continue;
      patterns.push(trimmed.replace(/\\/g, '/'));
    }
  }
  return patterns;
}

function matchesIgnore(relPath, patterns) {
  const normalized = relPath.replace(/\\/g, '/');
  const base = basename(normalized);
  for (const raw of patterns) {
    const p = raw.replace(/\\/g, '/').replace(/^\.\//, '');
    if (!p) continue;
    if (p.endsWith('/')) {
      const dir = p.slice(0, -1);
      if (normalized === dir || normalized.startsWith(`${dir}/`) || normalized.includes(`/${dir}/`)) {
        return true;
      }
      continue;
    }
    if (p.startsWith('*.')) {
      if (base.endsWith(p.slice(1))) return true;
      continue;
    }
    if (normalized === p || base === p || normalized.startsWith(`${p}/`)) {
      return true;
    }
  }
  return false;
}

function isLikelyBinary(buf) {
  const sampleLen = Math.min(buf.length, 4096);
  for (let i = 0; i < sampleLen; i++) {
    if (buf[i] === 0) return true;
  }
  return false;
}

function indexToLineCol(text, index) {
  let line = 1;
  let lastNl = -1;
  for (let i = 0; i < index; i++) {
    if (text.charCodeAt(i) === 10) {
      line++;
      lastNl = i;
    }
  }
  return { line, column: index - lastNl };
}

function getLineText(text, lineNumber) {
  let current = 1;
  let start = 0;
  while (current < lineNumber) {
    const next = text.indexOf('\n', start);
    if (next === -1) return '';
    start = next + 1;
    current++;
  }
  const end = text.indexOf('\n', start);
  return end === -1 ? text.slice(start) : text.slice(start, end);
}

/**
 * Scan raw text content for credential patterns (and optional high-entropy
 * secret assignments). Never returns raw secret values.
 *
 * @param {string} content
 * @param {{ file?: string, entropy?: boolean, entropyThreshold?: number }} [options]
 */
export function scanText(content, options = {}) {
  const file = options.file ?? '<memory>';
  const enableEntropy = options.entropy === true;
  const entropyThreshold = options.entropyThreshold ?? 4.2;

  const findings = [];
  const seen = new Set();
  const customPatterns = options.customPatterns ? compileCustomPatterns(options.customPatterns) : [];
  const allPatterns = customPatterns.length > 0 ? [...SECRET_PATTERNS, ...customPatterns] : SECRET_PATTERNS;

  for (const pattern of allPatterns) {
    pattern.regex.lastIndex = 0;
    let match;
    while ((match = pattern.regex.exec(content)) !== null) {
      const matchedSecret = pattern.groupSecret ? match[pattern.groupSecret] : match[0];
      if (!matchedSecret) continue;

      // Skip obvious placeholder passwords in example URIs
      if (
        pattern.name === 'URL_CREDENTIAL' &&
        /^(?:password|pass|pwd|secret|changeme|example|your[_-]|<[^>]+>|\$\{[^}]+\}|postgres|mysql|redis|user|admin)$/i.test(
          matchedSecret,
        )
      ) {
        continue;
      }

      const secretOffset = pattern.groupSecret
        ? match.index + match[0].indexOf(matchedSecret)
        : match.index;
      const { line, column } = indexToLineCol(content, secretOffset);

      if (IGNORE_COMMENT_RE.test(getLineText(content, line))) {
        continue;
      }

      const dedupeKey = `${line}:${column}:${pattern.name}`;
      if (seen.has(dedupeKey)) continue;
      seen.add(dedupeKey);

      findings.push({
        file,
        line,
        column,
        ruleId: pattern.name,
        severity: 'error',
        preview: safePreview(matchedSecret),
        message: `Potential ${pattern.name} detected (${safePreview(matchedSecret)}).`,
      });
    }
  }

  if (enableEntropy) {
    ASSIGNMENT_RE.lastIndex = 0;
    let match;
    while ((match = ASSIGNMENT_RE.exec(content)) !== null) {
      const value = match[2];
      if (!isHighEntropySecret(value, entropyThreshold)) continue;
      if (/envshroud|placeholder|example|your[_-]/i.test(value)) continue;

      const offset = match.index + match[0].indexOf(value);
      const { line, column } = indexToLineCol(content, offset);
      if (IGNORE_COMMENT_RE.test(getLineText(content, line))) continue;

      // Skip if already flagged by a stronger concrete pattern on this line
      if (findings.some((f) => f.line === line && Math.abs(f.column - column) < 8)) {
        continue;
      }

      findings.push({
        file,
        line,
        column,
        ruleId: 'HIGH_ENTROPY_SECRET',
        severity: 'warning',
        preview: safePreview(value),
        message: `High-entropy value assigned to ${match[1]} (${safePreview(value)}).`,
      });
    }
  }

  return findings;
}

/**
 * Recursively scan files or directories for leaked secrets. Respects
 * `.envshroudignore`, config `ignorePaths`, skips binary/large/vendor files,
 * and skips local `.env` files by default (since those are expected to hold secrets).
 *
 * @param {string[]} targets
 * @param {{
 *   cwd?: string,
 *   ignorePaths?: Iterable<string>,
 *   entropy?: boolean,
 *   entropyThreshold?: number,
 *   includeEnvFiles?: boolean,
 *   maxFileBytes?: number,
 * }} [options]
 */
export function scanPaths(targets = ['.'], options = {}) {
  const cwd = options.cwd ?? process.cwd();
  const includeEnvFiles = options.includeEnvFiles === true;
  const maxFileBytes = options.maxFileBytes ?? MAX_FILE_BYTES;
  const ignorePatterns = [
    ...loadIgnorePatterns(cwd),
    ...(options.ignorePaths ? Array.from(options.ignorePaths) : []),
  ];

  const findings = [];
  let filesScanned = 0;
  let filesSkipped = 0;

  function visitFile(fullPath) {
    const rel = relative(cwd, fullPath).replace(/\\/g, '/') || basename(fullPath);
    const base = basename(fullPath);

    if (matchesIgnore(rel, ignorePatterns)) {
      filesSkipped++;
      return;
    }

    if (
      !includeEnvFiles &&
      (base === '.env' || (base.startsWith('.env.') && base !== '.env.example' && base !== '.env.template'))
    ) {
      filesSkipped++;
      return;
    }

    if (BINARY_EXTENSIONS.has(extname(base).toLowerCase())) {
      filesSkipped++;
      return;
    }

    let stats;
    try {
      stats = statSync(fullPath);
    } catch {
      filesSkipped++;
      return;
    }

    if (stats.size > maxFileBytes || stats.size === 0) {
      filesSkipped++;
      return;
    }

    let buf;
    try {
      buf = readFileSync(fullPath);
    } catch {
      filesSkipped++;
      return;
    }

    if (isLikelyBinary(buf)) {
      filesSkipped++;
      return;
    }

    filesScanned++;
    const text = buf.toString('utf8');
    const fileFindings = scanText(text, {
      file: rel,
      entropy: options.entropy,
      entropyThreshold: options.entropyThreshold,
      customPatterns: options.customPatterns,
    });
    findings.push(...fileFindings);
  }

  function walk(currentPath) {
    let stats;
    try {
      stats = statSync(currentPath);
    } catch {
      throw new Error(`Path not found: ${currentPath}`);
    }

    if (stats.isFile()) {
      visitFile(currentPath);
      return;
    }

    if (!stats.isDirectory()) return;

    const dirRel = relative(cwd, currentPath).replace(/\\/g, '/');
    if (dirRel && matchesIgnore(`${dirRel}/`, ignorePatterns)) {
      return;
    }

    for (const entry of readdirSync(currentPath, { withFileTypes: true })) {
      if (entry.isDirectory() && DEFAULT_SKIP_DIRS.has(entry.name)) {
        continue;
      }
      walk(join(currentPath, entry.name));
    }
  }

  for (const target of targets.length > 0 ? targets : ['.']) {
    walk(resolve(cwd, target));
  }

  findings.sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line || a.column - b.column);

  const errorCount = findings.filter((f) => f.severity === 'error').length;
  const warningCount = findings.filter((f) => f.severity === 'warning').length;

  return {
    ok: errorCount === 0,
    filesScanned,
    filesSkipped,
    errorCount,
    warningCount,
    findings,
  };
}
