import {
  detectSecretPattern,
  extractUriPassword,
  inferValueType,
  isSensitiveKey,
  lengthBucket,
} from './classify.js';

/**
 * Produce a safe, zero-value manifest of a parsed .env file. Suitable for
 * sharing with AI coding agents, teammates, or CI logs without leaking secrets.
 *
 * @param {ReturnType<import('./env-parser.js').parseEnv>} parsed
 * @param {{ maskKeys?: Iterable<string>, ignoreKeys?: Iterable<string> }} [options]
 */
export function describeEnv(parsed, options = {}) {
  const seenKeys = new Map();

  for (const entry of parsed.entries) {
    const pattern = detectSecretPattern(entry.value);
    const sensitive = isSensitiveKey(entry.key, entry.value, options);

    seenKeys.set(entry.key, {
      key: entry.key,
      line: entry.line,
      type: inferValueType(entry.value),
      sensitive,
      patternMatch: pattern,
      lengthBucket: lengthBucket(entry.value),
      isEmpty: entry.isEmpty,
      quoted: entry.quoted,
      duplicate: entry.duplicate,
    });
  }

  return {
    file: parsed.file,
    variableCount: seenKeys.size,
    sensitiveCount: Array.from(seenKeys.values()).filter((v) => v.sensitive).length,
    emptyCount: Array.from(seenKeys.values()).filter((v) => v.isEmpty).length,
    variables: Array.from(seenKeys.values()),
    errors: parsed.errors,
    duplicates: parsed.duplicates,
  };
}

function looksLikeRealExampleSecret(value) {
  if (!value) return false;
  // Common placeholder tokens in .env.example files
  if (
    /^(?:your[_-]|replace[_-]|change[_-]|example|placeholder|xxx+|todo|<[^>]+>|\$\{[^}]+\}|\.\.\.)/i.test(
      value,
    )
  ) {
    return false;
  }
  if (detectSecretPattern(value)) return true;
  const uriPass = extractUriPassword(value);
  if (
    uriPass &&
    !/^(?:password|pass|pwd|secret|changeme|example|your[_-]|postgres|mysql|redis|user|admin)$/i.test(
      uriPass,
    )
  ) {
    return true;
  }
  return false;
}

/**
 * Audit a parsed .env file (and optional .env.example) without ever printing
 * raw secret values.
 *
 * @param {{
 *   envParsed?: ReturnType<import('./env-parser.js').parseEnv> | null,
 *   exampleParsed?: ReturnType<import('./env-parser.js').parseEnv> | null,
 *   strict?: boolean,
 *   emptyCheck?: boolean,
 *   maskKeys?: Iterable<string>,
 *   ignoreKeys?: Iterable<string>,
 * }} options
 */
export function checkEnv(options = {}) {
  const { envParsed = null, exampleParsed = null, strict = false, emptyCheck = true } = options;
  const issues = [];

  if (envParsed) {
    for (const err of envParsed.errors) {
      issues.push({
        severity: 'error',
        code: err.code,
        file: err.file,
        line: err.line,
        key: err.key ?? null,
        message: err.message,
      });
    }

    for (const dup of envParsed.duplicates) {
      issues.push({
        severity: 'warning',
        code: 'DUPLICATE_KEY',
        file: dup.file,
        line: dup.line,
        key: dup.key,
        message: `Duplicate key ${dup.key} (first defined on line ${dup.firstLine}).`,
      });
    }
  }

  if (envParsed && emptyCheck) {
    for (const [key, value] of Object.entries(envParsed.values)) {
      if (value.length === 0) {
        issues.push({
          severity: 'warning',
          code: 'EMPTY_VALUE',
          file: envParsed.file,
          line: envParsed.entries.find((e) => e.key === key)?.line ?? null,
          key,
          message: `Variable ${key} is empty.`,
        });
      }
    }
  }

  if (exampleParsed) {
    for (const err of exampleParsed.errors) {
      issues.push({
        severity: 'error',
        code: `EXAMPLE_${err.code}`,
        file: err.file,
        line: err.line,
        key: err.key ?? null,
        message: `[example] ${err.message}`,
      });
    }

    for (const entry of exampleParsed.entries) {
      if (looksLikeRealExampleSecret(entry.value)) {
        const pattern = detectSecretPattern(entry.value) ?? 'URI_CREDENTIAL';
        issues.push({
          severity: 'error',
          code: 'EXAMPLE_CONTAINS_SECRET',
          file: exampleParsed.file,
          line: entry.line,
          key: entry.key,
          message: `Example file variable ${entry.key} matches real secret pattern (${pattern}). Replace it with a placeholder.`,
        });
      }
    }
  }

  if (envParsed && exampleParsed) {
    const envKeys = new Set(Object.keys(envParsed.values));
    const exampleKeys = new Set(Object.keys(exampleParsed.values));

    for (const key of exampleKeys) {
      if (!envKeys.has(key)) {
        issues.push({
          severity: 'error',
          code: 'MISSING_KEY',
          file: envParsed.file,
          line: null,
          key,
          message: `Missing required variable ${key} (declared in ${exampleParsed.file}).`,
        });
      }
    }

    for (const key of envKeys) {
      if (!exampleKeys.has(key)) {
        issues.push({
          severity: 'warning',
          code: 'UNDOCUMENTED_KEY',
          file: envParsed.file,
          line: envParsed.entries.find((e) => e.key === key)?.line ?? null,
          key,
          message: `Variable ${key} is not documented in ${exampleParsed.file}.`,
        });
      }
    }
  }

  const errorCount = issues.filter((i) => i.severity === 'error').length;
  const warningCount = issues.filter((i) => i.severity === 'warning').length;
  const ok = strict ? errorCount === 0 && warningCount === 0 : errorCount === 0;

  return {
    ok,
    strict,
    errorCount,
    warningCount,
    issues,
  };
}
