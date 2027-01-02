import { readFileSync } from 'node:fs';

const KEY_PATTERN = /^[A-Za-z_][A-Za-z0-9_.-]*$/;

/**
 * Parse .env formatted content into structured entries, a key/value map,
 * duplicate key reports, and non-leaking syntax diagnostics.
 *
 * @param {string} content
 * @param {{ file?: string }} [options]
 */
export function parseEnv(content, options = {}) {
  const source = typeof content === 'string' ? content : String(content ?? '');
  const file = options.file ?? '<memory>';
  const text = source.charCodeAt(0) === 0xfeff ? source.slice(1) : source;

  const values = Object.create(null);
  const entries = [];
  const duplicates = [];
  const errors = [];
  const seen = new Map();

  let i = 0;
  let line = 1;
  const len = text.length;

  while (i < len) {
    // Skip leading spaces/tabs and blank lines
    while (i < len && (text[i] === ' ' || text[i] === '\t' || text[i] === '\r')) {
      i++;
    }
    if (i >= len) break;

    if (text[i] === '\n') {
      line++;
      i++;
      continue;
    }

    // Full-line comment
    if (text[i] === '#') {
      while (i < len && text[i] !== '\n') i++;
      continue;
    }

    const startLine = line;
    let lineStart = i;

    // Read until '=' or newline
    let eqIdx = -1;
    let scan = i;
    while (scan < len && text[scan] !== '\n') {
      if (text[scan] === '=') {
        eqIdx = scan;
        break;
      }
      scan++;
    }

    if (eqIdx === -1) {
      errors.push({
        file,
        line: startLine,
        code: 'MISSING_EQUALS',
        message: `Line ${startLine} is missing '=' separator.`,
      });
      i = scan;
      continue;
    }

    let rawKey = text.slice(lineStart, eqIdx).trim();
    if (rawKey.startsWith('export ') || rawKey.startsWith('export\t')) {
      rawKey = rawKey.slice(6).trim();
    }

    if (!KEY_PATTERN.test(rawKey)) {
      errors.push({
        file,
        line: startLine,
        code: 'INVALID_KEY',
        message: `Line ${startLine} has an invalid variable name.`,
      });
      // Advance to end of line
      while (i < len && text[i] !== '\n') i++;
      continue;
    }

    // Move past '=' and skip inline horizontal whitespace before value
    i = eqIdx + 1;
    while (i < len && (text[i] === ' ' || text[i] === '\t')) i++;

    let value = '';
    let quoted = false;
    let quoteChar = '';
    let unclosed = false;

    if (i < len && (text[i] === '"' || text[i] === "'" || text[i] === '`')) {
      quoted = true;
      quoteChar = text[i];
      i++;

      const chars = [];
      let closed = false;

      while (i < len) {
        const ch = text[i];
        if (quoteChar === '"' && ch === '\\' && i + 1 < len) {
          const next = text[i + 1];
          if (next === 'n') {
            chars.push('\n');
            i += 2;
            continue;
          }
          if (next === 'r') {
            chars.push('\r');
            i += 2;
            continue;
          }
          if (next === 't') {
            chars.push('\t');
            i += 2;
            continue;
          }
          if (next === '"' || next === '\\' || next === '$') {
            chars.push(next);
            i += 2;
            continue;
          }
        }

        if (ch === quoteChar) {
          closed = true;
          i++;
          break;
        }

        if (ch === '\n') line++;
        if (ch !== '\r' || quoteChar === "'") {
          chars.push(ch);
        }
        i++;
      }

      if (!closed) {
        unclosed = true;
        errors.push({
          file,
          line: startLine,
          key: rawKey,
          code: 'UNCLOSED_QUOTE',
          message: `Variable ${rawKey} on line ${startLine} has an unclosed ${quoteChar} quote.`,
        });
      }

      value = chars.join('');

      // Validate trailing characters after closing quote (only whitespace or # comment allowed)
      if (closed) {
        while (i < len && (text[i] === ' ' || text[i] === '\t' || text[i] === '\r')) i++;
        if (i < len && text[i] === '#') {
          while (i < len && text[i] !== '\n') i++;
        } else if (i < len && text[i] !== '\n') {
          errors.push({
            file,
            line: startLine,
            key: rawKey,
            code: 'TRAILING_CHARACTERS',
            message: `Variable ${rawKey} on line ${startLine} has unexpected characters after closing quote.`,
          });
          while (i < len && text[i] !== '\n') i++;
        }
      }
    } else {
      // Unquoted value: stops at newline or whitespace-preceded '#'
      const valStart = i;
      let valEnd = i;
      while (i < len && text[i] !== '\n') {
        if (
          text[i] === '#' &&
          (i > valStart ? text[i - 1] === ' ' || text[i - 1] === '\t' : i > eqIdx + 1)
        ) {
          valEnd = i;
          while (i < len && text[i] !== '\n') i++;
          break;
        }
        i++;
        valEnd = i;
      }
      value = text.slice(valStart, valEnd).replace(/\r$/, '').trim();
    }

    const isDuplicate = seen.has(rawKey);
    if (isDuplicate) {
      duplicates.push({
        file,
        key: rawKey,
        firstLine: seen.get(rawKey),
        line: startLine,
      });
    } else {
      seen.set(rawKey, startLine);
    }

    values[rawKey] = value;
    entries.push({
      key: rawKey,
      value,
      line: startLine,
      quoted,
      quoteChar: quoted ? quoteChar : null,
      isEmpty: value.length === 0,
      duplicate: isDuplicate,
      unclosed,
    });
  }

  return {
    file,
    values,
    entries,
    duplicates,
    errors,
  };
}

/**
 * Load and parse a .env file from disk.
 *
 * @param {string} filePath
 */
export function loadEnvFile(filePath) {
  const content = readFileSync(filePath, 'utf8');
  return parseEnv(content, { file: filePath });
}

/**
 * Parse a flat JSON object of secrets (for example a Vault or AWS Secrets
 * Manager export) into a key/value map. Strings are kept as-is, numbers and
 * booleans are converted to strings, and anything else (nested objects,
 * arrays, null) is rejected. Error messages name keys but never include
 * values, and parser errors from JSON.parse are replaced with a generic
 * message because they can quote part of the input.
 *
 * @param {string} content
 * @param {{ file?: string }} [options]
 * @returns {{ values: Record<string, string> }}
 */
export function parseEnvJson(content, options = {}) {
  const file = options.file ?? '<memory>';
  const source = typeof content === 'string' ? content : String(content ?? '');
  const text = source.charCodeAt(0) === 0xfeff ? source.slice(1) : source;

  let data;
  try {
    data = JSON.parse(text);
  } catch {
    throw new Error(`Invalid JSON in env file ${file}.`);
  }
  if (data === null || typeof data !== 'object' || Array.isArray(data)) {
    throw new Error(`Env JSON file ${file} must contain a single JSON object of key/value pairs.`);
  }

  const values = Object.create(null);
  for (const [key, value] of Object.entries(data)) {
    if (!KEY_PATTERN.test(key)) {
      throw new Error(`Env JSON file ${file} has an invalid variable name: ${JSON.stringify(key)}.`);
    }
    if (typeof value === 'string') {
      values[key] = value;
    } else if (typeof value === 'number' || typeof value === 'boolean') {
      values[key] = String(value);
    } else {
      const kind = value === null ? 'null' : Array.isArray(value) ? 'an array' : 'a nested object';
      throw new Error(`Env JSON file ${file}: value of "${key}" is ${kind}; only flat string, number or boolean values are supported.`);
    }
  }
  return { values };
}

export function loadEnvJsonFile(filePath) {
  const content = readFileSync(filePath, 'utf8');
  return parseEnvJson(content, { file: filePath });
}
