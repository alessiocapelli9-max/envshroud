import { existsSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';

const CONFIG_FILENAMES = ['.envshroudrc.json', 'envshroud.config.json'];
const CUSTOM_PATTERN_NAME_RE = /^[A-Z][A-Z0-9_]*$/;

/**
 * Validate and compile custom credential patterns from config or programmatic API.
 * Rejects invalid names, invalid regex syntax, and zero-length matches (which could loop).
 *
 * @param {Array<{ name: string, regex: string | RegExp, prefix?: string }>} [rawList]
 * @returns {Array<{ name: string, prefix: string, regex: RegExp }>}
 */
export function compileCustomPatterns(rawList) {
  if (rawList == null) return [];
  if (!Array.isArray(rawList)) {
    throw new Error('Config field "customPatterns" must be an array of { name, regex, prefix? } objects.');
  }
  const compiled = [];
  for (let i = 0; i < rawList.length; i++) {
    const entry = rawList[i];
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
      throw new Error(`customPatterns[${i}] must be an object with "name" and "regex".`);
    }
    if (typeof entry.name !== 'string' || !CUSTOM_PATTERN_NAME_RE.test(entry.name)) {
      throw new Error(
        `customPatterns[${i}].name must match /^[A-Z][A-Z0-9_]*$/ (got ${JSON.stringify(entry.name)}).`,
      );
    }
    if (entry.prefix !== undefined && typeof entry.prefix !== 'string') {
      throw new Error(`customPatterns[${i}].prefix must be a string if provided.`);
    }
    let regex;
    try {
      if (entry.regex instanceof RegExp) {
        const flags = entry.regex.flags.includes('g') ? entry.regex.flags : `${entry.regex.flags}g`;
        regex = new RegExp(entry.regex.source, flags);
      } else if (typeof entry.regex === 'string' && entry.regex.length > 0) {
        regex = new RegExp(entry.regex, 'g');
      } else {
        throw new Error('regex must be a non-empty string or RegExp');
      }
    } catch (err) {
      throw new Error(`Invalid regex in customPatterns[${i}] (${entry.name}): ${err.message}`);
    }
    regex.lastIndex = 0;
    if (regex.test('')) {
      throw new Error(`customPatterns[${i}] (${entry.name}) must not match an empty string.`);
    }
    compiled.push({
      name: entry.name,
      prefix: entry.prefix ?? '',
      regex,
    });
  }
  return compiled;
}

/**
 * Load optional project configuration from `.envshroudrc.json` or
 * `envshroud.config.json` in `cwd` (or an explicit path).
 *
 * @param {{ cwd?: string, configPath?: string | null }} [options]
 * @returns {{
 *   path: string | null,
 *   mode?: 'label' | 'mask' | 'hash',
 *   minLength?: number,
 *   patterns?: boolean,
 *   variants?: boolean,
 *   inheritMask?: boolean,
 *   strict?: boolean,
 *   entropy?: boolean,
 *   maskKeys: string[],
 *   ignoreKeys: string[],
 *   ignorePaths: string[],
 *   customPatterns: Array<{ name: string, prefix: string, regex: RegExp }>,
 * }}
 */
export function loadConfig(options = {}) {
  const cwd = options.cwd ?? process.cwd();
  const base = {
    path: null,
    maskKeys: [],
    ignoreKeys: [],
    ignorePaths: [],
    customPatterns: [],
  };

  let target = null;
  if (options.configPath) {
    const full = resolve(cwd, options.configPath);
    if (!existsSync(full)) {
      throw new Error(`Config file not found: ${options.configPath}`);
    }
    target = full;
  } else {
    for (const name of CONFIG_FILENAMES) {
      const candidate = join(cwd, name);
      if (existsSync(candidate)) {
        target = candidate;
        break;
      }
    }
  }

  if (!target) return base;

  const raw = readFileSync(target, 'utf8');
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new Error(`Invalid JSON in config file ${target}: ${err.message}`);
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`Config file ${target} must contain a JSON object.`);
  }

  const toStringArray = (value, field) => {
    if (value == null) return [];
    if (!Array.isArray(value) || value.some((item) => typeof item !== 'string')) {
      throw new Error(`Config field "${field}" must be an array of strings.`);
    }
    return value;
  };

  const config = {
    path: target,
    maskKeys: toStringArray(parsed.maskKeys, 'maskKeys'),
    ignoreKeys: toStringArray(parsed.ignoreKeys, 'ignoreKeys'),
    ignorePaths: toStringArray(parsed.ignorePaths, 'ignorePaths'),
    customPatterns: compileCustomPatterns(parsed.customPatterns),
  };

  if (parsed.mode !== undefined) {
    if (parsed.mode !== 'label' && parsed.mode !== 'mask' && parsed.mode !== 'hash') {
      throw new Error(`Config field "mode" must be "label", "mask", or "hash".`);
    }
    config.mode = parsed.mode;
  }
  if (parsed.minLength !== undefined) {
    if (!Number.isInteger(parsed.minLength) || parsed.minLength < 1) {
      throw new Error(`Config field "minLength" must be a positive integer.`);
    }
    config.minLength = parsed.minLength;
  }
  for (const boolField of ['patterns', 'variants', 'inheritMask', 'strict', 'entropy']) {
    if (parsed[boolField] !== undefined) {
      if (typeof parsed[boolField] !== 'boolean') {
        throw new Error(`Config field "${boolField}" must be a boolean.`);
      }
      config[boolField] = parsed[boolField];
    }
  }

  return config;
}
