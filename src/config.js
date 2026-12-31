import { existsSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';

const CONFIG_FILENAMES = ['.envshroudrc.json', 'envshroud.config.json'];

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
 * }}
 */
export function loadConfig(options = {}) {
  const cwd = options.cwd ?? process.cwd();
  const base = {
    path: null,
    maskKeys: [],
    ignoreKeys: [],
    ignorePaths: [],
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
