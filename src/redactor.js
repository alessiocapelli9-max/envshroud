import { createHash } from 'node:crypto';
import { Transform } from 'node:stream';
import { SECRET_PATTERNS, extractUriPassword, isSensitiveKey } from './classify.js';
import { compileCustomPatterns } from './config.js';

const PATTERN_PREFIX_FRAGMENTS = [
  '-----BEGIN',
  'sk-ant-',
  'sk-',
  'sk_',
  'rk_',
  'ghp_',
  'gho_',
  'ghu_',
  'ghs_',
  'ghr_',
  'github_pat_',
  'glpat-',
  'AKIA',
  'ASIA',
  'xox',
  'AIza',
  'SG.',
  'npm_',
  'pypi-',
  'hf_',
  'r8_',
  're_',
  'lin_api_',
  'sbp_',
  'pscale_tkn_',
  'dop_v1_',
  'dp.',
  'dapi',
  'eyJ',
  'Bearer ',
  'bearer ',
  'Basic ',
  'basic ',
  '://',
];

const MAX_PEM_BUFFER = 16 * 1024;
const MAX_TOKEN_HOLDBACK = 512;

function shortHash(value) {
  return createHash('sha256').update(value).digest('hex').slice(0, 8);
}

function formatPlaceholder(key, value, mode) {
  if (mode === 'mask') return '[REDACTED]';
  if (mode === 'hash') return `[REDACTED:${key}#${shortHash(value)}]`;
  return `[REDACTED:${key}]`;
}

function escapeRegExp(str) {
  return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function isPrefixOfAny(suffix, targets) {
  for (const t of targets) {
    if (t.length > suffix.length && t.startsWith(suffix)) {
      return true;
    }
  }
  return false;
}

/**
 * Check if `suffix` could be the start of a known secret pattern or URL credential
 * split across a stream chunk boundary.
 */
function couldStartPattern(buffer, prefixFragments = PATTERN_PREFIX_FRAGMENTS) {
  if (!buffer) return false;

  // Check incomplete PEM block
  const beginIdx = buffer.lastIndexOf('-----BEGIN');
  if (beginIdx !== -1 && buffer.indexOf('-----END', beginIdx) === -1) {
    return buffer.length - beginIdx <= MAX_PEM_BUFFER ? beginIdx : -1;
  }

  // Inspect only the tail since the last newline (inline patterns don't cross newlines)
  const nlIdx = buffer.lastIndexOf('\n');
  const lineTail = nlIdx === -1 ? buffer : buffer.slice(nlIdx + 1);
  if (!lineTail || lineTail.length > MAX_TOKEN_HOLDBACK) return -1;

  // Inspect the last whitespace-delimited token on this line
  let wsIdx = -1;
  for (let i = lineTail.length - 1; i >= 0; i--) {
    const ch = lineTail[i];
    if (ch === ' ' || ch === '\t' || ch === '\r' || ch === '"' || ch === "'" || ch === '(' || ch === '[' || ch === '{') {
      wsIdx = i;
      break;
    }
  }
  const tokenStartInLine = wsIdx + 1;
  const token = lineTail.slice(tokenStartInLine);
  if (!token) return -1;

  for (const frag of prefixFragments) {
    if (token.includes(frag)) {
      return (nlIdx === -1 ? 0 : nlIdx + 1) + tokenStartInLine;
    }
    // Check if the end of the token is a partial prefix of a pattern marker
    const maxCheck = Math.min(token.length, frag.length - 1);
    for (let k = 1; k <= maxCheck; k++) {
      if (frag.startsWith(token.slice(token.length - k))) {
        return (nlIdx === -1 ? 0 : nlIdx + 1) + tokenStartInLine;
      }
    }
  }

  return -1;
}

/**
 * Expand a secret value into common encoded representations so secrets leaked
 * in URLs, JSON payloads, or Base64 headers are still caught.
 */
function buildVariants(value, minLength, includeVariants) {
  const variants = new Set();
  if (typeof value !== 'string' || value.length < minLength) {
    return variants;
  }

  variants.add(value);

  if (!includeVariants) {
    return variants;
  }

  const urlEncoded = encodeURIComponent(value);
  if (urlEncoded !== value && urlEncoded.length >= minLength) {
    variants.add(urlEncoded);
  }

  const jsonEscaped = JSON.stringify(value).slice(1, -1);
  if (jsonEscaped !== value && jsonEscaped.length >= minLength) {
    variants.add(jsonEscaped);
  }

  // Only base64-encode values of length >= 6 to avoid noisy short collisions
  if (value.length >= 6) {
    const b64 = Buffer.from(value, 'utf8').toString('base64');
    variants.add(b64);
    const b64NoPad = b64.replace(/=+$/, '');
    if (b64NoPad.length >= 8) {
      variants.add(b64NoPad);
    }
  }

  // Extract password from connection strings like postgres://user:pass@host/db
  const uriPass = extractUriPassword(value);
  if (uriPass && uriPass.length >= minLength) {
    variants.add(uriPass);
    const encodedPass = encodeURIComponent(uriPass);
    if (encodedPass !== uriPass && encodedPass.length >= minLength) {
      variants.add(encodedPass);
    }
  }

  // For multiline secrets (like PEM keys), also redact each substantial line
  if (value.includes('\n')) {
    for (const part of value.split(/\r?\n/)) {
      const trimmed = part.trim();
      if (
        trimmed.length >= 12 &&
        !trimmed.startsWith('-----BEGIN') &&
        !trimmed.startsWith('-----END')
      ) {
        variants.add(trimmed);
      }
    }
  }

  return variants;
}

/**
 * Create a reusable secret redactor with both synchronous `redact(text)` and
 * chunk-boundary-safe streaming `createStream()`.
 *
 * @param {Record<string, string | undefined>} env
 * @param {{
 *   mode?: 'label' | 'mask' | 'hash',
 *   minLength?: number,
 *   patterns?: boolean,
 *   variants?: boolean,
 *   maskKeys?: Iterable<string>,
 *   ignoreKeys?: Iterable<string>,
 * }} [options]
 */
export function createRedactor(env = {}, options = {}) {
  const mode = options.mode ?? 'label';
  const minLength = options.minLength ?? 4;
  const enablePatterns = options.patterns !== false;
  const enableVariants = options.variants !== false;
  const customPatterns = options.customPatterns ? compileCustomPatterns(options.customPatterns) : [];
  const allPatterns = customPatterns.length > 0 ? [...SECRET_PATTERNS, ...customPatterns] : SECRET_PATTERNS;
  const customPrefixes = customPatterns.map((p) => p.prefix).filter(Boolean);
  const prefixFragments =
    customPrefixes.length > 0 ? [...PATTERN_PREFIX_FRAGMENTS, ...customPrefixes] : PATTERN_PREFIX_FRAGMENTS;

  if (mode !== 'label' && mode !== 'mask' && mode !== 'hash') {
    throw new Error(`Invalid redaction mode "${mode}". Expected "label", "mask", or "hash".`);
  }

  /** @type {Map<string, { key: string, secretValue: string }>} */
  const variantMap = new Map();

  for (const [key, rawValue] of Object.entries(env)) {
    if (typeof rawValue !== 'string' || rawValue.length === 0) continue;
    if (!isSensitiveKey(key, rawValue, { maskKeys: options.maskKeys, ignoreKeys: options.ignoreKeys })) {
      continue;
    }

    const variants = buildVariants(rawValue, minLength, enableVariants);
    for (const variant of variants) {
      if (!variantMap.has(variant)) {
        variantMap.set(variant, { key, secretValue: rawValue });
      }
    }
  }

  const literals = Array.from(variantMap.keys()).sort((a, b) => b.length - a.length);
  const maxLiteralLen = literals.length > 0 ? Math.min(literals[0].length, MAX_PEM_BUFFER) : 0;

  // Build combined literal regex when we have secrets
  const literalRegex =
    literals.length > 0 ? new RegExp(literals.map(escapeRegExp).join('|'), 'g') : null;

  // Pre-compute first-character index for fast tail prefix scanning
  const firstCharBuckets = new Map();
  for (const lit of literals) {
    const ch = lit[0];
    let list = firstCharBuckets.get(ch);
    if (!list) {
      list = [];
      firstCharBuckets.set(ch, list);
    }
    list.push(lit);
  }

  /**
   * Find the earliest index in `text` that must be held back until the next
   * chunk because it could begin a split literal secret or built-in pattern.
   */
  function findHoldbackIndex(text) {
    let holdIdx = text.length;

    if (literals.length > 0) {
      const scanStart = Math.max(0, text.length - (maxLiteralLen - 1));
      for (let i = scanStart; i < text.length; i++) {
        const candidates = firstCharBuckets.get(text[i]);
        if (!candidates) continue;
        const suffix = text.slice(i);
        if (isPrefixOfAny(suffix, candidates)) {
          holdIdx = i;
          break;
        }
      }
    }

    if (enablePatterns) {
      const patternHold = couldStartPattern(text, prefixFragments);
      if (patternHold !== -1 && patternHold < holdIdx) {
        holdIdx = patternHold;
      }
    }

    return holdIdx;
  }

  /**
   * Synchronously redact all known secrets and matching credential patterns.
   *
   * @param {string} input
   * @returns {string}
   */
  function redact(input) {
    if (!input) return '';
    let output = typeof input === 'string' ? input : String(input);

    if (literalRegex) {
      literalRegex.lastIndex = 0;
      output = output.replace(literalRegex, (match) => {
        const entry = variantMap.get(match);
        return formatPlaceholder(entry.key, entry.secretValue, mode);
      });
    }

    if (enablePatterns) {
      for (const pattern of allPatterns) {
        pattern.regex.lastIndex = 0;
        if (pattern.replace) {
          output = output.replace(pattern.regex, (full, prefix, secret, suffix = '') => {
            const label =
              pattern.name === 'URL_CREDENTIAL'
                ? 'URI_PASSWORD'
                : pattern.name === 'BASIC_AUTH_HEADER'
                  ? 'BASIC_AUTH'
                  : pattern.name;
            const tail = typeof suffix === 'string' && suffix.length <= 2 ? suffix : '';
            return `${prefix}${formatPlaceholder(label, secret, mode)}${tail}`;
          });
        } else {
          output = output.replace(pattern.regex, (match) => {
            return formatPlaceholder(pattern.name, match, mode);
          });
        }
      }
    }

    return output;
  }

  /**
   * Create a Node.js Transform stream that redacts chunks in real time while
   * safely preserving secrets split across chunk boundaries.
   */
  function createStream() {
    let carry = '';
    const decoder = new TextDecoder('utf-8');

    return new Transform({
      transform(chunk, _encoding, callback) {
        try {
          const text =
            typeof chunk === 'string'
              ? chunk
              : decoder.decode(chunk, { stream: true });
          const buffer = carry + text;

          if (!buffer) {
            callback();
            return;
          }

          const holdIdx = findHoldbackIndex(buffer);
          const safePart = buffer.slice(0, holdIdx);
          carry = buffer.slice(holdIdx);

          if (safePart) {
            this.push(redact(safePart));
          }
          callback();
        } catch (err) {
          callback(err);
        }
      },
      flush(callback) {
        try {
          const remaining = carry + decoder.decode();
          carry = '';
          if (remaining) {
            this.push(redact(remaining));
          }
          callback();
        } catch (err) {
          callback(err);
        }
      },
    });
  }

  return {
    redact,
    createStream,
    secretCount: new Set(Array.from(variantMap.values(), (v) => v.key)).size,
    variantCount: variantMap.size,
  };
}
