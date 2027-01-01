const NON_SECRET_SUFFIX_RE =
  /(?:_PORT|_TIMEOUT|_TIMEOUT_MS|_TTL|_RETRIES|_ENABLED|_DISABLE|_DISABLED|_DEBUG|_VERBOSE|_LOG_LEVEL|_FORMAT|_MODE|_ENV|_ENVIRONMENT|_REGION|_ZONE|_HOST|_HOSTNAME|_DOMAIN|_PATH|_DIR|_DIRECTORY|_FILE|_EXT|_NAME|_PREFIX|_SUFFIX|_VERSION|_COUNT|_LIMIT|_SIZE|_MAX|_MIN|_INTERVAL|_DELAY|_WORKERS|_THREADS|_CONCURRENCY|_LEVEL)$/i;

const SENSITIVE_KEY_RE =
  /(?:^|_)(?:SECRET|TOKEN|PASSWORD|PASSWD|PASS|PWD|API_?KEY|AUTH_?KEY|PRIVATE_?KEY|ACCESS_?KEY|CLIENT_?SECRET|SIGNING_?KEY|ENCRYPTION_?KEY|SESSION_?SECRET|MASTER_?KEY|WEBHOOK_?SECRET|AUTH|CREDENTIAL|CREDENTIALS|BEARER|COOKIE|JWT|DSN|DATABASE_?URL|DB_?URL|REDIS_?URL|MONGO_?(?:DB_)?URI|POSTGRES_?URL|MYSQL_?URL|AMQP_?URL|SMTP_?URL|CONNECTION_?STRING|CERT|CERTIFICATE|PASSPHRASE|KEYRING|APIKEY)(?:_|$)/i;

const SAFE_URL_KEYS_RE =
  /(?:^|_)(?:PUBLIC_URL|APP_URL|SITE_URL|BASE_URL|FRONTEND_URL|BACKEND_URL|NEXT_PUBLIC_)/i;

const PUBLIC_PREFIX_RE = /^(?:NEXT_PUBLIC_|VITE_|PUBLIC_|REACT_APP_PUBLIC_|NUXT_PUBLIC_)/i;

/**
 * Built-in high-confidence secret token patterns. Each pattern is tuned to
 * minimize false positives across source code and terminal output.
 */
export const SECRET_PATTERNS = [
  {
    name: 'PRIVATE_KEY',
    prefix: '-----BEGIN',
    regex: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
  },
  {
    name: 'ANTHROPIC_KEY',
    prefix: 'sk-ant-',
    regex: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/g,
  },
  {
    name: 'OPENAI_KEY',
    prefix: 'sk-',
    regex: /\bsk-(?!ant-)(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}\b/g,
  },
  {
    name: 'STRIPE_KEY',
    prefix: 'sk_',
    regex: /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b/g,
  },
  {
    name: 'GITHUB_TOKEN',
    prefix: 'gh',
    regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b/g,
  },
  {
    name: 'GITHUB_PAT',
    prefix: 'github_pat_',
    regex: /\bgithub_pat_[A-Za-z0-9_]{30,}\b/g,
  },
  {
    name: 'GITLAB_PAT',
    prefix: 'glpat-',
    regex: /\bglpat-[A-Za-z0-9_-]{20,}\b/g,
  },
  {
    name: 'AWS_ACCESS_KEY',
    prefix: 'AKIA',
    regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
  },
  {
    name: 'SLACK_TOKEN',
    prefix: 'xox',
    regex: /\bxox[abprs]-[A-Za-z0-9-]{16,}\b/g,
  },
  {
    name: 'GOOGLE_API_KEY',
    prefix: 'AIza',
    regex: /\bAIza[0-9A-Za-z_-]{35}\b/g,
  },
  {
    name: 'SENDGRID_KEY',
    prefix: 'SG.',
    regex: /\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{20,}\b/g,
  },
  {
    name: 'NPM_TOKEN',
    prefix: 'npm_',
    regex: /\bnpm_[A-Za-z0-9]{30,}\b/g,
  },
  {
    name: 'PYPI_TOKEN',
    prefix: 'pypi-',
    regex: /\bpypi-[A-Za-z0-9_-]{40,}\b/g,
  },
  {
    name: 'HUGGINGFACE_TOKEN',
    prefix: 'hf_',
    regex: /\bhf_[A-Za-z0-9]{24,}\b/g,
  },
  {
    name: 'REPLICATE_TOKEN',
    prefix: 'r8_',
    regex: /\br8_[A-Za-z0-9]{24,}\b/g,
  },
  {
    name: 'RESEND_KEY',
    prefix: 're_',
    regex: /\bre_[A-Za-z0-9_]{24,}\b/g,
  },
  {
    name: 'LINEAR_KEY',
    prefix: 'lin_api_',
    regex: /\blin_api_[A-Za-z0-9]{30,}\b/g,
  },
  {
    name: 'SUPABASE_TOKEN',
    prefix: 'sbp_',
    regex: /\bsbp_[A-Za-z0-9]{30,}\b/g,
  },
  {
    name: 'PLANETSCALE_TOKEN',
    prefix: 'pscale_tkn_',
    regex: /\bpscale_tkn_[A-Za-z0-9_-]{24,}\b/g,
  },
  {
    name: 'DIGITALOCEAN_TOKEN',
    prefix: 'dop_v1_',
    regex: /\bdop_v1_[a-f0-9]{64}\b/g,
  },
  {
    name: 'DOPPLER_TOKEN',
    prefix: 'dp.',
    regex: /\bdp\.(?:pt|st|sa|ct)\.[A-Za-z0-9_-]{20,}\b/g,
  },
  {
    name: 'DATABRICKS_TOKEN',
    prefix: 'dapi',
    regex: /\bdapi[a-f0-9]{32}\b/g,
  },
  {
    name: 'AZURE_CONNECTION_STRING',
    prefix: 'AccountKey=',
    regex: /\b(AccountKey=)(?!\[REDACTED)([A-Za-z0-9+/]{40,}={0,2})/gi,
    groupSecret: 2,
    replace: '$1[REDACTED:AZURE_CONNECTION_STRING]',
  },
  {
    name: 'GCP_SERVICE_ACCOUNT',
    prefix: '"type"',
    regex: /"type"\s*:\s*"service_account"(?=[\s\S]{0,1200}"private_key"\s*:\s*")/g,
  },
  {
    name: 'JWT',
    prefix: 'eyJ',
    regex: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
  },
  {
    name: 'AUTH_HEADER',
    prefix: 'Bearer ',
    regex: /((?:authorization\s*[:=]\s*['"]?|bearer\s+))(?!\[REDACTED)([A-Za-z0-9._~+/-]{20,}=*)/gi,
    groupSecret: 2,
    replace: '$1[REDACTED:AUTH_HEADER]',
  },
  {
    name: 'BASIC_AUTH_HEADER',
    prefix: 'Basic ',
    regex: /(authorization\s*[:=]\s*['"]?basic\s+)(?!\[REDACTED)([A-Za-z0-9+/]{12,}=*)/gi,
    groupSecret: 2,
    replace: '$1[REDACTED:BASIC_AUTH]',
  },
  {
    name: 'URL_CREDENTIAL',
    prefix: '://',
    regex: /([a-zA-Z][a-zA-Z0-9+.-]*:\/\/[^:\s/'"]+:)(?!\[REDACTED)([^@\s/'"]+)(@)/g,
    groupSecret: 2,
    replace: '$1[REDACTED:URI_PASSWORD]$3',
  },
];

/**
 * Compute Shannon entropy (bits per character) for optional high-entropy
 * secret detection.
 *
 * @param {string} value
 * @returns {number}
 */
export function shannonEntropy(value) {
  if (!value || value.length === 0) return 0;
  const counts = new Map();
  for (let i = 0; i < value.length; i++) {
    const ch = value[i];
    counts.set(ch, (counts.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  const len = value.length;
  for (const count of counts.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

/**
 * Heuristic check for high-entropy strings likely to be secrets (e.g. random
 * hex/base64 API tokens) when opt-in entropy detection is enabled.
 *
 * @param {string} value
 * @param {number} [threshold=4.2]
 * @returns {boolean}
 */
export function isHighEntropySecret(value, threshold = 4.2) {
  if (!value || typeof value !== 'string') return false;
  if (value.length < 24 || value.length > 256) return false;
  if (/\s/.test(value)) return false;
  // Ignore common non-secret high-entropy strings (URLs, paths, UUIDs, sha-like git commits in prose)
  if (/^https?:\/\//i.test(value)) return false;
  if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(value)) return false;
  if (value.includes('/') && value.split('/').length > 3) return false;
  return shannonEntropy(value) >= threshold;
}

/**
 * Determine if a string matches a well-known secret format.
 *
 * @param {string} value
 * @returns {string | null} Matched pattern name or null
 */
export function detectSecretPattern(value) {
  if (!value || typeof value !== 'string') return null;
  for (const pattern of SECRET_PATTERNS) {
    pattern.regex.lastIndex = 0;
    if (pattern.regex.test(value)) {
      return pattern.name;
    }
  }
  return null;
}

/**
 * Extract the password portion of a URI (e.g., postgres://user:pass@host/db)
 * so standalone password occurrences in logs are also redacted.
 *
 * @param {string} value
 * @returns {string | null}
 */
export function extractUriPassword(value) {
  if (!value || typeof value !== 'string' || !value.includes('://')) return null;
  const match = value.match(/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\/[^:\s/]+:([^@\s/]+)@/);
  if (!match) return null;
  const raw = match[1];
  try {
    return decodeURIComponent(raw);
  } catch {
    return raw;
  }
}

/**
 * Classify whether an environment variable name/value should be treated as sensitive.
 *
 * @param {string} key
 * @param {string} [value]
 * @param {{ maskKeys?: Iterable<string>, ignoreKeys?: Iterable<string> }} [options]
 * @returns {boolean}
 */
export function isSensitiveKey(key, value = '', options = {}) {
  const maskSet = options.maskKeys ? new Set(options.maskKeys) : null;
  const ignoreSet = options.ignoreKeys ? new Set(options.ignoreKeys) : null;

  if (ignoreSet?.has(key)) return false;
  if (maskSet?.has(key)) return true;

  if (value && detectSecretPattern(value)) return true;
  if (value && extractUriPassword(value)) return true;

  if (NON_SECRET_SUFFIX_RE.test(key)) return false;
  if (PUBLIC_PREFIX_RE.test(key) && !SENSITIVE_KEY_RE.test(key)) return false;
  if (SAFE_URL_KEYS_RE.test(key) && !extractUriPassword(value)) return false;

  return SENSITIVE_KEY_RE.test(key);
}

/**
 * Infer a safe structural type for an env var value without exposing it.
 *
 * @param {string} value
 * @returns {'empty'|'boolean'|'port'|'integer'|'number'|'url'|'email'|'json'|'multiline'|'string'}
 */
export function inferValueType(value) {
  if (value === '' || value == null) return 'empty';
  if (value.includes('\n')) return 'multiline';
  if (/^(?:true|false|yes|no|on|off)$/i.test(value)) return 'boolean';
  if (/^\d+$/.test(value)) {
    const n = Number(value);
    if (n >= 1 && n <= 65535) return 'port';
    return 'integer';
  }
  if (/^-?\d+(?:\.\d+)?$/.test(value)) return 'number';
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\/\S+$/.test(value)) return 'url';
  if (/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value)) return 'email';
  if (
    (value.startsWith('{') && value.endsWith('}')) ||
    (value.startsWith('[') && value.endsWith(']'))
  ) {
    try {
      JSON.parse(value);
      return 'json';
    } catch {
      // fall through
    }
  }
  return 'string';
}

/**
 * Map value length to a coarse bucket so manifests don't leak exact secret lengths.
 *
 * @param {string} value
 * @returns {string}
 */
export function lengthBucket(value) {
  const len = (value ?? '').length;
  if (len === 0) return '0';
  if (len <= 7) return '1-7';
  if (len <= 15) return '8-15';
  if (len <= 31) return '16-31';
  if (len <= 63) return '32-63';
  if (len <= 127) return '64-127';
  return '128+';
}
