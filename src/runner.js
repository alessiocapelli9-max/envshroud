import { spawn } from 'node:child_process';
import { pipeline } from 'node:stream/promises';
import { createRedactor } from './redactor.js';

/**
 * Spawn a child process with injected env values and real-time redaction of
 * stdout and stderr. Waits for both streams to flush before resolving.
 *
 * @param {string} command
 * @param {string[]} args
 * @param {{
 *   envFilesValues?: Record<string, string>,
 *   allowKeys?: Iterable<string>,
 *   inheritMask?: boolean,
 *   shell?: boolean,
 *   cwd?: string,
 *   mode?: 'label' | 'mask' | 'hash',
 *   minLength?: number,
 *   patterns?: boolean,
 *   variants?: boolean,
 *   maskKeys?: Iterable<string>,
 *   ignoreKeys?: Iterable<string>,
 *   stdout?: NodeJS.WritableStream,
 *   stderr?: NodeJS.WritableStream,
 * }} [options]
 * @returns {Promise<{ code: number, signal: NodeJS.Signals | null, secretCount: number }>}
 */
export async function runWithRedaction(command, args = [], options = {}) {
  const {
    envFilesValues = {},
    allowKeys = null,
    inheritMask = true,
    shell = false,
    cwd = process.cwd(),
    stdout = process.stdout,
    stderr = process.stderr,
  } = options;

  const allowSet = allowKeys ? new Set(allowKeys) : null;

  /** @type {Record<string, string>} */
  const injected = {};
  for (const [key, value] of Object.entries(envFilesValues)) {
    if (!allowSet || allowSet.has(key)) {
      injected[key] = value;
    }
  }

  const childEnv = { ...process.env, ...injected };

  // Build redactor from a copy of childEnv (plus inherited process.env if enabled)
  // so adding filtered envFilesValues never mutates the child's actual environment.
  const redactSource = inheritMask ? { ...childEnv } : { ...envFilesValues };
  // Also always protect keys from envFilesValues even if filtered out by --allow
  for (const [key, value] of Object.entries(envFilesValues)) {
    redactSource[key] = value;
  }

  const redactor = createRedactor(redactSource, {
    mode: options.mode,
    minLength: options.minLength,
    patterns: options.patterns,
    variants: options.variants,
    maskKeys: options.maskKeys,
    ignoreKeys: options.ignoreKeys,
    customPatterns: options.customPatterns,
  });

  const child = spawn(command, args, {
    cwd,
    env: childEnv,
    shell,
    stdio: ['inherit', 'pipe', 'pipe'],
    windowsHide: true,
  });

  const forwardSigint = () => {
    if (!child.killed) child.kill('SIGINT');
  };
  const forwardSigterm = () => {
    if (!child.killed) child.kill('SIGTERM');
  };

  process.on('SIGINT', forwardSigint);
  process.on('SIGTERM', forwardSigterm);

  const stdoutPipe = pipeline(child.stdout, redactor.createStream(), stdout, { end: false }).catch(
    () => {},
  );
  const stderrPipe = pipeline(child.stderr, redactor.createStream(), stderr, { end: false }).catch(
    () => {},
  );

  try {
    const { code, signal } = await new Promise((resolve, reject) => {
      child.on('error', reject);
      child.on('close', (exitCode, exitSignal) => {
        resolve({ code: exitCode ?? 1, signal: exitSignal });
      });
    });

    await Promise.all([stdoutPipe, stderrPipe]);

    return { code, signal, secretCount: redactor.secretCount };
  } finally {
    process.off('SIGINT', forwardSigint);
    process.off('SIGTERM', forwardSigterm);
  }
}
