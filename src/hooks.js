import { execFileSync } from 'node:child_process';
import { chmodSync, existsSync, mkdirSync, readFileSync, statSync, unlinkSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';

const START_MARKER = '# envshroud-hook:start';
const END_MARKER = '# envshroud-hook:end';

function buildHookBlock({ entropy = false } = {}) {
  const extra = entropy ? ' --entropy' : '';
  return [
    START_MARKER,
    `envshroud scan --staged${extra} || {`,
    '  echo ""',
    '  echo "envshroud blocked this commit because staged files appear to contain secrets."',
    '  echo "Add // envshroud-ignore on intentional test fixtures, or update .envshroudignore."',
    '  exit 1',
    '}',
    END_MARKER,
  ].join('\n');
}

/**
 * The git directory of `cwd`: `.git` itself when it is a directory, or the
 * path that a `.git` file names (a worktree or a submodule).
 */
function findGitDir(cwd) {
  const dotGit = join(resolve(cwd), '.git');
  if (!existsSync(dotGit)) {
    return null;
  }
  if (statSync(dotGit).isDirectory()) {
    return dotGit;
  }
  const content = readFileSync(dotGit, 'utf8');
  const match = /^gitdir:[ \t]*(\S.*?)[ \t]*$/m.exec(content);
  if (!match) {
    throw new Error(`Malformed .git file at ${dotGit}: expected a "gitdir: <path>" line.`);
  }
  // A relative gitdir is relative to the folder that holds the .git file.
  const gitDir = resolve(dirname(dotGit), match[1]);
  if (!existsSync(gitDir) || !statSync(gitDir).isDirectory()) {
    throw new Error(`Malformed .git file at ${dotGit}: "${match[1]}" is not a directory.`);
  }
  return gitDir;
}

function getHookPath(cwd) {
  const gitDir = findGitDir(cwd);
  if (!gitDir) {
    return { hasGit: false, hooksDir: null, hookPath: null };
  }
  // A worktree keeps its own git directory but shares the hooks of the main one.
  const commonFile = join(gitDir, 'commondir');
  const commonDir = existsSync(commonFile)
    ? resolve(gitDir, readFileSync(commonFile, 'utf8').trim())
    : gitDir;
  const hooksDir = join(commonDir, 'hooks');
  return { hasGit: true, hooksDir, hookPath: join(hooksDir, 'pre-commit') };
}

/**
 * Inspect whether the envshroud pre-commit hook is installed in `cwd`.
 *
 * @param {{ cwd?: string }} [options]
 */
export function getHookStatus(options = {}) {
  const cwd = options.cwd ?? process.cwd();
  const { hasGit, hookPath } = getHookPath(cwd);
  if (!hasGit) {
    return { hasGit: false, installed: false, hookPath: null };
  }
  if (!existsSync(hookPath)) {
    return { hasGit: true, installed: false, hookPath };
  }
  const content = readFileSync(hookPath, 'utf8');
  return {
    hasGit: true,
    installed: content.includes(START_MARKER) && content.includes(END_MARKER),
    hookPath,
  };
}

/**
 * Install (or update) the envshroud pre-commit hook while preserving any
 * existing hook commands outside the managed marker block.
 *
 * @param {{ cwd?: string, entropy?: boolean }} [options]
 */
export function installHook(options = {}) {
  const cwd = options.cwd ?? process.cwd();
  const { hasGit, hooksDir, hookPath } = getHookPath(cwd);
  if (!hasGit) {
    throw new Error('No .git directory found in the current directory.');
  }

  mkdirSync(hooksDir, { recursive: true });
  const block = buildHookBlock({ entropy: options.entropy });

  let nextContent;
  if (existsSync(hookPath)) {
    const existing = readFileSync(hookPath, 'utf8');
    const startIdx = existing.indexOf(START_MARKER);
    const endIdx = existing.indexOf(END_MARKER);
    if (startIdx !== -1 && endIdx !== -1 && endIdx > startIdx) {
      nextContent =
        existing.slice(0, startIdx).trimEnd() +
        '\n\n' +
        block +
        '\n' +
        existing.slice(endIdx + END_MARKER.length).replace(/^\r?\n/, '');
    } else {
      nextContent = existing.trimEnd() + '\n\n' + block + '\n';
    }
  } else {
    nextContent = '#!/bin/sh\nset -e\n\n' + block + '\n';
  }

  writeFileSync(hookPath, nextContent, 'utf8');
  try {
    chmodSync(hookPath, 0o755);
  } catch {
    // chmod may be a no-op on Windows filesystems
  }

  return { installed: true, hookPath };
}

/**
 * Remove only the envshroud managed block from `.git/hooks/pre-commit`.
 * Deletes the file if nothing else remains besides the default shebang.
 *
 * @param {{ cwd?: string }} [options]
 */
export function uninstallHook(options = {}) {
  const cwd = options.cwd ?? process.cwd();
  const { hasGit, hookPath } = getHookPath(cwd);
  if (!hasGit || !existsSync(hookPath)) {
    return { removed: false, hookPath };
  }

  const existing = readFileSync(hookPath, 'utf8');
  const startIdx = existing.indexOf(START_MARKER);
  const endIdx = existing.indexOf(END_MARKER);
  if (startIdx === -1 || endIdx === -1 || endIdx < startIdx) {
    return { removed: false, hookPath };
  }

  const remaining = (
    existing.slice(0, startIdx) + existing.slice(endIdx + END_MARKER.length)
  ).trim();

  if (!remaining || remaining === '#!/bin/sh' || remaining === '#!/bin/sh\nset -e') {
    unlinkSync(hookPath);
  } else {
    writeFileSync(hookPath, remaining + '\n', 'utf8');
  }

  return { removed: true, hookPath };
}

/**
 * Return git-staged files (added, copied, modified, renamed) relative to `cwd`.
 *
 * @param {{ cwd?: string }} [options]
 * @returns {string[]}
 */
export function getStagedFiles(options = {}) {
  const cwd = options.cwd ?? process.cwd();
  let output;
  try {
    output = execFileSync(
      'git',
      ['diff', '--cached', '--name-only', '--diff-filter=ACMR'],
      { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] },
    );
  } catch (err) {
    throw new Error(`Failed to list git staged files: ${err.message}`);
  }
  return output
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);
}

/**
 * Return files added, copied, modified, or renamed on HEAD since it diverged
 * from `baseRef` (`git diff <baseRef>...HEAD`), relative to `cwd`. Changes
 * outside `cwd` are left out.
 *
 * @param {string} baseRef
 * @param {{ cwd?: string }} [options]
 * @returns {string[]}
 */
export function getChangedFiles(baseRef, options = {}) {
  const cwd = options.cwd ?? process.cwd();
  // git reads "...HEAD" as an empty diff and a leading "-" as an option, so
  // either one could pass without scanning anything.
  if (!baseRef?.trim() || baseRef.startsWith('-')) {
    throw new Error(`Invalid base ref "${baseRef ?? ''}". Expected a branch, tag, or commit.`);
  }

  const git = (...args) =>
    execFileSync('git', args, { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
  let output;
  try {
    // Outside a repository `git diff` only prints its usage text; this names the problem.
    git('rev-parse', '--show-toplevel');
    output = git(
      'diff', '--name-only', '--diff-filter=ACMR', '--relative', '-z', `${baseRef}...HEAD`, '--',
    );
  } catch (err) {
    throw new Error(
      `Failed to list files changed since "${baseRef}": ${err.stderr?.trim() || err.message}`,
    );
  }
  return output.split('\0').filter(Boolean);
}
