import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { getHookStatus, installHook, uninstallHook } from '../src/hooks.js';

describe('hooks', () => {
  it('installs, reports status, reinstalls idempotently, and cleanly uninstalls', () => {
    const dir = mkdtempSync(join(tmpdir(), 'envshroud-hook-'));
    try {
      assert.equal(getHookStatus({ cwd: dir }).hasGit, false);

      mkdirSync(join(dir, '.git'));
      assert.equal(getHookStatus({ cwd: dir }).installed, false);

      const installed = installHook({ cwd: dir, entropy: true });
      assert.equal(installed.installed, true);
      assert.equal(getHookStatus({ cwd: dir }).installed, true);

      const firstContent = readFileSync(installed.hookPath, 'utf8');
      assert.ok(firstContent.includes('envshroud scan --staged --entropy'));

      // Reinstall idempotently
      installHook({ cwd: dir, entropy: false });
      const secondContent = readFileSync(installed.hookPath, 'utf8');
      assert.equal((secondContent.match(/envshroud-hook:start/g) ?? []).length, 1);
      assert.ok(!secondContent.includes('--entropy'));

      const removed = uninstallHook({ cwd: dir });
      assert.equal(removed.removed, true);
      assert.equal(existsSync(installed.hookPath), false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('preserves existing pre-commit hook commands when installing and uninstalling', () => {
    const dir = mkdtempSync(join(tmpdir(), 'envshroud-hook-preserve-'));
    try {
      const hooksDir = join(dir, '.git', 'hooks');
      const hookPath = join(hooksDir, 'pre-commit');
      mkdirSync(hooksDir, { recursive: true });
      writeFileSync(hookPath, '#!/bin/sh\necho "custom check"\n');

      installHook({ cwd: dir });
      const withBoth = readFileSync(hookPath, 'utf8');
      assert.ok(withBoth.includes('echo "custom check"'));
      assert.ok(withBoth.includes('envshroud-hook:start'));

      uninstallHook({ cwd: dir });
      assert.equal(existsSync(hookPath), true);
      const afterRemove = readFileSync(hookPath, 'utf8');
      assert.ok(afterRemove.includes('echo "custom check"'));
      assert.equal(afterRemove.includes('envshroud-hook:start'), false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
  it('installs into the main hooks folder from a worktree whose .git file is relative', () => {
    const dir = mkdtempSync(join(tmpdir(), 'envshroud-worktree-'));
    try {
      const mainGit = join(dir, 'main', '.git');
      const worktreeGit = join(mainGit, 'worktrees', 'feature');
      mkdirSync(worktreeGit, { recursive: true });
      writeFileSync(join(worktreeGit, 'commondir'), '../..\n');
      const wt = join(dir, 'feature');
      mkdirSync(wt);
      writeFileSync(join(wt, '.git'), 'gitdir: ../main/.git/worktrees/feature\n');

      const installed = installHook({ cwd: wt });
      assert.equal(installed.installed, true);
      assert.equal(installed.hookPath, join(mainGit, 'hooks', 'pre-commit'));
      assert.equal(getHookStatus({ cwd: wt }).installed, true);

      const removed = uninstallHook({ cwd: wt });
      assert.equal(removed.removed, true);
      assert.equal(existsSync(join(mainGit, 'hooks', 'pre-commit')), false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('installs into the git directory that an absolute .git file names', () => {
    const dir = mkdtempSync(join(tmpdir(), 'envshroud-submodule-'));
    try {
      const moduleGit = join(dir, '.git', 'modules', 'lib');
      mkdirSync(moduleGit, { recursive: true });
      const sub = join(dir, 'lib');
      mkdirSync(sub);
      writeFileSync(join(sub, '.git'), `gitdir: ${moduleGit}\n`);

      const installed = installHook({ cwd: sub });
      assert.equal(installed.hookPath, join(moduleGit, 'hooks', 'pre-commit'));
      assert.equal(getHookStatus({ cwd: sub }).installed, true);
      assert.ok(readFileSync(installed.hookPath, 'utf8').includes('envshroud-hook:start'));

      assert.equal(uninstallHook({ cwd: sub }).removed, true);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('names a malformed .git file in a clear error', () => {
    const cases = [
      ['no gitdir line', 'not a gitdir\n', /Malformed \.git file/],
      ['an empty path', 'gitdir:   \n', /Malformed \.git file/],
      ['a path that is not a directory', 'gitdir: ../missing\n', /Malformed \.git file/],
    ];
    for (const [name, content, pattern] of cases) {
      const dir = mkdtempSync(join(tmpdir(), 'envshroud-badgit-'));
      try {
        writeFileSync(join(dir, '.git'), content);
        assert.throws(() => getHookStatus({ cwd: dir }), pattern, name);
        assert.throws(() => installHook({ cwd: dir }), pattern, name);
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
    }
  });
});
