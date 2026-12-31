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
});
