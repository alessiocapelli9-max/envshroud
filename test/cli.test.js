import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const CLI = resolve('src/cli.js');

function runCli(args, options = {}) {
  return execFileSync(process.execPath, [CLI, ...args], {
    encoding: 'utf8',
    ...options,
  });
}

describe('CLI', () => {
  it('prints version and help', () => {
    assert.match(runCli(['--version']).trim(), /^\d+\.\d+\.\d+$/);
    assert.match(runCli(['--help']), /envshroud/);
  });

  it('runs a child process with .env injected and stdout/stderr redacted', () => {
    const dir = mkdtempSync(join(tmpdir(), 'envshroud-test-'));
    try {
      const secret = 'TOP_SECRET_CHILD_VALUE_7777';
      writeFileSync(join(dir, '.env'), `API_SECRET=${secret}\nPUBLIC_NAME=demo\n`);
      writeFileSync(
        join(dir, 'child.js'),
        [
          'console.log("name=" + process.env.PUBLIC_NAME);',
          'console.log("len=" + process.env.API_SECRET.length);',
          'console.log("leak=" + process.env.API_SECRET);',
          'console.error("err=" + process.env.API_SECRET);',
        ].join('\n'),
      );

      const res = spawnSync(
        process.execPath,
        [CLI, 'run', '--', process.execPath, 'child.js'],
        { cwd: dir, encoding: 'utf8' },
      );
      assert.equal(res.status, 0);
      assert.ok(res.stdout.includes('name=demo'));
      assert.ok(res.stdout.includes(`len=${secret.length}`));
      assert.equal(res.stdout.includes(secret), false);
      assert.ok(res.stdout.includes('leak=[REDACTED:API_SECRET]'));
      assert.equal(res.stderr.includes(secret), false);
      assert.ok(res.stderr.includes('err=[REDACTED:API_SECRET]'));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('enforces --allow while still redacting non-allowed secrets', () => {
    const dir = mkdtempSync(join(tmpdir(), 'envshroud-allow-'));
    try {
      writeFileSync(join(dir, '.env'), 'KEEP_TOKEN=keep_secret_1234\nDROP_TOKEN=drop_secret_5678\n');
      const stdout = runCli(
        [
          'run',
          '--allow',
          'KEEP_TOKEN',
          '--',
          process.execPath,
          '-e',
          'console.log("keep=" + Boolean(process.env.KEEP_TOKEN) + " drop=" + Boolean(process.env.DROP_TOKEN))',
        ],
        { cwd: dir },
      );
      assert.equal(stdout.trim(), 'keep=true drop=false');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('redacts piped stdin via redact command', () => {
    const secret = 'ghp_' + 'Z1x2C3v4B5'.repeat(4);
    const out = runCli(['redact'], { input: `token=${secret}\n` });
    assert.equal(out.trim(), 'token=[REDACTED:GITHUB_TOKEN]');
  });

  it('outputs safe JSON from schema command', () => {
    const dir = mkdtempSync(join(tmpdir(), 'envshroud-schema-'));
    try {
      const secret = 'VERY_PRIVATE_KEY_9999999';
      writeFileSync(join(dir, '.env'), `PORT=4000\nPRIVATE_KEY=${secret}\n`);
      const out = runCli(['schema', '.env', '--json'], { cwd: dir });
      assert.equal(out.includes(secret), false);
      const parsed = JSON.parse(out);
      assert.equal(parsed.variableCount, 2);
      assert.equal(parsed.sensitiveCount, 1);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('lets strict checks pass for a blank optional key with --no-empty-check', () => {
    const dir = mkdtempSync(join(tmpdir(), 'envshroud-empty-'));
    try {
      writeFileSync(join(dir, '.env'), 'OPTIONAL_LABEL=\n');
      writeFileSync(join(dir, '.env.example'), 'OPTIONAL_LABEL=demo\n');
      const args = ['check', '--strict', '--json'];
      const baseline = spawnSync(process.execPath, [CLI, ...args], { cwd: dir, encoding: 'utf8' });
      assert.equal(baseline.status, 1, baseline.stderr);
      assert.deepEqual(JSON.parse(baseline.stdout).issues.map((issue) => issue.code), ['EMPTY_VALUE']);

      const report = JSON.parse(runCli([...args, '--no-empty-check'], { cwd: dir }));
      assert.equal(report.strict, true);
      assert.equal(report.ok, true);
      assert.equal(report.warningCount, 0);
      assert.deepEqual(report.issues, []);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('returns non-zero exit code when check detects missing keys', () => {
    const dir = mkdtempSync(join(tmpdir(), 'envshroud-check-'));
    try {
      writeFileSync(join(dir, '.env'), 'PORT=3000\n');
      writeFileSync(join(dir, '.env.example'), 'PORT=3000\nAPI_KEY=your_key\n');
      let exitCode = 0;
      try {
        runCli(['check', '.env', '--example', '.env.example'], { cwd: dir });
      } catch (err) {
        exitCode = err.status;
      }
      assert.equal(exitCode, 1);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
