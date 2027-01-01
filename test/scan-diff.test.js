import { after, before, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { getChangedFiles } from '../src/index.js';

const CLI = resolve('src/cli.js');
const SECRET = 'hf_' + 'AbCdEf123456'.repeat(3);
const LEAK = `const token = "${SECRET}";\n`;

function git(cwd, ...args) {
  const identity = ['-c', 'user.name=test', '-c', 'user.email=test@example.com', '-c', 'commit.gpgsign=false'];
  return execFileSync('git', [...identity, ...args], { cwd, encoding: 'utf8', stdio: 'pipe' });
}

function commitAll(cwd, message) {
  git(cwd, 'add', '-A');
  git(cwd, 'commit', '-q', '-m', message);
}

function scan(cwd, ...args) {
  return spawnSync(process.execPath, [CLI, 'scan', ...args], { cwd, encoding: 'utf8' });
}

describe('scan --diff', () => {
  let root;
  let repo;

  before(() => {
    root = mkdtempSync(join(tmpdir(), 'envshroud-scan-diff-'));
    repo = join(root, 'repo');
    mkdirSync(join(repo, 'src'), { recursive: true });
    git(repo, 'init', '-q');
    git(repo, 'checkout', '-q', '-b', 'main');
    writeFileSync(join(repo, 'old-leak.js'), LEAK);
    writeFileSync(join(repo, 'removed.js'), LEAK);
    writeFileSync(join(repo, 'src', 'app.js'), 'export const ok = true;\n');
    commitAll(repo, 'base');

    git(repo, 'checkout', '-q', '-b', 'feature');
    writeFileSync(join(repo, 'src', 'app.js'), LEAK);
    writeFileSync(join(repo, 'src', 'clé d’accès.js'), LEAK);
    writeFileSync(join(repo, 'clean.js'), 'export const clean = true;\n');
    rmSync(join(repo, 'removed.js'));
    commitAll(repo, 'feature');

    // main moves on after the branch point; its files are not part of the pull request
    git(repo, 'checkout', '-q', 'main');
    writeFileSync(join(repo, 'old-leak.js'), `${LEAK}// touched on main\n`);
    commitAll(repo, 'main moves on');
    git(repo, 'checkout', '-q', 'feature');
  });

  after(() => rmSync(root, { recursive: true, force: true }));

  it('scans only the files changed since the branch left the base ref', () => {
    assert.deepEqual(getChangedFiles('main', { cwd: repo }).sort(), [
      'clean.js',
      'src/app.js',
      'src/clé d’accès.js',
    ]);

    for (const args of [['--diff', 'main'], ['--diff=main']]) {
      const result = scan(repo, ...args, '--json');
      assert.equal(result.status, 1, result.stderr);
      const report = JSON.parse(result.stdout);
      assert.equal(report.filesScanned, 3);
      assert.deepEqual(
        report.findings.map((f) => f.file).sort(),
        ['src/app.js', 'src/clé d’accès.js'],
      );
      assert.equal(result.stdout.includes(SECRET), false);
    }
  });

  it('resolves changed files when run from a subdirectory', () => {
    const result = scan(join(repo, 'src'), '--diff', 'main', '--json');
    assert.equal(result.status, 1, result.stderr);
    assert.deepEqual(
      JSON.parse(result.stdout).findings.map((f) => f.file).sort(),
      ['app.js', 'clé d’accès.js'],
    );
  });

  it('passes when nothing changed since the base ref', () => {
    const text = scan(repo, '--diff', 'HEAD');
    assert.equal(text.status, 0, text.stderr);
    assert.match(text.stdout, /PASS: No files changed since HEAD to scan/);

    const json = scan(repo, '--diff', 'HEAD', '--json');
    assert.equal(json.status, 0, json.stderr);
    assert.equal(JSON.parse(json.stdout).filesScanned, 0);
  });

  it('fails instead of passing when the base ref is missing, unknown, or an option', () => {
    const output = join(root, 'written-by-git');
    for (const [args, expected] of [
      [['--diff'], /--diff requires a value/],
      [['--diff', ''], /Invalid base ref ""/],
      [['--diff='], /Invalid base ref ""/],
      [[`--diff=--output=${output}`], /Invalid base ref "--output=/],
      [['--diff', 'no-such-ref'], /changed since "no-such-ref": .*no-such-ref/],
      [['--diff', 'main', '--staged'], /either --staged or --diff/],
    ]) {
      const result = scan(repo, ...args);
      assert.equal(result.status, 1, `${args}: ${result.stdout}`);
      assert.match(result.stderr, expected);
      assert.equal(result.stdout, '');
    }
    assert.equal(existsSync(`${output}...HEAD`), false);
  });

  it('reports a clear error outside a git repository', () => {
    const result = scan(root, '--diff', 'main');
    assert.equal(result.status, 1);
    assert.match(result.stderr, /^envshroud error: .*not a git repository/i);
    assert.equal(result.stderr.includes('usage:'), false);
  });
});
