import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Readable } from 'node:stream';
import {
  compileCustomPatterns,
  loadConfig,
  scanText,
  createRedactor,
  callMcpTool,
} from '../src/index.js';

const CLI = join(process.cwd(), 'src', 'cli.js');

describe('v0.5.0 features', () => {
  it('validates customPatterns and rejects invalid names, bad regexes, and empty matches', () => {
    const compiled = compileCustomPatterns([
      { name: 'ACME_TOKEN', regex: '\\bacme_[a-z0-9]{12}\\b', prefix: 'acme_' },
    ]);
    assert.equal(compiled.length, 1);
    assert.equal(compiled[0].name, 'ACME_TOKEN');
    assert.equal(compiled[0].prefix, 'acme_');
    assert.equal(compiled[0].regex.global, true);

    assert.throws(() => compileCustomPatterns('nope'), /must be an array/);
    assert.throws(() => compileCustomPatterns([{ name: 'bad-name', regex: 'abc' }]), /name must match/);
    assert.throws(() => compileCustomPatterns([{ name: 'BAD_RE', regex: '[' }]), /Invalid regex/);
    assert.throws(() => compileCustomPatterns([{ name: 'EMPTY_OK', regex: 'a*' }]), /empty string/);
    assert.throws(() => compileCustomPatterns([{ name: 'BAD_PREFIX', regex: 'abc', prefix: 123 }]), /prefix must be a string/);
  });

  it('detects and stream-redacts customPatterns across chunk boundaries', async () => {
    const customPatterns = [
      { name: 'ACME_TOKEN', regex: '\\bacme_[0-9a-z]{12}\\b', prefix: 'acme_' },
    ];
    const fake = 'acme_' + '0123456789ab'; // envshroud-ignore
    const findings = scanText(`token = "${fake}"\n`, { file: 'app.js', customPatterns });
    assert.equal(findings.length, 1);
    assert.equal(findings[0].ruleId, 'ACME_TOKEN');
    assert.equal(JSON.stringify(findings).includes(fake), false);

    const redactor = createRedactor({}, { customPatterns });
    const stream = redactor.createStream();
    const chunks = [`key=ac`, `me_0123`, `456789ab done`];
    const out = [];
    stream.on('data', (c) => out.push(c.toString('utf8')));
    await new Promise((resolve, reject) => {
      stream.on('end', resolve);
      stream.on('error', reject);
      Readable.from(chunks).pipe(stream);
    });
    const combined = out.join('');
    assert.equal(combined.includes(fake), false);
    assert.equal(combined, 'key=[REDACTED:ACME_TOKEN] done');
  });

  it('loads customPatterns from .envshroudrc.json and exposes emptyCheck on MCP envshroud_check', () => {
    const dir = mkdtempSync(join(tmpdir(), 'envshroud-v050-'));
    try {
      writeFileSync(
        join(dir, '.envshroudrc.json'),
        JSON.stringify({
          customPatterns: [{ name: 'MY_ORG_KEY', regex: '\\borg_[0-9]{8}\\b', prefix: 'org_' }],
        }),
      );
      const cfg = loadConfig({ cwd: dir });
      assert.equal(cfg.customPatterns.length, 1);
      assert.equal(cfg.customPatterns[0].name, 'MY_ORG_KEY');

      const fake = 'org_' + '12345678'; // envshroud-ignore
      const redacted = callMcpTool('envshroud_redact', { text: `k=${fake}` }, { cwd: dir });
      assert.equal(redacted.redacted, 'k=[REDACTED:MY_ORG_KEY]');

      writeFileSync(join(dir, '.env'), 'OPT=\n');
      writeFileSync(join(dir, '.env.example'), 'OPT=demo\n');
      const strictFail = callMcpTool('envshroud_check', { strict: true }, { cwd: dir });
      assert.equal(strictFail.ok, false);
      const strictPass = callMcpTool('envshroud_check', { strict: true, emptyCheck: false }, { cwd: dir });
      assert.equal(strictPass.ok, true);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('formats envshroud diff as Markdown without exposing raw values', () => {
    const dir = mkdtempSync(join(tmpdir(), 'envshroud-diffmd-'));
    try {
      const secretA = 'super_secret_alpha_value';
      const secretB = 'super_secret_beta_value';
      writeFileSync(join(dir, 'a.env'), `API_KEY=${secretA}\nONLY_A=1\n`);
      writeFileSync(join(dir, 'b.env'), `API_KEY=${secretB}\nONLY_B=hello\n`);
      try {
        execFileSync(process.execPath, [CLI, 'diff', 'a.env', 'b.env', '--format', 'markdown'], {
          cwd: dir,
          encoding: 'utf8',
        });
        assert.fail('expected exit code 1 when drift exists');
      } catch (err) {
        assert.equal(err.status, 1);
        const out = err.stdout;
        assert.ok(out.includes('### Env Diff:'));
        assert.ok(out.includes('| Removed | `ONLY_A` |'));
        assert.ok(out.includes('| Added | `ONLY_B` |'));
        assert.ok(out.includes('| Changed | `API_KEY` |'));
        assert.equal(out.includes(secretA), false);
        assert.equal(out.includes(secretB), false);
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
