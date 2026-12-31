import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { scanPaths, scanText } from '../src/scanner.js';
import { isHighEntropySecret, shannonEntropy } from '../src/classify.js';

const CLI = resolve('src/cli.js');

describe('scanner', () => {
  it('detects provider tokens and auth headers without returning raw values', () => {
    const fakeNpm = 'npm_' + 'A1b2C3d4E5'.repeat(4);
    const fakeGitlab = 'glpat-' + 'Z9y8X7w6V5u4T3s2R1q0';
    const fakeBearer = 'eyJhbGciOiJIUzI1NiJ9_fake_bearer_token_98765';
    const text = [
      `const a = "${fakeNpm}";`,
      `const b = "${fakeGitlab}";`,
      `headers: { Authorization: "Bearer ${fakeBearer}" }`,
    ].join('\n');

    const findings = scanText(text, { file: 'app.js' });
    const serialized = JSON.stringify(findings);

    assert.equal(serialized.includes(fakeNpm), false);
    assert.equal(serialized.includes(fakeGitlab), false);
    assert.equal(serialized.includes(fakeBearer), false);
    assert.ok(findings.some((f) => f.ruleId === 'NPM_TOKEN'));
    assert.ok(findings.some((f) => f.ruleId === 'GITLAB_PAT'));
    assert.ok(findings.some((f) => f.ruleId === 'AUTH_HEADER'));
  });

  it('reports Twilio, Mailgun, and Cloudflare Origin CA keys by rule id', () => {
    const fakeTwilio = 'SK' + '0123456789abcdef'.repeat(2);
    const fakeMailgun = 'key-' + 'fedcba9876543210'.repeat(2);
    const fakeCloudflare = 'v1.0-' + 'a1b2c3d4e5f6'.repeat(2) + '-' + '0123456789abcdef'.repeat(9) + '01';
    const text = [
      `TWILIO = "${fakeTwilio}"`,
      `mailgun.auth("api", "${fakeMailgun}")`,
      `const origin = '${fakeCloudflare}';`,
    ].join('\n');

    const findings = scanText(text, { file: 'config.js' });
    const serialized = JSON.stringify(findings);

    assert.equal(serialized.includes(fakeTwilio), false);
    assert.equal(serialized.includes(fakeMailgun), false);
    assert.equal(serialized.includes(fakeCloudflare), false);
    assert.ok(findings.some((f) => f.ruleId === 'TWILIO_API_KEY'));
    assert.ok(findings.some((f) => f.ruleId === 'MAILGUN_KEY'));
    assert.ok(findings.some((f) => f.ruleId === 'CLOUDFLARE_ORIGIN_CA_KEY'));
  });

  it('respects inline envshroud-ignore comments', () => {
    const fakeToken = 'ghp_' + '1234567890'.repeat(4);
    const text = `const sample = "${fakeToken}"; // envshroud-ignore\n`;
    const findings = scanText(text, { file: 'fixture.js' });
    assert.equal(findings.length, 0);
  });

  it('supports opt-in high-entropy secret detection', () => {
    const randomVal = 'k9X2mQ7pL4vN8bR1tW6zC3yF5hJ0dS';
    assert.ok(shannonEntropy(randomVal) > 4.2);
    assert.equal(isHighEntropySecret(randomVal), true);
    assert.equal(isHighEntropySecret('550e8400-e29b-41d4-a716-446655440000'), false);
    assert.equal(isHighEntropySecret('https://example.com/a/b/c/d'), false);

    const code = `const apiKey = "${randomVal}";\n`;
    assert.equal(scanText(code, { entropy: false }).length, 0);
    const found = scanText(code, { entropy: true });
    assert.equal(found.length, 1);
    assert.equal(found[0].ruleId, 'HIGH_ENTROPY_SECRET');
    assert.equal(JSON.stringify(found).includes(randomVal), false);
  });

  it('recursively scans directories, honors .envshroudignore, and skips .env and node_modules', () => {
    const dir = mkdtempSync(join(tmpdir(), 'envshroud-scan-'));
    try {
      const secret = 'hf_' + 'AbCdEf123456'.repeat(3);
      mkdirSync(join(dir, 'src'));
      mkdirSync(join(dir, 'node_modules'));
      mkdirSync(join(dir, 'ignored'));

      writeFileSync(join(dir, '.env'), `HF_TOKEN=${secret}\n`);
      writeFileSync(join(dir, 'node_modules', 'dep.js'), `const x = "${secret}";\n`);
      writeFileSync(join(dir, 'ignored', 'skip.js'), `const x = "${secret}";\n`);
      writeFileSync(join(dir, '.envshroudignore'), 'ignored/\n');
      writeFileSync(join(dir, 'src', 'index.js'), `const token = "${secret}";\n`);

      const report = scanPaths(['.'], { cwd: dir });
      assert.equal(report.ok, false);
      assert.equal(report.errorCount, 1);
      assert.equal(report.findings[0].file, 'src/index.js');
      assert.equal(report.findings[0].ruleId, 'HUGGINGFACE_TOKEN');
      assert.equal(JSON.stringify(report).includes(secret), false);

      // Verify CLI SARIF output and --exit-zero
      const sarifOut = execFileSync(
        process.execPath,
        [CLI, 'scan', '.', '--format', 'sarif', '--exit-zero'],
        { cwd: dir, encoding: 'utf8' },
      );
      const sarif = JSON.parse(sarifOut);
      assert.equal(sarif.version, '2.1.0');
      assert.equal(sarif.runs[0].results.length, 1);
      assert.equal(sarif.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri, 'src/index.js');
      assert.equal(sarifOut.includes(secret), false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
