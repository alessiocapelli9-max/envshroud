import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { parseEnv } from '../src/env-parser.js';
import { describeEnv, checkEnv } from '../src/audit.js';

describe('audit', () => {
  it('generates a safe schema manifest with zero secret values', () => {
    const secret = 'REAL_TOKEN_VALUE_XYZ_987654';
    const parsed = parseEnv(
      `PORT=8080\nAPI_TOKEN=${secret}\nEMPTY_VAR=\n`,
      { file: '.env' },
    );

    const manifest = describeEnv(parsed);
    const json = JSON.stringify(manifest);

    assert.equal(json.includes(secret), false);
    assert.equal(manifest.variableCount, 3);
    assert.equal(manifest.sensitiveCount, 1);
    assert.equal(manifest.emptyCount, 1);

    const tokenVar = manifest.variables.find((v) => v.key === 'API_TOKEN');
    assert.equal(tokenVar.sensitive, true);
    assert.equal(tokenVar.lengthBucket, '16-31');
  });

  it('detects missing keys, undocumented keys, empty values, and leaked example secrets', () => {
    const leaked = 'sk-ant-api03-1234567890abcdefghijklmnop'; // envshroud-ignore
    const envParsed = parseEnv('PORT=3000\nEXTRA=1\nEMPTY=\n', { file: '.env' });
    const exampleParsed = parseEnv(
      `PORT=3000\nREQUIRED_KEY=your_value_here\nANTHROPIC_API_KEY=${leaked}\n`,
      { file: '.env.example' },
    );

    const report = checkEnv({ envParsed, exampleParsed });
    const json = JSON.stringify(report);

    assert.equal(json.includes(leaked), false);
    assert.equal(report.ok, false);
    assert.ok(report.issues.some((i) => i.code === 'MISSING_KEY' && i.key === 'REQUIRED_KEY'));
    assert.ok(report.issues.some((i) => i.code === 'UNDOCUMENTED_KEY' && i.key === 'EXTRA'));
    assert.ok(report.issues.some((i) => i.code === 'EMPTY_VALUE' && i.key === 'EMPTY'));
    assert.ok(
      report.issues.some(
        (i) => i.code === 'EXAMPLE_CONTAINS_SECRET' && i.key === 'ANTHROPIC_API_KEY',
      ),
    );
  });

  it('suppresses only EMPTY_VALUE when emptyCheck is false', () => {
    const envParsed = parseEnv('OPTIONAL_LABEL=\n', { file: '.env' });
    const options = { envParsed, strict: true };
    const baseline = checkEnv(options);
    assert.equal(baseline.ok, false);
    assert.deepEqual(baseline.issues.map((issue) => issue.code), ['EMPTY_VALUE']);

    const suppressed = checkEnv({ ...options, emptyCheck: false });
    assert.equal(suppressed.ok, true);
    assert.equal(suppressed.warningCount, 0);
    assert.deepEqual(suppressed.issues, []);

    const exampleParsed = parseEnv('REQUIRED_LABEL=demo\n', { file: '.env.example' });
    const drift = checkEnv({ ...options, exampleParsed, emptyCheck: false });
    assert.equal(drift.ok, false);
    assert.equal(drift.warningCount, 1);
    assert.equal(drift.errorCount, 1);
    assert.deepEqual(drift.issues.map((issue) => issue.code).sort(), ['MISSING_KEY', 'UNDOCUMENTED_KEY']);
  });

  it('passes cleanly when .env matches .env.example and fails in strict mode on warnings', () => {
    const envParsed = parseEnv('PORT=3000\nEXTRA=ok\n', { file: '.env' });
    const exampleParsed = parseEnv('PORT=3000\n', { file: '.env.example' });

    const normal = checkEnv({ envParsed, exampleParsed, strict: false });
    assert.equal(normal.ok, true);
    assert.equal(normal.warningCount, 1);

    const strict = checkEnv({ envParsed, exampleParsed, strict: true });
    assert.equal(strict.ok, false);
  });
});
