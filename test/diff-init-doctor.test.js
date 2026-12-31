import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { parseEnv } from '../src/env-parser.js';
import { diffEnv, generateExampleEnv, runDoctor } from '../src/diff.js';
import { loadConfig } from '../src/config.js';
import { checkToSarif } from '../src/sarif.js';
import { checkEnv } from '../src/audit.js';

const CLI = resolve('src/cli.js');

describe('diff, init, doctor, config, and sarif', () => {
  it('diffs two env files safely without exposing raw secret values', () => {
    const secretA = 'staging_secret_value_AAAA';
    const secretB = 'production_secret_value_BBBB';
    const left = parseEnv(`PORT=3000\nAPI_KEY=${secretA}\nONLY_A=1\n`, { file: '.env.staging' });
    const right = parseEnv(`PORT=3000\nAPI_KEY=${secretB}\nONLY_B=true\n`, { file: '.env.prod' });

    const report = diffEnv(left, right);
    const json = JSON.stringify(report);

    assert.equal(report.hasDrift, true);
    assert.equal(report.identicalCount, 1);
    assert.equal(report.onlyInLeft[0].key, 'ONLY_A');
    assert.equal(report.onlyInRight[0].key, 'ONLY_B');
    assert.equal(report.changed[0].key, 'API_KEY');
    assert.equal(json.includes(secretA), false);
    assert.equal(json.includes(secretB), false);
  });

  it('generates a safe .env.example template via init without secrets', () => {
    const secret = 'real_secret_token_do_not_copy_999';
    const parsed = parseEnv(
      [
        'PORT=8080',
        'NODE_ENV=development',
        `API_KEY=${secret}`,
        'DATABASE_URL=postgres://admin:supersecret@db.internal:5432/prod', // envshroud-ignore
        'ADMIN_EMAIL=owner@company.com',
      ].join('\n'),
    );

    const template = generateExampleEnv(parsed);
    assert.equal(template.includes(secret), false);
    assert.equal(template.includes('supersecret'), false);
    assert.ok(template.includes('PORT=8080'));
    assert.ok(template.includes('NODE_ENV=development'));
    assert.ok(template.includes('API_KEY=your_api_key_here'));
    assert.ok(template.includes('DATABASE_URL=postgres://user:password@localhost/database_url'));
  });

  it('runs doctor checks and CLI init/diff/doctor/config end-to-end', () => {
    const dir = mkdtempSync(join(tmpdir(), 'envshroud-meta-'));
    try {
      const secret = 'secret_value_for_doctor_test';
      writeFileSync(join(dir, '.gitignore'), 'node_modules/\n.env\n');
      writeFileSync(join(dir, '.env'), `PORT=3000\nAPI_SECRET=${secret}\n`);
      writeFileSync(
        join(dir, '.envshroudrc.json'),
        JSON.stringify({ mode: 'hash', maskKeys: ['CUSTOM_KEY'], ignorePaths: ['fixtures/'] }),
      );

      const cfg = loadConfig({ cwd: dir });
      assert.equal(cfg.mode, 'hash');
      assert.deepEqual(cfg.maskKeys, ['CUSTOM_KEY']);

      // Doctor warns before .env.example exists
      const beforeInit = runDoctor({ cwd: dir });
      assert.equal(beforeInit.ok, true);
      assert.equal(beforeInit.warnCount, 1);

      // Run CLI init
      execFileSync(process.execPath, [CLI, 'init', '.env', '--out', '.env.example'], {
        cwd: dir,
        encoding: 'utf8',
      });
      const exampleContent = readFileSync(join(dir, '.env.example'), 'utf8');
      assert.equal(exampleContent.includes(secret), false);

      // Doctor passes cleanly now
      const afterInit = runDoctor({ cwd: dir });
      assert.equal(afterInit.ok, true);
      assert.equal(afterInit.warnCount, 0);

      // CLI diff reports drift with exit code 1 and no secret leakage
      const diffRes = spawnSync(process.execPath, [CLI, 'diff', '.env', '.env.example', '--json'], {
        cwd: dir,
        encoding: 'utf8',
      });
      assert.equal(diffRes.status, 1);
      assert.equal(diffRes.stdout.includes(secret), false);
      const diffJson = JSON.parse(diffRes.stdout);
      assert.equal(diffJson.changed[0].key, 'API_SECRET');

      // checkToSarif emits valid SARIF 2.1.0
      const checkReport = checkEnv({
        envParsed: parseEnv('PORT=3000\n'),
        exampleParsed: parseEnv('PORT=3000\nMISSING=val\n'),
      });
      const sarif = checkToSarif(checkReport);
      assert.equal(sarif.version, '2.1.0');
      assert.equal(sarif.runs[0].results[0].ruleId, 'MISSING_KEY');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
