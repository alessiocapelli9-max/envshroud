import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { parseEnvJson, loadEnvJsonFile } from '../src/env-parser.js';

const CLI = resolve('src/cli.js');

describe('parseEnvJson', () => {
  it('keeps strings and converts numbers and booleans to strings', () => {
    const { values } = parseEnvJson(
      JSON.stringify({ API_KEY: 'abc123', PORT: 3000, DEBUG: false, EMPTY: '' }),
    );
    assert.deepEqual({ ...values }, { API_KEY: 'abc123', PORT: '3000', DEBUG: 'false', EMPTY: '' });
  });

  it('accepts an empty object and a leading byte order mark', () => {
    assert.deepEqual({ ...parseEnvJson('{}').values }, {});
    assert.deepEqual({ ...parseEnvJson('\ufeff{"A":"1"}').values }, { A: '1' });
  });

  it('rejects top-level values that are not a plain object', () => {
    for (const text of ['[]', '[{"A":"1"}]', '"text"', '42', 'null', 'true']) {
      assert.throws(() => parseEnvJson(text, { file: 'secrets.json' }), /must contain a single JSON object/);
    }
  });

  it('rejects nested objects, arrays and null, naming the key but not the value', () => {
    const cases = [
      ['NESTED', { inner: 'NESTED_VALUE_9001' }, /"NESTED".*nested object/],
      ['LIST', ['LIST_VALUE_9002'], /"LIST".*array/],
      ['NOTHING', null, /"NOTHING".*null/],
    ];
    for (const [key, value, pattern] of cases) {
      assert.throws(
        () => parseEnvJson(JSON.stringify({ OK: 'fine', [key]: value })),
        (err) => pattern.test(err.message) && !/VALUE_900/.test(err.message),
      );
    }
  });

  it('rejects variable names that are not valid env keys', () => {
    assert.throws(() => parseEnvJson('{"BAD KEY":"x"}'), /invalid variable name/);
  });

  it('reports malformed JSON without quoting any of the input', () => {
    // A .env file passed by mistake: JSON.parse quotes the start of the input.
    const text = 'MALFORMED_SECRET_VALUE_4242=1\nOTHER=2\n';
    assert.throws(
      () => parseEnvJson(text, { file: 'secrets.json' }),
      (err) => /Invalid JSON in env file secrets\.json/.test(err.message)
        && !err.message.includes('MALFORMED_'),
    );
  });

  it('does not let a __proto__ key change the result prototype', () => {
    const { values } = parseEnvJson('{"A":"1"}');
    assert.equal(Object.getPrototypeOf(values), null);
    assert.throws(() => parseEnvJson('{"__proto__":{"polluted":"yes"}}'), /nested object/);
    assert.equal({}.polluted, undefined);
  });

  it('loadEnvJsonFile reads a file from disk', () => {
    const dir = mkdtempSync(join(tmpdir(), 'envshroud-json-'));
    try {
      writeFileSync(join(dir, 's.json'), '{"TOKEN_A":"value-a"}');
      assert.equal(loadEnvJsonFile(join(dir, 's.json')).values.TOKEN_A, 'value-a');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('CLI --env-json', () => {
  function withDir(fn) {
    const dir = mkdtempSync(join(tmpdir(), 'envshroud-envjson-'));
    try {
      fn(dir);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }
  const cli = (dir, args, input) =>
    spawnSync(process.execPath, [CLI, ...args], { cwd: dir, encoding: 'utf8', input });

  it('injects JSON secrets into run and redacts them from output', () => {
    withDir((dir) => {
      const secret = 'JSON_SECRET_VALUE_5151';
      writeFileSync(join(dir, 'secrets.json'), JSON.stringify({ DB_PASSWORD: secret, PORT: 8080 }));
      writeFileSync(
        join(dir, 'child.js'),
        'console.log("port=" + process.env.PORT); console.log("leak=" + process.env.DB_PASSWORD);',
      );
      const res = cli(dir, ['run', '--env-json', 'secrets.json', '--', process.execPath, 'child.js']);
      assert.equal(res.status, 0);
      assert.ok(res.stdout.includes('port=8080'));
      assert.ok(res.stdout.includes('leak=[REDACTED:DB_PASSWORD]'));
      assert.equal(res.stdout.includes(secret), false);
    });
  });

  it('accepts --env-json=<path> and lets it override --env-file values', () => {
    withDir((dir) => {
      writeFileSync(join(dir, 'base.env'), 'API_TOKEN=from_env_file_1111\nONLY_ENV=env_only_2222\n');
      writeFileSync(join(dir, 'over.json'), JSON.stringify({ API_TOKEN: 'from_json_3333' }));
      writeFileSync(
        join(dir, 'child.js'),
        'console.log("len=" + process.env.API_TOKEN.length); console.log("only=" + process.env.ONLY_ENV);',
      );
      const res = cli(dir, ['run', '-e', 'base.env', '--env-json=over.json', '--', process.execPath, 'child.js']);
      assert.equal(res.status, 0);
      assert.ok(res.stdout.includes(`len=${'from_json_3333'.length}`));
      assert.ok(res.stdout.includes('only=env_only_2222'));
    });
  });

  it('redacts JSON secrets from piped input', () => {
    withDir((dir) => {
      writeFileSync(join(dir, 's.json'), JSON.stringify({ DB_PASSWORD: 'piped_secret_6161' }));
      const res = cli(dir, ['redact', '--env-json', 's.json'], 'key=piped_secret_6161\n');
      assert.equal(res.status, 0);
      assert.equal(res.stdout.includes('piped_secret_6161'), false);
      assert.ok(res.stdout.includes('[REDACTED:DB_PASSWORD]'));
    });
  });

  it('does not also load .env when only --env-json is given', () => {
    withDir((dir) => {
      writeFileSync(join(dir, '.env'), 'FROM_DOTENV=dotenv_value_7171\n');
      writeFileSync(join(dir, 's.json'), JSON.stringify({ FROM_JSON: 'json_value_8181' }));
      writeFileSync(join(dir, 'child.js'), 'console.log(String(process.env.FROM_DOTENV));');
      const res = cli(dir, ['run', '--env-json', 's.json', '--', process.execPath, 'child.js']);
      assert.equal(res.status, 0);
      assert.ok(res.stdout.includes('undefined'));
    });
  });

  it('fails cleanly for a missing file, nested values and malformed JSON', () => {
    withDir((dir) => {
      const child = ['--', process.execPath, '-e', '0'];
      let res = cli(dir, ['run', '--env-json', 'missing.json', ...child]);
      assert.notEqual(res.status, 0);
      assert.match(res.stderr, /Env JSON file not found: missing\.json/);

      writeFileSync(join(dir, 'nested.json'), JSON.stringify({ A: { b: 'NESTED_SECRET_9393' } }));
      res = cli(dir, ['run', '--env-json', 'nested.json', ...child]);
      assert.notEqual(res.status, 0);
      assert.match(res.stderr, /"A".*nested object/);
      assert.equal(res.stderr.includes('NESTED_SECRET_9393'), false);

      writeFileSync(join(dir, 'bad.json'), 'BAD_JSON_SECRET_9494=1\n');
      res = cli(dir, ['run', '--env-json', 'bad.json', ...child]);
      assert.notEqual(res.status, 0);
      assert.match(res.stderr, /Invalid JSON in env file/);
      assert.equal(res.stderr.includes('BAD_JSON_S'), false);
    });
  });
});
