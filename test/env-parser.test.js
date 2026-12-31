import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { parseEnv } from '../src/env-parser.js';

describe('parseEnv', () => {
  it('parses basic, export-prefixed, quoted, and commented lines', () => {
    const content = [
      '# Database config',
      'PORT=3000',
      'export API_KEY=abc123def456',
      'QUOTED="hello\\nworld" # inline comment',
      "SINGLE='literal\\nvalue # not a comment'",
      'BACKTICK=`multi',
      'line`',
      'EMPTY=',
      'URL=https://example.com/a#frag',
    ].join('\n');

    const res = parseEnv(content, { file: '.env' });

    assert.equal(res.errors.length, 0);
    assert.equal(res.duplicates.length, 0);
    assert.equal(res.values.PORT, '3000');
    assert.equal(res.values.API_KEY, 'abc123def456');
    assert.equal(res.values.QUOTED, 'hello\nworld');
    assert.equal(res.values.SINGLE, 'literal\\nvalue # not a comment');
    assert.equal(res.values.BACKTICK, 'multi\nline');
    assert.equal(res.values.EMPTY, '');
    assert.equal(res.values.URL, 'https://example.com/a#frag');
  });

  it('tracks duplicate keys and uses last value', () => {
    const res = parseEnv('TOKEN=first\nOTHER=ok\nTOKEN=second\n');
    assert.equal(res.values.TOKEN, 'second');
    assert.equal(res.duplicates.length, 1);
    assert.equal(res.duplicates[0].key, 'TOKEN');
    assert.equal(res.duplicates[0].firstLine, 1);
    assert.equal(res.duplicates[0].line, 3);
  });

  it('reports syntax errors without leaking raw secret values', () => {
    const secret = 'ULTRA_SECRET_DO_NOT_LEAK_99999';
    const content = [
      `BAD LINE ${secret}`,
      `123INVALID=${secret}`,
      `TRAILING="ok" ${secret}`,
      `UNCLOSED="${secret}`,
    ].join('\n');

    const res = parseEnv(content);
    assert.equal(res.errors.length, 4);
    for (const err of res.errors) {
      assert.equal(err.message.includes(secret), false);
    }
  });

  it('strips UTF-8 BOM', () => {
    const res = parseEnv('\uFEFFFOO=bar\n');
    assert.equal(res.values.FOO, 'bar');
    assert.equal(res.errors.length, 0);
  });
});
