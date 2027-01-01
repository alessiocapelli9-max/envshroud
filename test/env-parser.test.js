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

  describe('Docker --env-file compatibility', () => {
    it('preserves interior spaces in unquoted values', () => {
      const content = [
        'GREETING=hello world from docker',
        'JAVA_OPTS=-Xmx512m -XX:+UseG1GC -Dapp.env=prod',
        'PADDED=  spaced value  ',
      ].join('\n');

      const res = parseEnv(content, { file: '.env.docker' });
      assert.equal(res.errors.length, 0);
      assert.equal(res.values.GREETING, 'hello world from docker');
      assert.equal(res.values.JAVA_OPTS, '-Xmx512m -XX:+UseG1GC -Dapp.env=prod');
      assert.equal(res.values.PADDED, 'spaced value');
    });

    it('preserves "=" characters inside values', () => {
      const content = [
        'DATABASE_URL=postgres://user:pass@db:5432/app?sslmode=require&connect_timeout=10',
        'BASE64_KEY=YWJjZGVm==',
        'CLI_FLAGS=--mode=strict --retry=3',
        'ONLY_EQUALS===',
      ].join('\n');

      const res = parseEnv(content);
      assert.equal(res.errors.length, 0);
      assert.equal(
        res.values.DATABASE_URL,
        'postgres://user:pass@db:5432/app?sslmode=require&connect_timeout=10',
      );
      assert.equal(res.values.BASE64_KEY, 'YWJjZGVm==');
      assert.equal(res.values.CLI_FLAGS, '--mode=strict --retry=3');
      assert.equal(res.values.ONLY_EQUALS, '==');
    });

    it('handles empty values across whitespace, comments, CRLF, and EOF', () => {
      const content = [
        'EMPTY_PLAIN=',
        'EMPTY_SPACES=   ',
        'EMPTY_TAB=\t\t',
        'EMPTY_COMMENT= # intentionally empty',
        'HASH_VALUE=#ff00aa',
        'EMPTY_EOF=',
      ].join('\n');

      const res = parseEnv(content);
      assert.equal(res.errors.length, 0);
      assert.equal(res.values.EMPTY_PLAIN, '');
      assert.equal(res.values.EMPTY_SPACES, '');
      assert.equal(res.values.EMPTY_TAB, '');
      assert.equal(res.values.EMPTY_COMMENT, '');
      assert.equal(res.values.HASH_VALUE, '#ff00aa');
      assert.equal(res.values.EMPTY_EOF, '');

      for (const key of ['EMPTY_PLAIN', 'EMPTY_SPACES', 'EMPTY_TAB', 'EMPTY_COMMENT', 'EMPTY_EOF']) {
        const entry = res.entries.find((e) => e.key === key);
        assert.ok(entry);
        assert.equal(entry.isEmpty, true);
      }
      const hashEntry = res.entries.find((e) => e.key === 'HASH_VALUE');
      assert.equal(hashEntry.isEmpty, false);
    });

    it('strips trailing carriage returns (CRLF and bare CR at EOF)', () => {
      const content =
        '# Windows CRLF docker env file\r\n' +
        'APP_NAME=worker service\r\n' +
        'EMPTY_CR=\r\n' +
        'CONN=host=db;port=5432\r\n' +
        'QUOTED_CR="line1\\nline2"\r\n' +
        'LAST_NO_LF=final value\r';

      const res = parseEnv(content);
      assert.equal(res.errors.length, 0);
      assert.equal(res.values.APP_NAME, 'worker service');
      assert.equal(res.values.EMPTY_CR, '');
      assert.equal(res.values.CONN, 'host=db;port=5432');
      assert.equal(res.values.QUOTED_CR, 'line1\nline2');
      assert.equal(res.values.LAST_NO_LF, 'final value');
      for (const val of Object.values(res.values)) {
        assert.equal(val.includes('\r'), false);
      }
    });

    it('handles full-line, indented, inline, and non-comment hash characters', () => {
      const content = [
        '# Leading comment',
        '   # Indented comment',
        'INLINE_UNQUOTED=some value # trailing comment',
        'HASH_NO_SPACE=prefix#not-a-comment',
        'COLOR=#1a2b3c',
        'URL=https://api.example.com/v1?a=1#section',
        '# Trailing comment without newline',
      ].join('\n');

      const res = parseEnv(content);
      assert.equal(res.errors.length, 0);
      assert.equal(res.values.INLINE_UNQUOTED, 'some value');
      assert.equal(res.values.HASH_NO_SPACE, 'prefix#not-a-comment');
      assert.equal(res.values.COLOR, '#1a2b3c');
      assert.equal(res.values.URL, 'https://api.example.com/v1?a=1#section');
      assert.equal(res.entries.length, 4);
    });
  });
});
