import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { Readable } from 'node:stream';
import { createRedactor } from '../src/redactor.js';
import { isSensitiveKey, inferValueType, lengthBucket } from '../src/classify.js';

async function runStream(redactor, chunks) {
  const input = Readable.from(chunks);
  const stream = input.pipe(redactor.createStream());
  let out = '';
  for await (const chunk of stream) {
    out += chunk.toString('utf8');
  }
  return out;
}

describe('classify', () => {
  it('distinguishes secret keys from benign config suffixes', () => {
    assert.equal(isSensitiveKey('API_KEY', '123456'), true);
    assert.equal(isSensitiveKey('DATABASE_URL', 'postgres://localhost/db'), true);
    assert.equal(isSensitiveKey('STRIPE_SECRET', 'xyz'), true);
    assert.equal(isSensitiveKey('API_TIMEOUT_MS', '5000'), false);
    assert.equal(isSensitiveKey('AUTH_PORT', '8080'), false);
    assert.equal(isSensitiveKey('NEXT_PUBLIC_SITE_URL', 'https://example.com'), false);
    assert.equal(isSensitiveKey('MY_SETTING', 'sk-ant-api03-1234567890abcdefghij'), true); // envshroud-ignore
    assert.equal(isSensitiveKey('CUSTOM_VAL', 'abc', { maskKeys: ['CUSTOM_VAL'] }), true);
    assert.equal(isSensitiveKey('API_KEY', 'abc', { ignoreKeys: ['API_KEY'] }), false);
  });

  it('infers safe value types and length buckets', () => {
    assert.equal(inferValueType(''), 'empty');
    assert.equal(inferValueType('true'), 'boolean');
    assert.equal(inferValueType('5432'), 'port');
    assert.equal(inferValueType('90000'), 'integer');
    assert.equal(inferValueType('3.14'), 'number');
    assert.equal(inferValueType('https://example.com'), 'url');
    assert.equal(inferValueType('dev@example.com'), 'email');
    assert.equal(inferValueType('{"a":1}'), 'json');
    assert.equal(inferValueType('line1\nline2'), 'multiline');
    assert.equal(lengthBucket(''), '0');
    assert.equal(lengthBucket('abc'), '1-7');
    assert.equal(lengthBucket('a'.repeat(40)), '32-63');
  });
});

describe('createRedactor', () => {
  it('redacts exact secrets, URL-encoded, Base64, JSON-escaped, and URI passwords', () => {
    const rawSecret = 'my+super/secret=value!';
    const dbPass = 'p@ssW0rd_99';
    const redactor = createRedactor({
      API_KEY: rawSecret,
      DATABASE_URL: `postgres://admin:${encodeURIComponent(dbPass)}@db.internal:5432/app`,
      PORT: '3000',
    });

    const b64 = Buffer.from(rawSecret, 'utf8').toString('base64');
    const urlEnc = encodeURIComponent(rawSecret);
    const input = [
      `raw=${rawSecret}`,
      `url=${urlEnc}`,
      `b64=${b64}`,
      `pass=${dbPass}`,
      'port=3000',
    ].join('\n');

    const output = redactor.redact(input);
    assert.equal(output.includes(rawSecret), false);
    assert.equal(output.includes(urlEnc), false);
    assert.equal(output.includes(b64), false);
    assert.equal(output.includes(dbPass), false);
    assert.ok(output.includes('port=3000'));
    assert.ok(output.includes('[REDACTED:API_KEY]'));
    assert.ok(output.includes('[REDACTED:DATABASE_URL]'));
  });

  it('supports label, mask, and deterministic hash modes', () => {
    const env = { API_TOKEN: 'tok_secret_value_1234' };
    const rLabel = createRedactor(env, { mode: 'label' });
    const rMask = createRedactor(env, { mode: 'mask' });
    const rHash = createRedactor(env, { mode: 'hash' });

    assert.equal(rLabel.redact('x=tok_secret_value_1234'), 'x=[REDACTED:API_TOKEN]');
    assert.equal(rMask.redact('x=tok_secret_value_1234'), 'x=[REDACTED]');

    const h1 = rHash.redact('a=tok_secret_value_1234 b=tok_secret_value_1234');
    const matches = h1.match(/\[REDACTED:API_TOKEN#[a-f0-9]{8}\]/g);
    assert.equal(matches?.length, 2);
    assert.equal(matches[0], matches[1]);
  });

  it('redacts built-in credential patterns even when not in env', () => {
    const redactor = createRedactor({});
    const fakeGh = 'ghp_' + 'A1b2C3d4E5'.repeat(4);
    const fakeJwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U'; // envshroud-ignore
    const fakeUri = 'https://alice:hunter2secret@api.example.com/v1'; // envshroud-ignore

    const out = redactor.redact(`${fakeGh}\n${fakeJwt}\n${fakeUri}`);
    assert.equal(out.includes(fakeGh), false);
    assert.equal(out.includes(fakeJwt), false);
    assert.equal(out.includes('hunter2secret'), false);
    assert.ok(out.includes('[REDACTED:GITHUB_TOKEN]'));
    assert.ok(out.includes('[REDACTED:JWT]'));
    assert.ok(out.includes('https://alice:[REDACTED:URI_PASSWORD]@api.example.com/v1'));
  });

  it('redacts Twilio, Mailgun, and Cloudflare Origin CA keys', () => {
    const redactor = createRedactor({});
    const fakeTwilio = 'SK' + '0123456789abcdef'.repeat(2);
    const fakeMailgun = 'key-' + 'fedcba9876543210'.repeat(2);
    const fakeCloudflare = 'v1.0-' + 'a1b2c3d4e5f6'.repeat(2) + '-' + '0123456789abcdef'.repeat(9) + '01';

    const out = redactor.redact(`twilio=${fakeTwilio}\nmailgun ${fakeMailgun}\ncf: ${fakeCloudflare}`);
    assert.equal(out.includes(fakeTwilio), false);
    assert.equal(out.includes(fakeMailgun), false);
    assert.equal(out.includes(fakeCloudflare), false);
    assert.ok(out.includes('[REDACTED:TWILIO_API_KEY]'));
    assert.ok(out.includes('[REDACTED:MAILGUN_KEY]'));
    assert.ok(out.includes('[REDACTED:CLOUDFLARE_ORIGIN_CA_KEY]'));
  });

  it('does not flag look-alikes of the Twilio and Mailgun formats', () => {
    const redactor = createRedactor({});
    const text = [
      'SK' + '0123456789abcdef'.repeat(2) + 'ab', // too long for a Twilio key SID
      'SK' + 'z'.repeat(32), // not hex
      'monkey-' + 'fedcba9876543210'.repeat(2), // "key-" inside a word
      'key-' + 'FEDCBA9876543210'.repeat(2), // Mailgun keys are lowercase hex
    ].join('\n');
    assert.equal(redactor.redact(text), text);
  });

  it('redacts secrets split across arbitrary stream chunk boundaries', async () => {
    const secret = 'SUPER_LONG_SECRET_SPLIT_ACROSS_CHUNKS_42';
    const fakePattern = 'ghp_' + 'X9y8Z7w6Q5'.repeat(4);
    const redactor = createRedactor({ SERVICE_SECRET: secret });

    const full = `before ${secret} middle ${fakePattern} after\n`;
    // Split into tiny 3-character chunks
    const chunks = [];
    for (let i = 0; i < full.length; i += 3) {
      chunks.push(full.slice(i, i + 3));
    }

    const out = await runStream(redactor, chunks);
    assert.equal(out.includes(secret), false);
    assert.equal(out.includes(fakePattern), false);
    assert.equal(out, 'before [REDACTED:SERVICE_SECRET] middle [REDACTED:GITHUB_TOKEN] after\n');
  });

  it('handles multiline PEM keys split across chunks', async () => {
    const pem = [
      '-----BEGIN PRIVATE KEY-----', // envshroud-ignore
      'MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ',
      '-----END PRIVATE KEY-----',
    ].join('\n');
    const redactor = createRedactor({});

    const chunks = [
      'key: -----BEG',
      'IN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ\n',
      '-----END PRIVATE KEY----- ok',
    ];
    const out = await runStream(redactor, chunks);
    assert.equal(out.includes('MIIEvQIBADAN'), false);
    assert.equal(out, 'key: [REDACTED:PRIVATE_KEY] ok');
  });

  it('redacts Authorization Bearer and Basic headers across chunks', async () => {
    const bearer = 'tok_bearer_secret_value_1234567890';
    const basic = 'dXNlcjpzdXBlcnNlY3JldHBhc3N3b3Jk';
    const redactor = createRedactor({});
    const chunks = [
      'Authorization: Bea',
      `rer ${bearer}\n`,
      `Authorization: Basic ${basic}\n`,
    ];
    const out = await runStream(redactor, chunks);
    assert.equal(out.includes(bearer), false);
    assert.equal(out.includes(basic), false);
    assert.ok(out.includes('Authorization: Bearer [REDACTED:AUTH_HEADER]'));
    assert.ok(out.includes('Authorization: Basic [REDACTED:BASIC_AUTH]'));
  });
});
