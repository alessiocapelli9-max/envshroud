import { createRedactor, describeEnv, parseEnv, scanText } from '../src/index.js';

const sampleEnv = [
  'PORT=3000',
  'NODE_ENV=development',
  'DATABASE_URL=postgres://app:s3cr3tDBpass@localhost:5432/demo', // envshroud-ignore
  'API_KEY=demo_api_secret_value_123456',
].join('\n');

const parsed = parseEnv(sampleEnv, { file: '.env.demo' });

console.log('--- 1. Safe Schema Manifest (zero secret values) ---');
console.log(JSON.stringify(describeEnv(parsed), null, 2));

console.log('\n--- 2. Redaction (exact, URL-encoded, Base64, URI password) ---');
const redactor = createRedactor(parsed.values, { mode: 'hash' });
const rawLog = [
  `Connecting with password s3cr3tDBpass`,
  `Header: Authorization: Bearer example_bearer_token_9876543210`, // envshroud-ignore
  `Base64 leak: ${Buffer.from(parsed.values.API_KEY).toString('base64')}`,
].join('\n');
console.log(redactor.redact(rawLog));

console.log('\n--- 3. Repo Secret Scan Preview ---');
const sampleCode = `const auth = "Bearer example_bearer_token_9876543210";\n`; // envshroud-ignore
console.log(JSON.stringify(scanText(sampleCode, { file: 'src/client.js' }), null, 2));
