import { performance } from 'node:perf_hooks';
import { Readable } from 'node:stream';
import { createRedactor } from '../src/index.js';

function makeEnv(secretCount) {
  const env = {};
  for (let i = 0; i < secretCount; i++) {
    env[`SERVICE_SECRET_${i}`] = `bench_secret_value_${String(i).padStart(4, '0')}_${'x'.repeat(16)}`;
  }
  return env;
}

function buildPayload(env, targetBytes) {
  const keys = Object.keys(env);
  const lines = [];
  let bytes = 0;
  let i = 0;
  while (bytes < targetBytes) {
    if (i % 10 === 0) {
      const k = keys[i % keys.length];
      lines.push(`[WARN] request failed with credential=${env[k]} status=401\n`);
    } else {
      lines.push(`[INFO] GET /api/v1/items/${i} status=200 latency=14ms ok\n`);
    }
    bytes += lines[lines.length - 1].length;
    i++;
  }
  return lines.join('');
}

async function bench(secretCount, chunkSize, payloadBytes = 2 * 1024 * 1024) {
  const env = makeEnv(secretCount);
  const payload = buildPayload(env, payloadBytes);
  const redactor = createRedactor(env, { mode: 'label' });

  const chunks = [];
  for (let i = 0; i < payload.length; i += chunkSize) {
    chunks.push(payload.slice(i, i + chunkSize));
  }

  let outputBytes = 0;
  const start = performance.now();
  const stream = Readable.from(chunks).pipe(redactor.createStream());
  for await (const chunk of stream) {
    outputBytes += chunk.length;
  }
  const elapsedSec = (performance.now() - start) / 1000;
  const mbPerSec = (payload.length / (1024 * 1024)) / elapsedSec;

  console.log(
    `secrets=${String(secretCount).padEnd(3)} chunk=${String(chunkSize).padEnd(5)} ` +
      `in=${(payload.length / (1024 * 1024)).toFixed(2)}MB out=${(outputBytes / (1024 * 1024)).toFixed(2)}MB ` +
      `time=${(elapsedSec * 1000).toFixed(1)}ms throughput=${mbPerSec.toFixed(1)} MB/s`,
  );
}

for (const secretCount of [10, 50, 200]) {
  for (const chunkSize of [1024, 16384]) {
    await bench(secretCount, chunkSize);
  }
}
