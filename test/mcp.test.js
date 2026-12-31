import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { handleMcpMessage, MCP_TOOLS } from '../src/mcp.js';

const CLI = resolve('src/cli.js');

describe('MCP server', () => {
  it('handles initialize, ping, tools/list, and notifications', () => {
    const init = handleMcpMessage({
      jsonrpc: '2.0',
      id: 1,
      method: 'initialize',
      params: { protocolVersion: '2025-03-26' },
    });
    assert.equal(init.result.protocolVersion, '2025-03-26');
    assert.equal(init.result.serverInfo.name, 'envshroud');

    // Notification returns null
    const notif = handleMcpMessage({
      jsonrpc: '2.0',
      method: 'notifications/initialized',
    });
    assert.equal(notif, null);

    const ping = handleMcpMessage({ jsonrpc: '2.0', id: 2, method: 'ping' });
    assert.deepEqual(ping.result, {});

    const list = handleMcpMessage({ jsonrpc: '2.0', id: 3, method: 'tools/list' });
    assert.equal(list.result.tools.length, MCP_TOOLS.length);

    const missing = handleMcpMessage({ jsonrpc: '2.0', id: 4, method: 'unknown/method' });
    assert.equal(missing.error.code, -32601);
  });

  it('blocks path traversal outside project root by default', () => {
    const dir = mkdtempSync(join(tmpdir(), 'envshroud-mcp-sec-'));
    try {
      const res = handleMcpMessage(
        {
          jsonrpc: '2.0',
          id: 10,
          method: 'tools/call',
          params: { name: 'envshroud_schema', arguments: { file: '../outside.env' } },
        },
        { cwd: dir },
      );
      assert.equal(res.result.isError, true);
      assert.match(res.result.content[0].text, /Access denied/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('serves all safe tools over real stdio JSON-RPC without leaking secrets', () => {
    const dir = mkdtempSync(join(tmpdir(), 'envshroud-mcp-e2e-'));
    try {
      const secret = 'TOP_SECRET_MCP_TOKEN_888888';
      writeFileSync(join(dir, '.gitignore'), '.env\n');
      writeFileSync(join(dir, '.env'), `PORT=3000\nAPI_TOKEN=${secret}\n`);
      writeFileSync(join(dir, '.env.example'), 'PORT=3000\nAPI_TOKEN=your_token_here\n');
      writeFileSync(join(dir, 'index.js'), 'console.log("clean");\n');

      const requests = [
        { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2024-11-05' } },
        { jsonrpc: '2.0', method: 'notifications/initialized' },
        { jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'envshroud_schema', arguments: {} } },
        { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'envshroud_check', arguments: {} } },
        { jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'envshroud_diff', arguments: { leftFile: '.env', rightFile: '.env.example' } } },
        { jsonrpc: '2.0', id: 5, method: 'tools/call', params: { name: 'envshroud_redact', arguments: { text: `err=${secret}` } } },
        { jsonrpc: '2.0', id: 6, method: 'tools/call', params: { name: 'envshroud_scan', arguments: {} } },
        { jsonrpc: '2.0', id: 7, method: 'tools/call', params: { name: 'envshroud_doctor', arguments: {} } },
      ];

      const input = requests.map((r) => JSON.stringify(r)).join('\n') + '\nnot-json\n';
      const stdout = execFileSync(process.execPath, [CLI, 'mcp'], {
        cwd: dir,
        input,
        encoding: 'utf8',
      });

      assert.equal(stdout.includes(secret), false);
      const responses = stdout
        .trim()
        .split('\n')
        .map((line) => JSON.parse(line));

      assert.equal(responses.length, 8); // 7 valid ids + 1 parse error
      assert.equal(responses[0].result.protocolVersion, '2024-11-05');
      assert.equal(responses[1].result.isError, false);
      assert.equal(JSON.parse(responses[4].result.content[0].text).redacted, 'err=[REDACTED:API_TOKEN]');
      assert.equal(JSON.parse(responses[5].result.content[0].text).ok, true);
      assert.equal(JSON.parse(responses[6].result.content[0].text).ok, true);
      assert.equal(responses[7].error.code, -32700);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
