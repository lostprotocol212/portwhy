import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { performance } from 'node:perf_hooks';
import { fileURLToPath } from 'node:url';
import {
  VERSION,
  auditSocketsText,
  collectLiveSocketInputs,
  formatTerminalTable,
  handleMcpMessage,
} from '../src/index.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const BIN = path.join(ROOT, 'bin', 'portwhy.mjs');

test('flags docker-proxy Postgres bind bypassing active UFW as critical', () => {
  const raw = [
    'Status: active',
    'tcp LISTEN 0 4096 0.0.0.0:5432 0.0.0.0:* users:(("docker-proxy",pid=1234,fd=4))',
    'my-redis 0.0.0.0:6379->6379/tcp',
    'tcp LISTEN 0 511 127.0.0.1:8080 0.0.0.0:* users:(("caddy",pid=22,fd=3))',
  ].join('\n');
  const r = auditSocketsText(raw);
  assert.equal(r.ufwActiveDetected, true);
  assert.equal(r.dockerBypasses, 2);
  assert.ok(r.riskScore < 50);
  assert.equal(r.findings[0].severity, 'critical');
  assert.match(r.shareMarkdown, /PortWhy Docker\/UFW Exposure Audit/);
  assert.match(formatTerminalTable(r, { color: false }), /DOCKER BYPASSES UFW/);
});

test('parses macOS lsof and Windows netstat -ano outputs accurately', () => {
  const macLsof = 'redis-ser 912 jay 6u IPv4 0x123 0t0 TCP *:6379 (LISTEN)';
  const macRes = auditSocketsText(macLsof);
  assert.equal(macRes.count, 1);
  assert.equal(macRes.findings[0].port, 6379);

  const winNetstat = [
    '  TCP    0.0.0.0:25575          0.0.0.0:0              LISTENING       4412',
    '  TCP    127.0.0.1:3306         0.0.0.0:0              LISTENING       1988',
  ].join('\n');
  const winRes = auditSocketsText(winNetstat);
  assert.equal(winRes.count, 1);
  assert.equal(winRes.findings[0].port, 25575);
});

test('ReDoS protection: 100 KB malformed socket line completes in < 40ms', () => {
  const bad = `tcp LISTEN ${'0 '.repeat(35000)} notaport\n`;
  const t0 = performance.now();
  const r = auditSocketsText(bad);
  assert.ok(performance.now() - t0 < 40);
  assert.equal(r.entries.length, 0);
});

test('live host collector, --mcp server, and CLI flags work cross-platform', () => {
  const live = collectLiveSocketInputs();
  assert.equal(typeof live, 'string');

  assert.equal(handleMcpMessage({ jsonrpc: '2.0', method: 'notifications/initialized' }), null);
  assert.deepEqual(handleMcpMessage({ jsonrpc: '2.0', id: 1, method: 'ping' }), { jsonrpc: '2.0', id: 1, result: {} });
  assert.equal(handleMcpMessage({ jsonrpc: '2.0', id: 2, method: 'bad/method' }).error.code, -32601);

  const dumpCall = handleMcpMessage({
    jsonrpc: '2.0',
    id: 3,
    method: 'tools/call',
    params: { name: 'analyze_socket_dump', arguments: { socketDump: '0.0.0.0:2375->2375/tcp' } },
  });
  const parsed = JSON.parse(dumpCall.result.content[0].text);
  assert.equal(parsed.dockerBypasses, 1);
  assert.equal(parsed.findings[0].severity, 'critical');

  assert.equal(execFileSync(process.execPath, [BIN, '--version'], { encoding: 'utf8', timeout: 3000 }).trim(), VERSION);
  assert.match(execFileSync(process.execPath, [BIN, '--ufw-fix'], { encoding: 'utf8', timeout: 3000 }), /DOCKER-USER/);
});
