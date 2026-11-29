import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { performance } from 'node:perf_hooks';
import { fileURLToPath } from 'node:url';
import {
  VERSION,
  auditComposeYaml,
  auditSocketsText,
  collectLiveSocketInputs,
  formatTerminalTable,
  generateCompletion,
  handleMcpMessage,
  shouldUseColor,
  toSarif,
} from '../src/index.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const BIN = path.join(ROOT, 'bin', 'portwhy.mjs');
const COMPOSE_FIXTURE = path.join(ROOT, 'test', 'fixtures', 'docker-compose.insecure.yml');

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
  assert.equal(r.findings[0].severity, 'critical');
  assert.equal(r.findings[0].ruleId, 'PW-DKR-002');
  assert.match(formatTerminalTable(r, { color: false }), /DOCKER BYPASSES UFW/);
});

test('audits docker-compose.yml statically with exact line numbers & emits SARIF 2.1.0', () => {
  const yaml = fs.readFileSync(COMPOSE_FIXTURE, 'utf8');
  const res = auditComposeYaml(yaml, 'test/fixtures/docker-compose.insecure.yml');
  assert.equal(res.dockerBypasses, 2);
  assert.equal(res.count, 2);
  assert.equal(res.findings[0].line, 5);
  assert.equal(res.findings[1].line, 9);
  const sarif = toSarif(res);
  assert.equal(sarif.version, '2.1.0');
  assert.equal(sarif.runs[0].results.length, 2);
  assert.equal(sarif.runs[0].results[0].locations[0].physicalLocation.region.startLine, 5);
});

test('parses macOS lsof, Windows netstat, and avoids ReDoS on 100KB lines', () => {
  assert.equal(auditSocketsText('redis-ser 912 jay 6u IPv4 0x1 0t0 TCP *:6379 (LISTEN)').count, 1);
  assert.equal(auditSocketsText('  TCP 0.0.0.0:25575 0.0.0.0:0 LISTENING 4412').count, 1);
  const t0 = performance.now();
  assert.equal(auditSocketsText('tcp LISTEN ' + '0 '.repeat(35000) + ' bad\n').entries.length, 0);
  assert.ok(performance.now() - t0 < 40);
});

test('CLI flags, NO_COLOR, completions, --nft-fix, and MCP handler work cleanly', () => {
  assert.equal(shouldUseColor({ env: { NO_COLOR: '1' }, stream: { isTTY: true } }), false);
  assert.equal(typeof collectLiveSocketInputs(), 'string');
  assert.equal(execFileSync(process.execPath, [BIN, '--version'], { encoding: 'utf8', timeout: 3000 }).trim(), VERSION);
  assert.match(execFileSync(process.execPath, [BIN, '--nft-fix'], { encoding: 'utf8', timeout: 3000 }), /table inet portwhy_guard/);
  assert.match(generateCompletion('fish'), /complete -c portwhy/);
  assert.throws(() => execFileSync(process.execPath, [BIN, 'compose', COMPOSE_FIXTURE, '--fail-on', 'high'], { timeout: 3000 }), (e) => e.status === 1);

  assert.equal(handleMcpMessage({ jsonrpc: '2.0', method: 'notifications/initialized' }), null);
  const composeMcp = handleMcpMessage({
    jsonrpc: '2.0', id: 1, method: 'tools/call',
    params: { name: 'audit_compose_file', arguments: { composeYaml: fs.readFileSync(COMPOSE_FIXTURE, 'utf8') } },
  });
  assert.equal(JSON.parse(composeMcp.result.content[0].text).dockerBypasses, 2);
});
