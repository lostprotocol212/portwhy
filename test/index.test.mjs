import test from 'node:test';
import assert from 'node:assert/strict';
import { auditSocketsText } from '../src/index.mjs';
test('flags docker-proxy postgres bind', () => {
  const r = auditSocketsText('tcp LISTEN 0 4096 0.0.0.0:5432 0.0.0.0:* users:(("docker-proxy",pid=1,fd=4))');
  assert.equal(r.dockerBypasses, 1);
  assert.equal(r.findings[0].severity, 'critical');
});