import { MAX_INPUT_BYTES } from './collector.mjs';
import { getDockerUserFix } from './remediation.mjs';

export const SENSITIVE_PORTS = {
  2375: 'Unencrypted Docker Engine API (Instant Root RCE)',
  2376: 'Docker TLS daemon port (verify mutual TLS)',
  3306: 'MySQL / MariaDB database port',
  5432: 'PostgreSQL database port',
  6379: 'Redis in-memory store',
  9200: 'Elasticsearch HTTP API',
  11211: 'Memcached UDP/TCP amplification vector',
  25575: 'Minecraft RCON remote admin console',
  27017: 'MongoDB database port',
  40120: 'FiveM txAdmin management UI',
};

function splitHostPort(token) {
  const clean = token.replace(/%[^:]+:/, ':');
  const idx = clean.lastIndexOf(':');
  if (idx <= 0) return null;
  const host = clean.slice(0, idx);
  const portStr = clean.slice(idx + 1);
  if (!/^\d{1,5}$/.test(portStr)) return null;
  const port = Number.parseInt(portStr, 10);
  if (port < 1 || port > 65535) return null;
  return { host, port };
}

export function auditSocketsText(rawInput, { filterPort, filePath = 'sockets.txt' } = {}) {
  const text = String(rawInput ?? '').slice(0, MAX_INPUT_BYTES);
  const ufwActiveDetected = /\bStatus:\s*active\b/i.test(text);
  const dockerSeen = /\bdocker-proxy\b|0\.0\.0\.0:\d{1,5}->|\bDOCKER-USER\b/i.test(text);

  const entries = [];
  const seenKey = new Set();

  const pushEntry = (protoRaw, bindAddress, port, processOrContainer, fromDockerPs = false, lineNo = 1) => {
    if (!Number.isInteger(port) || port < 1 || port > 65535) return;
    if (filterPort && port !== Number(filterPort)) return;

    const protocol = String(protoRaw).toLowerCase().replace('6', '');
    const key = protocol + ':' + bindAddress + ':' + port + ':' + processOrContainer;
    if (seenKey.has(key)) return;
    seenKey.add(key);

    const publiclyBound = bindAddress === '0.0.0.0' || bindAddress === '*' || bindAddress === '[::]' || bindAddress === '::';
    const isDockerManaged = fromDockerPs || /docker-proxy/i.test(processOrContainer);
    const sensitiveNote = SENSITIVE_PORTS[port];
    const dockerBypass = publiclyBound && isDockerManaged && ![80, 443].includes(port);

    let ruleId = 'PW-OK';
    let severity = 'info';
    let reason = 'Loopback or private interface binding; unreachable from public internet.';
    let remediation = 'Keep local loopback (127.0.0.1) or WireGuard interface binding.';

    if (publiclyBound && port === 2375) {
      ruleId = 'PW-DKR-001';
      severity = 'critical';
      reason = 'Unauthenticated Docker daemon socket exposed on public interface (0.0.0.0:2375).';
      remediation = 'Close TCP 2375 immediately, unset -H tcp://0.0.0.0:2375, and bind Unix socket only.';
    } else if (publiclyBound && sensitiveNote && dockerBypass) {
      ruleId = 'PW-DKR-002';
      severity = 'critical';
      reason = sensitiveNote + ' is published on ' + bindAddress + ':' + port + ' via Docker NAT, silently bypassing UFW!';
      remediation = 'Bind "127.0.0.1:' + port + ':' + port + '" in Compose and enforce DOCKER-USER drops.';
    } else if (publiclyBound && sensitiveNote) {
      ruleId = 'PW-NET-001';
      severity = 'high';
      reason = sensitiveNote + ' is bound to wildcard ' + bindAddress + ':' + port + '.';
      remediation = 'Bind strictly to 127.0.0.1:' + port + ' or restrict source CIDR in firewall.';
    } else if (dockerBypass) {
      ruleId = 'PW-DKR-003';
      severity = 'medium';
      reason = 'Docker published ' + bindAddress + ':' + port + ' directly through PREROUTING/DOCKER chain' + (ufwActiveDetected ? ' while UFW is active' : '') + '.';
      remediation = 'Bind 127.0.0.1:' + port + ' behind reverse proxy or add a DOCKER-USER allowlist.';
    } else if (publiclyBound) {
      ruleId = 'PW-NET-002';
      severity = 'info';
      reason = 'Wildcard listener on ' + protocol.toUpperCase() + ' ' + port + ' (' + ([80, 443, 22].includes(port) ? 'standard ingress port' : 'verify intentional public exposure') + ').';
      remediation = port === 22 ? 'Restrict SSH to key auth or short-lived SSH leases.' : 'Verify auth/TLS at ingress.';
    }

    entries.push({
      ruleId,
      file: filePath,
      line: lineNo,
      proto: protocol,
      protocol,
      bind: bindAddress,
      bindAddress,
      port,
      process: processOrContainer || 'unknown',
      processOrContainer: processOrContainer || 'unknown',
      publiclyBound,
      dockerBypass,
      dockerBypassRisk: dockerBypass,
      severity,
      reason,
      remediation,
    });
  };

  const splitLines = text.split(/\r?\n/);
  for (let i = 0; i < splitLines.length; i += 1) {
    const trimmed = splitLines[i].trim();
    if (!trimmed) continue;
    const lineNo = i + 1;
    const line = trimmed.length > 4096 ? trimmed.slice(0, 4096) : trimmed;

    let matchedDocker = false;
    for (const dm of line.matchAll(/(0\.0\.0\.0|127\.0\.0\.1|\[::\]|::):(\d{1,5})->\d{1,5}\/(tcp|udp)/gi)) {
      matchedDocker = true;
      const containerName = line.split(/\s+/)[0] || 'docker-container';
      pushEntry(dm[3], dm[1], Number.parseInt(dm[2], 10), containerName, true, lineNo);
    }
    if (matchedDocker && !/^(?:tcp|udp)/i.test(line)) continue;

    const tokens = line.split(/\s+/);
    const first = tokens[0]?.toLowerCase() || '';

    if (first === 'tcp' || first === 'tcp6' || first === 'udp' || first === 'udp6') {
      let localHp = null;
      for (let t = 1; t < Math.min(tokens.length, 6); t += 1) {
        const parsed = splitHostPort(tokens[t]);
        if (parsed) { localHp = parsed; break; }
      }
      if (!localHp) continue;
      if (first.startsWith('tcp') && /TIME_WAIT|CLOSE_WAIT|ESTABLISHED/i.test(line) && !/LISTEN/i.test(line)) continue;
      const procMatch = line.match(/\(\("([^"]{1,64})"/);
      const pidToken = /^\d{1,7}$/.test(tokens[tokens.length - 1]) ? 'pid:' + tokens[tokens.length - 1] : null;
      const proc = procMatch?.[1] || pidToken || (dockerSeen && localHp.host === '0.0.0.0' ? 'socket' : 'systemd/process');
      pushEntry(first, localHp.host, localHp.port, proc, false, lineNo);
      continue;
    }

    if (tokens.length >= 9 && /^(?:TCP|UDP)$/i.test(tokens[7] || '')) {
      const hp = splitHostPort(tokens[8] || '');
      if (hp) pushEntry(tokens[7], hp.host, hp.port, tokens[0] + ' (pid:' + tokens[1] + ')', false, lineNo);
    }
  }

  const findings = entries.filter((e) => e.dockerBypass || Boolean(SENSITIVE_PORTS[e.port] && e.publiclyBound));
  const dockerBypasses = entries.filter((e) => e.dockerBypass).length;
  const publicBindingCount = entries.filter((e) => e.publiclyBound).length;
  const penalty = entries.reduce(
    (s, e) => s + (e.severity === 'critical' ? 30 : e.severity === 'high' ? 18 : e.severity === 'medium' ? 10 : 0),
    0,
  );
  const riskScore = Math.max(0, 100 - penalty);
  const dockerUserLockdownSnippet = getDockerUserFix();

  const networkDesignerTopologyJson = JSON.stringify({
    source: 'portwhy',
    publicPorts: entries
      .filter((e) => e.publiclyBound)
      .map((e) => ({ protocol: e.protocol, port: e.port, process: e.process, dockerBypass: e.dockerBypass })),
  }, null, 2);

  const shareMarkdown = [
    '### PortWhy Docker/UFW Exposure Audit (Score ' + riskScore + '/100)',
    '- **Wildcard Listeners:** ' + publicBindingCount + ' · **Docker-UFW Bypasses:** ' + dockerBypasses + ' · **UFW Active:** ' + (ufwActiveDetected ? 'Yes' : 'Unknown/No'),
    '',
    ...(entries.length
      ? [
          '| Proto | Bind | Process / Container | Severity | Reason |',
          '| --- | --- | --- | --- | --- |',
          ...entries.map((e) => '| ' + e.protocol + ' | ' + e.bindAddress + ':' + e.port + ' | ' + e.process + ' | ' + e.severity.toUpperCase() + ' | ' + e.reason + ' |'),
        ]
      : ['No listening sockets matched in captured input.']),
    '',
    '_Audited with [portwhy](https://github.com/lostprotocol212/portwhy) · Browser auditor & Network Designer: [serversareup.com/tools/docker-ufw-port-auditor](https://serversareup.com/tools/docker-ufw-port-auditor)_',
  ].join('\n');

  return {
    file: filePath,
    count: findings.length,
    riskScore,
    ufwActiveDetected,
    dockerBypasses,
    dockerBypassCount: dockerBypasses,
    publicBindingCount,
    findings,
    entries,
    dockerUserLockdownSnippet,
    networkDesignerTopologyJson,
    shareMarkdown,
  };
}
