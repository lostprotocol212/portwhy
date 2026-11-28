const RISKY = new Set([2375, 3306, 5432, 6379, 9200, 25575, 27017, 40120]);
export function auditSocketsText(raw) {
  const findings = [];
  for (const line of String(raw).split(/\r?\n/)) {
    const m = line.match(/^(tcp6?|udp6?)\s+.*?\s(0\.0\.0\.0|\[::\]|\*):(\d+)\s+(.*)$/i);
    if (!m) continue;
    const port = Number(m[3]);
    const dockerBypass = /docker-proxy/i.test(m[4]) && ![80, 443].includes(port);
    if (dockerBypass || RISKY.has(port)) {
      findings.push({ proto: m[1], bind: m[2], port, dockerBypass, severity: dockerBypass && RISKY.has(port) ? 'critical' : 'high' });
    }
  }
  return { count: findings.length, dockerBypasses: findings.filter((f) => f.dockerBypass).length, findings };
}