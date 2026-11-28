import fs from 'node:fs';
import { execFileSync } from 'node:child_process';
import readline from 'node:readline';

export const VERSION = '1.1.0';
export const MAX_INPUT_BYTES = 10 * 1024 * 1024;
export const MAX_LINE_BYTES = 2 * 1024 * 1024;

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

export function readBoundedInput(filePath, { maxBytes = MAX_INPUT_BYTES } = {}) {
  if (filePath) {
    const stat = fs.statSync(filePath);
    if (stat.size <= maxBytes) return fs.readFileSync(filePath, 'utf8');
    const fd = fs.openSync(filePath, 'r');
    try {
      const buf = Buffer.allocUnsafe(maxBytes);
      const bytesRead = fs.readSync(fd, buf, 0, maxBytes, 0);
      return buf.toString('utf8', 0, bytesRead);
    } finally {
      fs.closeSync(fd);
    }
  }
  const chunks = [];
  let total = 0;
  const buf = Buffer.allocUnsafe(65536);
  while (total < maxBytes) {
    let bytesRead = 0;
    try {
      bytesRead = fs.readSync(0, buf, 0, Math.min(buf.length, maxBytes - total), null);
    } catch (err) {
      if (err && err.code === 'EAGAIN') continue;
      break;
    }
    if (bytesRead <= 0) break;
    chunks.push(Buffer.from(buf.subarray(0, bytesRead)));
    total += bytesRead;
  }
  return Buffer.concat(chunks).toString('utf8');
}

function tryExec(cmd, args, timeout = 3000) {
  try {
    return execFileSync(cmd, args, {
      encoding: 'utf8',
      timeout,
      windowsHide: true,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
  } catch {
    return '';
  }
}

export function collectLiveSocketInputs(platform = process.platform) {
  const sections = [];
  if (platform === 'linux') {
    const ssOut = tryExec('ss', ['-tulpnp']) || tryExec('ss', ['-tulpn']) || tryExec('netstat', ['-tulpn']);
    if (ssOut) sections.push(ssOut);
    const dockerOut = tryExec('docker', ['ps', '--format', '{{.Names}} {{.Ports}}']);
    if (dockerOut) sections.push(dockerOut);
    const ufwOut = tryExec('ufw', ['status']);
    if (ufwOut) sections.push(ufwOut);
  } else if (platform === 'darwin') {
    const tcpOut = tryExec('lsof', ['-iTCP', '-sTCP:LISTEN', '-n', '-P']);
    const udpOut = tryExec('lsof', ['-iUDP', '-n', '-P']);
    if (tcpOut) sections.push(tcpOut);
    if (udpOut) sections.push(udpOut);
  } else if (platform === 'win32') {
    const winOut = tryExec('netstat', ['-ano']);
    if (winOut) sections.push(winOut);
  } else {
    const fallback = tryExec('netstat', ['-an']);
    if (fallback) sections.push(fallback);
  }
  return sections.join('\n');
}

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

export function auditSocketsText(rawInput, { filterPort } = {}) {
  const text = String(rawInput ?? '').slice(0, MAX_INPUT_BYTES);
  const ufwActiveDetected = /\bStatus:\s*active\b/i.test(text);
  const dockerSeen = /\bdocker-proxy\b|0\.0\.0\.0:\d{1,5}->|\bDOCKER-USER\b/i.test(text);

  const entries = [];
  const seenKey = new Set();

  const pushEntry = (protoRaw, bindAddress, port, processOrContainer, fromDockerPs = false) => {
    if (!Number.isInteger(port) || port < 1 || port > 65535) return;
    if (filterPort && port !== Number(filterPort)) return;

    const protocol = String(protoRaw).toLowerCase().replace('6', '');
    const key = `${protocol}:${bindAddress}:${port}:${processOrContainer}`;
    if (seenKey.has(key)) return;
    seenKey.add(key);

    const publiclyBound =
      bindAddress === '0.0.0.0' ||
      bindAddress === '*' ||
      bindAddress === '[::]' ||
      bindAddress === '::';
    const isDockerManaged = fromDockerPs || /docker-proxy/i.test(processOrContainer);
    const sensitiveNote = SENSITIVE_PORTS[port];
    const dockerBypass = publiclyBound && isDockerManaged && ![80, 443].includes(port);

    let severity = 'info';
    let reason = 'Loopback or private interface binding; unreachable from public internet.';
    let remediation = 'Keep local loopback (`127.0.0.1`) or WireGuard interface binding.';

    if (publiclyBound && port === 2375) {
      severity = 'critical';
      reason = 'Unauthenticated Docker daemon socket exposed on public interface (`0.0.0.0:2375`).';
      remediation = 'Close TCP 2375 immediately, unset `-H tcp://0.0.0.0:2375`, and bind Unix socket only.';
    } else if (publiclyBound && sensitiveNote && dockerBypass) {
      severity = 'critical';
      reason = `${sensitiveNote} is published on ${bindAddress}:${port} via Docker NAT, silently bypassing UFW!`;
      remediation = `Change Compose mapping from \`"${port}:${port}"\` to \`"127.0.0.1:${port}:${port}"\` and enforce \`DOCKER-USER\` drops.`;
    } else if (publiclyBound && sensitiveNote) {
      severity = 'high';
      reason = `${sensitiveNote} is bound to wildcard ${bindAddress}:${port}.`;
      remediation = `Bind strictly to \`127.0.0.1:${port}\` or restrict source CIDR in firewall.`;
    } else if (dockerBypass) {
      severity = 'medium';
      reason = `Docker published ${bindAddress}:${port} directly through PREROUTING/DOCKER chain${ufwActiveDetected ? ' while UFW is active' : ''}.`;
      remediation = `Bind \`127.0.0.1:${port}\` behind reverse proxy or add a \`DOCKER-USER\` allowlist.`;
    } else if (publiclyBound) {
      severity = 'info';
      reason = `Wildcard listener on ${protocol.toUpperCase()} ${port} (${[80, 443, 22].includes(port) ? 'standard ingress port' : 'verify intentional public exposure'}).`;
      remediation = port === 22 ? 'Restrict SSH to key auth or short-lived SSH leases.' : 'Verify auth/TLS at ingress.';
    }

    entries.push({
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

  for (const rawLine of text.split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    if (!trimmed) continue;
    const line = trimmed.length > 4096 ? trimmed.slice(0, 4096) : trimmed;

    // 1. Docker `docker ps` port mapping lines: 0.0.0.0:5432->5432/tcp
    let matchedDocker = false;
    for (const dm of line.matchAll(/(0\.0\.0\.0|127\.0\.0\.1|\[::\]|::):(\d{1,5})->\d{1,5}\/(tcp|udp)/gi)) {
      matchedDocker = true;
      const containerName = line.split(/\s+/)[0] || 'docker-container';
      pushEntry(dm[3], dm[1], Number.parseInt(dm[2], 10), containerName, true);
    }
    if (matchedDocker && !/^(?:tcp|udp)/i.test(line)) continue;

    const tokens = line.split(/\s+/);
    const first = tokens[0]?.toLowerCase() || '';

    // 2. Linux ss/netstat or Windows netstat -ano lines
    if (first === 'tcp' || first === 'tcp6' || first === 'udp' || first === 'udp6') {
      // Windows netstat TCP: TCP 0.0.0.0:5432 0.0.0.0:0 LISTENING 1234
      // Linux ss: tcp LISTEN 0 4096 0.0.0.0:5432 0.0.0.0:* users:(("docker-proxy",pid=1,fd=4))
      let localHp = null;
      for (let i = 1; i < Math.min(tokens.length, 6); i += 1) {
        const parsed = splitHostPort(tokens[i]);
        if (parsed) {
          localHp = parsed;
          break;
        }
      }
      if (!localHp) continue;
      if (first.startsWith('tcp') && /TIME_WAIT|CLOSE_WAIT|ESTABLISHED/i.test(line) && !/LISTEN/i.test(line)) continue;

      const procMatch = line.match(/\(\("([^"]{1,64})"/);
      const pidToken = /^\d{1,7}$/.test(tokens[tokens.length - 1]) ? `pid:${tokens[tokens.length - 1]}` : null;
      const proc = procMatch?.[1] || pidToken || (dockerSeen && localHp.host === '0.0.0.0' ? 'socket' : 'systemd/process');
      pushEntry(first, localHp.host, localHp.port, proc, false);
      continue;
    }

    // 3. macOS `lsof -iTCP -sTCP:LISTEN -n -P`: postgres 1234 user 5u IPv4 ... TCP *:5432 (LISTEN)
    if (tokens.length >= 9 && /^(?:TCP|UDP)$/i.test(tokens[7] || '')) {
      const hp = splitHostPort(tokens[8] || '');
      if (hp) {
        pushEntry(tokens[7], hp.host, hp.port, `${tokens[0]} (pid:${tokens[1]})`, false);
      }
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

  const dockerUserLockdownSnippet = [
    '# /etc/ufw/after.rules — Prevent Docker published ports from silently bypassing UFW',
    '*filter',
    ':DOCKER-USER - [0:0]',
    '-A DOCKER-USER -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN',
    '-A DOCKER-USER -i eth0 -p tcp -m multiport --dports 80,443 -j RETURN',
    '-A DOCKER-USER -i eth0 -j DROP',
    '-A DOCKER-USER -j RETURN',
    'COMMIT',
  ].join('\n');

  const networkDesignerTopologyJson = JSON.stringify(
    {
      source: 'portwhy',
      publicPorts: entries
        .filter((e) => e.publiclyBound)
        .map((e) => ({ protocol: e.protocol, port: e.port, process: e.process, dockerBypass: e.dockerBypass })),
    },
    null,
    2,
  );

  const shareMarkdown = [
    `### PortWhy Docker/UFW Exposure Audit (Score ${riskScore}/100)`,
    `- **Wildcard Listeners:** ${publicBindingCount} · **Docker-UFW Bypasses:** ${dockerBypasses} · **UFW Active:** ${ufwActiveDetected ? 'Yes' : 'Unknown/No'}`,
    '',
    ...(entries.length
      ? [
          '| Proto | Bind | Process / Container | Severity | Reason |',
          '| --- | --- | --- | --- | --- |',
          ...entries.map((e) => `| ${e.protocol} | ${e.bindAddress}:${e.port} | ${e.process} | ${e.severity.toUpperCase()} | ${e.reason} |`),
        ]
      : ['No listening sockets matched in captured input.']),
    '',
    '_Audited with [portwhy](https://github.com/lostprotocol212/portwhy) · Browser auditor & Network Designer: [serversareup.com/tools/docker-ufw-port-auditor](https://serversareup.com/tools/docker-ufw-port-auditor)_',
  ].join('\n');

  return {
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

export function formatTerminalTable(report, { color = process.stdout.isTTY } = {}) {
  const c = color
    ? {
        bold: (s) => `\x1b[1m${s}\x1b[0m`,
        red: (s) => `\x1b[31m${s}\x1b[0m`,
        yellow: (s) => `\x1b[33m${s}\x1b[0m`,
        green: (s) => `\x1b[32m${s}\x1b[0m`,
        cyan: (s) => `\x1b[36m${s}\x1b[0m`,
        dim: (s) => `\x1b[2m${s}\x1b[0m`,
      }
    : { bold: (s) => s, red: (s) => s, yellow: (s) => s, green: (s) => s, cyan: (s) => s, dim: (s) => s };

  const sc = report.riskScore >= 85 ? c.green : report.riskScore >= 50 ? c.yellow : c.red;
  const out = [
    `${c.bold('portwhy v' + VERSION)} — ${c.cyan('Socket -> Container -> UFW Exposure Auditor')}`,
    `Security Score : ${sc(`${report.riskScore}/100`)} | Listeners: ${report.entries.length} | Public 0.0.0.0: ${report.publicBindingCount} | Docker UFW Bypasses: ${report.dockerBypasses}`,
    '',
  ];

  if (!report.entries.length) {
    out.push(c.green('[INFO] No listening TCP/UDP sockets found in input.'));
  } else {
    out.push(`${'PROTO'.padEnd(6)} ${'BIND'.padEnd(22)} ${'PROCESS'.padEnd(20)} ${'SEV'.padEnd(10)} STATUS`);
    out.push('-'.repeat(86));
    for (const e of report.entries) {
      const sevText = e.severity.toUpperCase().padEnd(10);
      const sev = e.severity === 'critical' ? c.red(sevText) : e.severity === 'high' || e.severity === 'medium' ? c.yellow(sevText) : c.green(sevText);
      const bind = `${e.bindAddress}:${e.port}`.slice(0, 21).padEnd(22);
      const proc = e.process.slice(0, 19).padEnd(20);
      const flag = e.dockerBypass ? '[DOCKER BYPASSES UFW] ' : '';
      out.push(`${e.protocol.padEnd(6)} ${bind} ${proc} ${sev} ${flag}${e.reason}`);
    }
  }

  if (report.dockerBypasses > 0) {
    out.push('');
    out.push(c.yellow('Tip: Run `portwhy --ufw-fix` to print the ready-to-apply `/etc/ufw/after.rules` DOCKER-USER block.'));
  }
  out.push(c.dim('Interactive topology: https://serversareup.com/tools/docker-ufw-port-auditor'));
  return out.join('\n');
}

export const MCP_TOOLS = [
  {
    name: 'audit_live_ports',
    description: 'Inspect listening TCP/UDP sockets on the current Linux/macOS/Windows host and flag Docker-bypasses-UFW exposures.',
    inputSchema: {
      type: 'object',
      properties: { port: { type: 'number', description: 'Optional single port to filter on.' } },
    },
  },
  {
    name: 'analyze_socket_dump',
    description: 'Analyze pasted `ss -tulpn`, `netstat -ano`, `lsof`, `docker ps`, or `ufw status` output for exposed services and Docker UFW bypasses.',
    inputSchema: {
      type: 'object',
      properties: {
        socketDump: { type: 'string', description: 'Output from ss/netstat/lsof/docker ps/ufw status.' },
        port: { type: 'number', description: 'Optional port filter.' },
      },
      required: ['socketDump'],
    },
  },
  {
    name: 'generate_ufw_docker_lockdown',
    description: 'Return the `/etc/ufw/after.rules` `DOCKER-USER` iptables lockdown snippet blocking published container bypasses.',
    inputSchema: { type: 'object', properties: {} },
  },
];

export function handleMcpMessage(req) {
  if (!req || typeof req !== 'object' || Array.isArray(req)) {
    return { jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Invalid Request' } };
  }
  const hasId = req.id !== undefined && req.id !== null;
  const method = req.method;

  if (typeof method === 'string' && method.startsWith('notifications/')) return null;
  if (method === 'initialized') return null;
  if (method === 'ping') return hasId ? { jsonrpc: '2.0', id: req.id, result: {} } : null;

  if (method === 'initialize') {
    return {
      jsonrpc: '2.0',
      id: req.id ?? null,
      result: {
        protocolVersion: req.params?.protocolVersion || '2025-03-26',
        serverInfo: { name: 'portwhy', version: VERSION },
        capabilities: { tools: {} },
      },
    };
  }
  if (method === 'tools/list') {
    return { jsonrpc: '2.0', id: req.id ?? null, result: { tools: MCP_TOOLS } };
  }
  if (method === 'tools/call') {
    const name = req.params?.name;
    const args = req.params?.arguments && typeof req.params.arguments === 'object' ? req.params.arguments : {};
    if (name === 'audit_live_ports') {
      const report = auditSocketsText(collectLiveSocketInputs(), { filterPort: args.port });
      return { jsonrpc: '2.0', id: req.id ?? null, result: { content: [{ type: 'text', text: JSON.stringify(report, null, 2) }] } };
    }
    if (name === 'analyze_socket_dump') {
      if (typeof args.socketDump !== 'string') {
        return { jsonrpc: '2.0', id: req.id ?? null, result: { content: [{ type: 'text', text: 'Error: `socketDump` string is required' }], isError: true } };
      }
      const report = auditSocketsText(args.socketDump, { filterPort: args.port });
      return { jsonrpc: '2.0', id: req.id ?? null, result: { content: [{ type: 'text', text: JSON.stringify(report, null, 2) }] } };
    }
    if (name === 'generate_ufw_docker_lockdown') {
      const snippet = auditSocketsText('').dockerUserLockdownSnippet;
      return { jsonrpc: '2.0', id: req.id ?? null, result: { content: [{ type: 'text', text: snippet }] } };
    }
    return {
      jsonrpc: '2.0',
      id: req.id ?? null,
      result: { content: [{ type: 'text', text: `Unknown tool: ${String(name)}` }], isError: true },
    };
  }
  if (!hasId) return null;
  return { jsonrpc: '2.0', id: req.id, error: { code: -32601, message: `Method not found: ${String(method)}` } };
}

export function startMcpServer({ input = process.stdin, output = process.stdout } = {}) {
  const rl = readline.createInterface({ input, crlfDelay: Infinity });
  rl.on('line', (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    if (Buffer.byteLength(trimmed, 'utf8') > MAX_LINE_BYTES) {
      output.write(`${JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32600, message: 'JSON-RPC frame exceeds 2 MB limit' } })}\n`);
      return;
    }
    let req;
    try {
      req = JSON.parse(trimmed);
    } catch {
      output.write(`${JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } })}\n`);
      return;
    }
    const res = handleMcpMessage(req);
    if (res) output.write(`${JSON.stringify(res)}\n`);
  });
  return rl;
}
