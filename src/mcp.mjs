import readline from 'node:readline';
import { collectLiveSocketInputs, MAX_LINE_BYTES } from './collector.mjs';
import { auditComposeYaml } from './compose-audit.mjs';
import { auditSocketsText } from './parser.mjs';
import { getDockerUserFix, getNftablesFix } from './remediation.mjs';

export const MCP_TOOLS = [
  {
    name: 'audit_live_ports',
    description: 'Inspect listening TCP/UDP sockets on the current Linux/macOS/Windows host and flag Docker-bypasses-UFW exposures.',
    inputSchema: { type: 'object', properties: { port: { type: 'number', description: 'Optional single port to filter on.' } } },
  },
  {
    name: 'analyze_socket_dump',
    description: 'Analyze pasted ss, netstat, lsof, docker ps, or ufw status output for exposed services and Docker UFW bypasses.',
    inputSchema: {
      type: 'object',
      properties: { socketDump: { type: 'string' }, port: { type: 'number' } },
      required: ['socketDump'],
    },
  },
  {
    name: 'audit_compose_file',
    description: 'Statically audit docker-compose.yml YAML text for exposed host port bindings (e.g. "5432:5432") that bypass UFW.',
    inputSchema: {
      type: 'object',
      properties: { composeYaml: { type: 'string' }, filePath: { type: 'string' } },
      required: ['composeYaml'],
    },
  },
  {
    name: 'generate_ufw_docker_lockdown',
    description: 'Return copy-paste DOCKER-USER iptables or nftables lockdown rules.',
    inputSchema: {
      type: 'object',
      properties: { firewall: { type: 'string', enum: ['ufw', 'nftables'] } },
    },
  },
];

export function handleMcpMessage(req, { version = '1.2.0' } = {}) {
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
      result: { protocolVersion: req.params?.protocolVersion || '2025-03-26', serverInfo: { name: 'portwhy', version }, capabilities: { tools: {} } },
    };
  }
  if (method === 'tools/list') return { jsonrpc: '2.0', id: req.id ?? null, result: { tools: MCP_TOOLS } };
  if (method === 'tools/call') {
    const name = req.params?.name;
    const args = req.params?.arguments && typeof req.params.arguments === 'object' ? req.params.arguments : {};
    if (name === 'audit_live_ports') {
      return { jsonrpc: '2.0', id: req.id ?? null, result: { content: [{ type: 'text', text: JSON.stringify(auditSocketsText(collectLiveSocketInputs(), { filterPort: args.port }), null, 2) }] } };
    }
    if (name === 'analyze_socket_dump') {
      if (typeof args.socketDump !== 'string') return { jsonrpc: '2.0', id: req.id ?? null, result: { content: [{ type: 'text', text: 'Error: socketDump string required' }], isError: true } };
      return { jsonrpc: '2.0', id: req.id ?? null, result: { content: [{ type: 'text', text: JSON.stringify(auditSocketsText(args.socketDump, { filterPort: args.port }), null, 2) }] } };
    }
    if (name === 'audit_compose_file') {
      if (typeof args.composeYaml !== 'string') return { jsonrpc: '2.0', id: req.id ?? null, result: { content: [{ type: 'text', text: 'Error: composeYaml string required' }], isError: true } };
      return { jsonrpc: '2.0', id: req.id ?? null, result: { content: [{ type: 'text', text: JSON.stringify(auditComposeYaml(args.composeYaml, args.filePath || 'docker-compose.yml'), null, 2) }] } };
    }
    if (name === 'generate_ufw_docker_lockdown') {
      const text = args.firewall === 'nftables' ? getNftablesFix() : getDockerUserFix();
      return { jsonrpc: '2.0', id: req.id ?? null, result: { content: [{ type: 'text', text }] } };
    }
    return { jsonrpc: '2.0', id: req.id ?? null, result: { content: [{ type: 'text', text: 'Unknown tool: ' + String(name) }], isError: true } };
  }
  if (!hasId) return null;
  return { jsonrpc: '2.0', id: req.id, error: { code: -32601, message: 'Method not found: ' + String(method) } };
}

export function startMcpServer({ input = process.stdin, output = process.stdout, version = '1.2.0' } = {}) {
  const rl = readline.createInterface({ input, crlfDelay: Infinity });
  rl.on('line', (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    if (Buffer.byteLength(trimmed, 'utf8') > MAX_LINE_BYTES) {
      output.write(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32600, message: 'JSON-RPC frame exceeds 2 MB limit' } }) + '\n');
      return;
    }
    let req;
    try { req = JSON.parse(trimmed); } catch {
      output.write(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }) + '\n');
      return;
    }
    const res = handleMcpMessage(req, { version });
    if (res) output.write(JSON.stringify(res) + '\n');
  });
  return rl;
}
