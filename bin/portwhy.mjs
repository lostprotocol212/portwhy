#!/usr/bin/env node
import {
  VERSION,
  auditSocketsText,
  collectLiveSocketInputs,
  formatTerminalTable,
  readBoundedInput,
  startMcpServer,
} from '../src/index.mjs';

const args = process.argv.slice(2);

function printHelp() {
  console.log(`portwhy v${VERSION} — Cross-OS socket tracer & Docker-bypasses-UFW auditor

Usage:
  portwhy [options]              Audit live listening sockets on this machine
  portwhy <dump-file> [options]  Audit saved ss/netstat/lsof/docker ps output
  ss -tulpn | portwhy            Audit piped socket dump
  portwhy --mcp                  Start zero-dependency stdio MCP server

Options:
  --port <number>        Filter findings to a single port (e.g. --port 5432)
  --json                 Emit full structured JSON report
  --topology-json        Emit Network Designer JSON topology
  --share                Emit Markdown table summary
  --ufw-fix              Print /etc/ufw/after.rules DOCKER-USER lockdown block
  --version, -v          Print version
  --help, -h             Show this help`);
}

function readOption(flag) {
  const idx = args.indexOf(flag);
  if (idx !== -1 && args[idx + 1] && !args[idx + 1].startsWith('-')) return args[idx + 1];
  return undefined;
}

if (args.includes('--version') || args.includes('-v')) {
  console.log(VERSION);
  process.exit(0);
}

if (args.includes('--help') || args.includes('-h')) {
  printHelp();
  process.exit(0);
}

if (args.includes('--mcp')) {
  startMcpServer();
} else if (args.includes('--ufw-fix')) {
  console.log(auditSocketsText('').dockerUserLockdownSnippet);
} else {
  const portOpt = readOption('--port');
  const skip = new Set();
  if (portOpt) {
    const idx = args.indexOf('--port');
    skip.add(idx);
    skip.add(idx + 1);
  }
  const file = args.find((a, idx) => !skip.has(idx) && !a.startsWith('-'));

  let raw = '';
  if (file) {
    raw = readBoundedInput(file);
  } else if (!process.stdin.isTTY) {
    const piped = readBoundedInput(undefined);
    raw = piped.trim() ? piped : collectLiveSocketInputs();
  } else {
    raw = collectLiveSocketInputs();
  }

  const report = auditSocketsText(raw, { filterPort: portOpt ? Number(portOpt) : undefined });

  if (args.includes('--topology-json')) {
    console.log(report.networkDesignerTopologyJson);
  } else if (args.includes('--json')) {
    console.log(JSON.stringify(report, null, 2));
  } else if (args.includes('--share') || args.includes('--markdown')) {
    console.log(report.shareMarkdown);
  } else {
    console.log(formatTerminalTable(report));
  }
}
