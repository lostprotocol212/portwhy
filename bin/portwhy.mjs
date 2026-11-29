#!/usr/bin/env node
import {
  VERSION,
  auditComposeYaml,
  auditSocketsText,
  collectLiveSocketInputs,
  formatTerminalTable,
  generateCompletion,
  getDockerUserFix,
  getNftablesFix,
  readBoundedInput,
  shouldUseColor,
  startMcpServer,
  toSarif,
} from '../src/index.mjs';

const args = process.argv.slice(2);
const SEV_RANK = { critical: 3, high: 2, medium: 1, none: 0 };

function readOption(flag) {
  const idx = args.indexOf(flag);
  if (idx !== -1 && args[idx + 1] && !args[idx + 1].startsWith('-')) return args[idx + 1];
  return undefined;
}

function shouldFail(findings, threshold = 'none') {
  const min = SEV_RANK[String(threshold).toLowerCase()] ?? 0;
  if (min === 0) return false;
  return findings.some((f) => (SEV_RANK[f.severity] ?? 0) >= min);
}

function printHelp() {
  console.log(`portwhy v${VERSION} — Cross-OS socket tracer, Docker-bypasses-UFW & Compose port auditor

Usage:
  portwhy [options]                 Audit live listening sockets on this machine
  portwhy <dump-file> [options]     Audit saved ss/netstat/lsof/docker ps dump
  portwhy compose <compose.yml>     Audit docker-compose.yml host port bindings statically
  portwhy completion <shell>        Print bash, zsh, fish, or pwsh completion script
  ss -tulpn | portwhy               Audit piped socket dump
  portwhy --mcp                     Start zero-dependency stdio MCP server

Options:
  --port <number>        Filter findings to a single port
  --fail-on <level>      Exit 1 on critical | high | medium (default: none)
  --json                 Emit full structured JSON report
  --sarif                Emit SARIF 2.1.0 for GitHub Code Scanning
  --topology-json        Emit Network Designer JSON topology
  --share                Emit Markdown table summary
  --ufw-fix              Print /etc/ufw/after.rules DOCKER-USER lockdown rules
  --nft-fix              Print nftables bridge-forward lockdown rules
  --no-color             Disable ANSI color (also honors NO_COLOR)
  --quiet, -q            Suppress terminal output when clean
  --version, -v          Print version
  --help, -h             Show this help`);
}

if (args.includes('--version') || args.includes('-v')) { console.log(VERSION); process.exit(0); }
if (args.includes('--help') || args.includes('-h')) { printHelp(); process.exit(0); }

if (args.includes('--mcp')) {
  startMcpServer({ version: VERSION });
} else if (args.includes('--ufw-fix')) {
  console.log(getDockerUserFix());
} else if (args.includes('--nft-fix')) {
  console.log(getNftablesFix());
} else {
  const skip = new Set();
  for (const flag of ['--port', '--fail-on']) {
    const val = readOption(flag);
    if (val) { skip.add(args.indexOf(flag)); skip.add(args.indexOf(flag) + 1); }
  }
  const positionals = args.filter((a, i) => !skip.has(i) && !a.startsWith('-'));
  const sub = positionals[0];

  if (sub === 'completion') {
    if (!positionals[1]) { console.error('Usage: portwhy completion <bash|zsh|fish|pwsh>'); process.exit(2); }
    try { process.stdout.write(generateCompletion(positionals[1])); }
    catch (err) { console.error(err.message); process.exit(2); }
    process.exit(0);
  }

  let report;
  if (sub === 'compose') {
    const composeFile = positionals[1] || 'docker-compose.yml';
    report = auditComposeYaml(readBoundedInput(composeFile), composeFile);
  } else {
    let raw = '';
    if (sub) raw = readBoundedInput(sub);
    else if (!process.stdin.isTTY) {
      const piped = readBoundedInput(undefined);
      raw = piped.trim() ? piped : collectLiveSocketInputs();
    } else {
      raw = collectLiveSocketInputs();
    }
    const portOpt = readOption('--port');
    report = auditSocketsText(raw, { filterPort: portOpt ? Number(portOpt) : undefined, filePath: sub || 'live-host' });
  }

  const noColor = args.includes('--no-color');
  const quiet = args.includes('--quiet') || args.includes('-q');

  if (args.includes('--sarif')) console.log(JSON.stringify(toSarif(report, { version: VERSION }), null, 2));
  else if (args.includes('--topology-json')) console.log(report.networkDesignerTopologyJson);
  else if (args.includes('--json')) console.log(JSON.stringify(report, null, 2));
  else if (args.includes('--share') || args.includes('--markdown')) console.log(report.shareMarkdown);
  else if (!quiet || report.findings.length > 0) console.log(formatTerminalTable(report, { color: shouldUseColor({ noColor }), version: VERSION }));

  if (shouldFail(report.findings, readOption('--fail-on') || 'none')) {
    process.exitCode = 1;
  }
}
