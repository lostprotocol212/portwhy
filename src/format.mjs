import { createStyler, shouldUseColor } from './ansi.mjs';

export function formatTerminalTable(report, { color, version = '1.2.0' } = {}) {
  const c = createStyler(color ?? shouldUseColor());
  const sc = report.riskScore >= 85 ? c.green : report.riskScore >= 50 ? c.yellow : c.red;
  const out = [
    c.bold('portwhy v' + version) + ' — ' + c.cyan('Socket -> Container -> UFW Exposure Auditor'),
    'Security Score : ' + sc(report.riskScore + '/100') + ' | Listeners: ' + report.entries.length + ' | Public: ' + report.publicBindingCount + ' | Docker UFW Bypasses: ' + report.dockerBypasses,
    '',
  ];

  if (!report.entries.length) {
    out.push(c.green('[INFO] No listening TCP/UDP sockets or published ports found.'));
  } else {
    out.push('PROTO'.padEnd(6) + ' ' + 'BIND'.padEnd(22) + ' ' + 'PROCESS/SERVICE'.padEnd(20) + ' ' + 'SEV'.padEnd(10) + ' RULE & STATUS');
    out.push('-'.repeat(92));
    for (const e of report.entries) {
      const sevText = e.severity.toUpperCase().padEnd(10);
      const sev = e.severity === 'critical' ? c.red(sevText) : (e.severity === 'high' || e.severity === 'medium') ? c.yellow(sevText) : c.green(sevText);
      const bind = (e.bindAddress + ':' + e.port).slice(0, 21).padEnd(22);
      const proc = e.process.slice(0, 19).padEnd(20);
      const flag = e.dockerBypass ? '[DOCKER BYPASSES UFW] ' : '';
      out.push(e.protocol.padEnd(6) + ' ' + bind + ' ' + proc + ' ' + sev + ' ' + e.ruleId + ' ' + flag + e.reason);
    }
  }

  if (report.dockerBypasses > 0) {
    out.push('');
    out.push(c.yellow('Tip: Run `portwhy --ufw-fix` or `portwhy --nft-fix` for copy-paste DOCKER-USER / nftables lockdown rules.'));
  }
  out.push(c.dim('Interactive topology: ' + 'https://serversareup.com/tools/docker-ufw-port-auditor'));
  return out.join('\n');
}
