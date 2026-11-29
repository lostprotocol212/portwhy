import { SENSITIVE_PORTS } from './parser.mjs';
import { getDockerUserFix } from './remediation.mjs';

export function auditComposeYaml(yamlText, filePath = 'docker-compose.yml') {
  const lines = String(yamlText ?? '').split(/\r?\n/);
  const entries = [];
  let inServices = false;
  let currentService = 'service';
  let inPorts = false;
  let portsIndent = -1;

  for (let i = 0; i < lines.length; i += 1) {
    const rawLine = lines[i];
    const lineNo = i + 1;
    const stripped = rawLine.replace(/#.*$/, '');
    if (!stripped.trim()) continue;
    const indent = rawLine.search(/\S/);

    if (/^services:\s*$/.test(stripped.trim())) {
      inServices = true;
      inPorts = false;
      continue;
    }
    if (inServices && indent === 0 && /^[a-zA-Z0-9_-]+:/.test(stripped.trim())) {
      inServices = false;
      inPorts = false;
      continue;
    }
    if (/^\s+ports:\s*$/.test(stripped)) {
      inPorts = true;
      portsIndent = indent;
      continue;
    }
    if (inPorts && indent <= portsIndent && !stripped.trim().startsWith('-')) {
      inPorts = false;
    }
    if (inServices && indent <= 4) {
      const svcMatch = stripped.match(/^\s{2,4}([a-zA-Z0-9._-]+):\s*$/);
      if (svcMatch && !['image', 'build', 'ports', 'volumes', 'environment', 'env_file', 'depends_on', 'restart', 'networks', 'command', 'labels'].includes(svcMatch[1])) {
        currentService = svcMatch[1];
        inPorts = false;
        continue;
      }
    }
    if (inPorts && stripped.trim().startsWith('-')) {
      const mapping = stripped.trim().slice(1).trim().replace(/^['"]|['"]$/g, '');
      const protoMatch = mapping.match(/\/(tcp|udp)$/i);
      const protocol = protoMatch ? protoMatch[1].toLowerCase() : 'tcp';
      const withoutProto = mapping.replace(/\/(tcp|udp)$/i, '');
      const parts = withoutProto.split(':');
      if (parts.length < 2) continue;

      let bindAddress = '0.0.0.0';
      let hostPortStr = '';
      if (parts.length === 2) {
        hostPortStr = parts[0];
      } else {
        bindAddress = parts.slice(0, parts.length - 2).join(':');
        hostPortStr = parts[parts.length - 2];
      }
      const cleanedPort = hostPortStr.replace(/.*:-/, '').replace(/[^\d]/g, '');
      const port = Number.parseInt(cleanedPort, 10);
      if (!Number.isInteger(port) || port < 1 || port > 65535) continue;

      const publiclyBound = bindAddress === '0.0.0.0' || bindAddress === '::' || bindAddress === '[::]' || bindAddress === '';
      const sensitiveNote = SENSITIVE_PORTS[port];
      const dockerBypass = publiclyBound && ![80, 443].includes(port);
      const severity = !publiclyBound
        ? 'info'
        : sensitiveNote
          ? 'critical'
          : dockerBypass
            ? 'medium'
            : 'info';
      const ruleId = !publiclyBound
        ? 'PW-OK'
        : sensitiveNote
          ? 'PW-DKR-002'
          : dockerBypass
            ? 'PW-DKR-003'
            : 'PW-NET-002';
      const reason = !publiclyBound
        ? 'Bound cleanly to ' + bindAddress + ':' + port
        : (sensitiveNote ? sensitiveNote + ': ' : '') + 'Compose service "' + currentService + '" publishes host ' + (bindAddress || '0.0.0.0') + ':' + port + ' globally, bypassing UFW.';
      const remediation = !publiclyBound
        ? 'Keep loopback or WireGuard bind address.'
        : 'Change port mapping to "127.0.0.1:' + port + ':' + parts[parts.length - 1] + '"';

      entries.push({
        ruleId,
        file: filePath,
        line: lineNo,
        proto: protocol,
        protocol,
        bind: bindAddress || '0.0.0.0',
        bindAddress: bindAddress || '0.0.0.0',
        port,
        process: currentService,
        processOrContainer: currentService,
        publiclyBound,
        dockerBypass,
        dockerBypassRisk: dockerBypass,
        severity,
        reason,
        remediation,
      });
    }
  }

  const findings = entries.filter((e) => e.severity !== 'info');
  const dockerBypasses = entries.filter((e) => e.dockerBypass).length;
  const publicBindingCount = entries.filter((e) => e.publiclyBound).length;
  const penalty = entries.reduce(
    (s, e) => s + (e.severity === 'critical' ? 30 : e.severity === 'high' ? 18 : e.severity === 'medium' ? 10 : 0),
    0,
  );
  const riskScore = Math.max(0, 100 - penalty);

  return {
    file: filePath,
    count: findings.length,
    riskScore,
    ufwActiveDetected: true,
    dockerBypasses,
    dockerBypassCount: dockerBypasses,
    publicBindingCount,
    findings,
    entries,
    dockerUserLockdownSnippet: getDockerUserFix(),
    networkDesignerTopologyJson: JSON.stringify({ source: 'portwhy-compose', publicPorts: entries.filter((e) => e.publiclyBound) }, null, 2),
    shareMarkdown: [
      '### PortWhy Compose Port Audit (' + filePath + ' · Score ' + riskScore + '/100)',
      '| Line | Service | Bind | Severity | Remediation |',
      '| --- | --- | --- | --- | --- |',
      ...entries.map((e) => '| L' + e.line + ' | ' + e.process + ' | ' + e.bindAddress + ':' + e.port + ' | ' + e.severity.toUpperCase() + ' | ' + e.remediation + ' |'),
    ].join('\n'),
  };
}
