const SEV_MAP = {
  critical: { level: 'error', score: '9.2' },
  high: { level: 'error', score: '7.5' },
  medium: { level: 'warning', score: '5.0' },
  info: { level: 'note', score: '1.0' },
};

export function toSarif(report, { version = '1.2.0' } = {}) {
  const rulesMap = new Map();
  const findings = Array.isArray(report?.findings) ? report.findings : [];

  for (const f of findings) {
    const id = f.ruleId || 'PW-NET';
    if (!rulesMap.has(id)) {
      const meta = SEV_MAP[f.severity] || SEV_MAP.medium;
      rulesMap.set(id, {
        id,
        name: id,
        shortDescription: { text: f.reason },
        fullDescription: { text: f.reason + ' Remediation: ' + f.remediation },
        properties: { 'security-severity': meta.score },
      });
    }
  }

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'portwhy',
            version,
            informationUri: 'https://github.com/lostprotocol212/portwhy',
            rules: [...rulesMap.values()],
          },
        },
        results: findings.map((f) => {
          const meta = SEV_MAP[f.severity] || SEV_MAP.medium;
          return {
            ruleId: f.ruleId || 'PW-NET',
            level: meta.level,
            message: { text: '[' + f.process + ' ' + f.bindAddress + ':' + f.port + '] ' + f.reason + ' Fix: ' + f.remediation },
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: String(f.file || report.file || 'docker-compose.yml').replace(/\\/g, '/') },
                  region: { startLine: Math.max(1, Number(f.line) || 1) },
                },
              },
            ],
          };
        }),
      },
    ],
  };
}
