export declare const VERSION: string;
export declare const SENSITIVE_PORTS: Record<number, string>;

export interface PortEntry {
  ruleId: string;
  file: string;
  line: number;
  proto: string;
  protocol: string;
  bind: string;
  bindAddress: string;
  port: number;
  process: string;
  processOrContainer: string;
  publiclyBound: boolean;
  dockerBypass: boolean;
  dockerBypassRisk: boolean;
  severity: 'critical' | 'high' | 'medium' | 'info';
  reason: string;
  remediation: string;
}

export interface PortWhyReport {
  file: string;
  count: number;
  riskScore: number;
  ufwActiveDetected: boolean;
  dockerBypasses: number;
  dockerBypassCount: number;
  publicBindingCount: number;
  findings: PortEntry[];
  entries: PortEntry[];
  dockerUserLockdownSnippet: string;
  networkDesignerTopologyJson: string;
  shareMarkdown: string;
}

export declare function collectLiveSocketInputs(platform?: string): string;
export declare function auditSocketsText(rawInput: string, opts?: { filterPort?: number; filePath?: string }): PortWhyReport;
export declare function auditComposeYaml(yamlText: string, filePath?: string): PortWhyReport;
export declare function getDockerUserFix(): string;
export declare function getNftablesFix(): string;
export declare function toSarif(report: PortWhyReport, opts?: { version?: string }): Record<string, unknown>;
export declare function formatTerminalTable(report: PortWhyReport, opts?: { color?: boolean; version?: string }): string;
export declare function handleMcpMessage(req: unknown, opts?: { version?: string }): Record<string, unknown> | null;
export declare function startMcpServer(opts?: { input?: NodeJS.ReadableStream; output?: NodeJS.WritableStream; version?: string }): unknown;
export declare function generateCompletion(shell: 'bash' | 'zsh' | 'fish' | 'pwsh'): string;
