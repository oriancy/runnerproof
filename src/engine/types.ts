export type Severity = "error" | "warning" | "info";

export type RulePillar =
  | "supply-chain-pinning"
  | "ioc-2025-2026"
  | "pwn-request-injection"
  | "permissions-blast-radius"
  | "secrets-oidc-runners"
  | "governance-compliance";

export type ComplianceFramework =
  | "EU CRA Art. 14"
  | "SOC 2 CC8.1"
  | "SOC 2 CC6.8"
  | "SLSA v1.0"
  | "ISO 27001 A.8.25"
  | "ISO 27001 A.8.32";

export interface RuleDefinition {
  id: string;
  title: string;
  severity: Severity;
  pillar: RulePillar;
  cwe: string;
  compliance: ComplianceFramework[];
  summary: string;
  remediation: string;
  iocRef?: string;
}

export interface Finding {
  ruleId: string;
  title: string;
  severity: Severity;
  pillar: RulePillar;
  cwe: string;
  compliance: ComplianceFramework[];
  file: string;
  line: number;
  column: number;
  message: string;
  snippet: string;
  remediation: string;
  iocRef?: string;
}

export interface BlastRadiusMatrix {
  triggers: string[];
  hasUntrustedTrigger: boolean;
  topLevelPermissions: string;
  unpinnedActions: string[];
  compromisedIocs: string[];
  referencedSecrets: string[];
  usesSelfHosted: boolean;
  jobCount: number;
}

export interface WorkflowAuditResult {
  file: string;
  workflowName: string;
  score: number;
  grade: "A" | "B" | "C" | "D" | "F";
  findings: Finding[];
  counts: {
    error: number;
    warning: number;
    info: number;
    total: number;
  };
  blastRadius: BlastRadiusMatrix;
  parseError?: string;
}

export interface MultiAuditResult {
  tool: "RunnerProof";
  version: string;
  scannedAt: string;
  files: WorkflowAuditResult[];
  totals: {
    files: number;
    error: number;
    warning: number;
    info: number;
    total: number;
    averageScore: number;
    grade: "A" | "B" | "C" | "D" | "F";
  };
  findings: Finding[];
  sha256?: string;
}

export interface PatchChange {
  ruleId: string;
  line: number;
  description: string;
  before: string;
  after: string;
}

export interface PatchResult {
  file: string;
  changed: boolean;
  original: string;
  patched: string;
  unifiedDiff: string;
  changes: PatchChange[];
  unresolvedActions: string[];
}
