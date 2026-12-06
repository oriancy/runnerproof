import { MultiAuditResult, WorkflowAuditResult } from "./types";
import { auditWorkflowYaml } from "../rules/ghaRules";
import { RUNNERPROOF_VERSION, sha256Hex } from "../exporters/exporters";

export interface WorkflowInput {
  file: string;
  content: string;
}

export function auditWorkflows(inputs: WorkflowInput[]): MultiAuditResult {
  const files: WorkflowAuditResult[] = inputs.map((item) => auditWorkflowYaml(item.content, item.file));
  const findings = files.flatMap((f) => f.findings);
  const error = findings.filter((f) => f.severity === "error").length;
  const warning = findings.filter((f) => f.severity === "warning").length;
  const info = findings.filter((f) => f.severity === "info").length;
  const averageScore =
    files.length === 0 ? 100 : Math.round(files.reduce((sum, f) => sum + f.score, 0) / files.length);

  let grade: "A" | "B" | "C" | "D" | "F" = "A";
  if (averageScore < 40) grade = "F";
  else if (averageScore < 60) grade = "D";
  else if (averageScore < 75) grade = "C";
  else if (averageScore < 90) grade = "B";

  return {
    tool: "RunnerProof",
    version: RUNNERPROOF_VERSION,
    scannedAt: new Date().toISOString(),
    files,
    totals: {
      files: files.length,
      error,
      warning,
      info,
      total: findings.length,
      averageScore,
      grade,
    },
    findings,
  };
}

export async function auditWorkflowsSealed(inputs: WorkflowInput[]): Promise<MultiAuditResult> {
  const result = auditWorkflows(inputs);
  result.sha256 = await sha256Hex(JSON.stringify(result));
  return result;
}
