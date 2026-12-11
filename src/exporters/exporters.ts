import { Finding, MultiAuditResult } from "../engine/types";
import { RULE_CATALOG } from "../rules/catalog";

export const RUNNERPROOF_VERSION = "1.1.1";
export const RUNNERPROOF_INFO_URI = "https://runnerproof.oriancy.com/";

/**
 * Neutralize CSV formula injection (=, +, -, @, tab, CR) per OWASP guidance.
 */
export function escapeCsvCell(value: unknown): string {
  const raw = value === null || value === undefined ? "" : String(value);
  const safe = /^[=+\-@\t\r]/.test(raw) ? `'${raw}` : raw;
  if (/[",\r\n]/.test(safe)) {
    return `"${safe.replace(/"/g, '""')}"`;
  }
  return safe;
}

export function exportFindingsCsv(audit: MultiAuditResult): string {
  const headers = [
    "File",
    "Line",
    "RuleID",
    "Severity",
    "Pillar",
    "CWE",
    "ComplianceControls",
    "IOCRef",
    "Title",
    "Message",
    "Remediation",
  ];
  const rows: string[] = [headers.join(",")];
  for (const f of audit.findings) {
    rows.push(
      [
        f.file,
        f.line,
        f.ruleId,
        f.severity,
        f.pillar,
        f.cwe,
        f.compliance.join("; "),
        f.iocRef ?? "",
        f.title,
        f.message,
        f.remediation,
      ]
        .map(escapeCsvCell)
        .join(","),
    );
  }
  return rows.join("\n") + "\n";
}

export function exportSarif210(audit: MultiAuditResult): Record<string, unknown> {
  const levelMap: Record<Finding["severity"], "error" | "warning" | "note"> = {
    error: "error",
    warning: "warning",
    info: "note",
  };

  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "RunnerProof",
            version: RUNNERPROOF_VERSION,
            informationUri: RUNNERPROOF_INFO_URI,
            rules: RULE_CATALOG.map((r) => ({
              id: r.id,
              name: r.id,
              shortDescription: { text: r.title },
              fullDescription: { text: r.summary },
              help: {
                text: `${r.remediation} Controls: ${r.compliance.join(", ")} (${r.cwe}).`,
              },
              helpUri: `https://runnerproof.oriancy.com/rules.html#${r.id}`,
              defaultConfiguration: { level: levelMap[r.severity] },
              properties: {
                tags: ["security", "github-actions", "ci-cd", r.cwe, ...r.compliance],
                pillar: r.pillar,
                ...(r.iocRef ? { iocRef: r.iocRef } : {}),
              },
            })),
          },
        },
        results: audit.findings.map((f) => ({
          ruleId: f.ruleId,
          level: levelMap[f.severity],
          message: { text: f.message },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.file.replace(/^\/+/, "") },
                region: {
                  startLine: Math.max(1, f.line),
                  startColumn: Math.max(1, f.column),
                },
              },
            },
          ],
          properties: {
            cwe: f.cwe,
            compliance: f.compliance,
            remediation: f.remediation,
            ...(f.iocRef ? { iocRef: f.iocRef } : {}),
          },
        })),
      },
    ],
  };
}

export function exportAuditorMarkdown(audit: MultiAuditResult, sealSha256?: string): string {
  const lines: string[] = [];
  lines.push("# RunnerProof — GitHub Actions CI/CD Supply-Chain Audit Dossier");
  lines.push("");
  lines.push(`- **Generated (UTC)**: \`${audit.scannedAt}\``);
  lines.push(`- **Engine**: RunnerProof v${audit.version} (100% local, zero-telemetry, 32 rules \`GHA001–GHA032\`)`);
  lines.push(`- **Workflows Scanned**: ${audit.totals.files}`);
  lines.push(`- **Overall Score**: **${audit.totals.averageScore}/100 (Grade ${audit.totals.grade})**`);
  lines.push(
    `- **Findings**: ${audit.totals.error} error(s) · ${audit.totals.warning} warning(s) · ${audit.totals.info} info (${audit.totals.total} total)`,
  );
  if (sealSha256) {
    lines.push(`- **Integrity Seal (SHA-256)**: \`${sealSha256}\``);
  }
  lines.push("");

  lines.push("## 1. Compliance Control Coverage (EU CRA Art. 14 · SOC 2 CC8.1 · SLSA v1.0 · ISO 27001)");
  lines.push("");
  const frameworks = [
    "EU CRA Art. 14",
    "SOC 2 CC8.1",
    "SOC 2 CC6.8",
    "SLSA v1.0",
    "ISO 27001 A.8.25",
    "ISO 27001 A.8.32",
  ] as const;

  lines.push("| Control Framework | Findings Impacting Control | Status |");
  lines.push("|---|---:|---|");
  for (const fw of frameworks) {
    const count = audit.findings.filter((f) => f.compliance.includes(fw)).length;
    const status = count === 0 ? "PASS (0 gaps)" : `ACTION REQUIRED (${count})`;
    lines.push(`| ${fw} | ${count} | ${status} |`);
  }
  lines.push("");

  lines.push("## 2. Workflow Summary & Blast Radius");
  lines.push("");
  lines.push("| Workflow | Score | Grade | Errors | Warnings | Unpinned Actions | IOCs |");
  lines.push("|---|---:|---|---:|---:|---:|---:|");
  for (const wf of audit.files) {
    lines.push(
      `| \`${wf.file}\` | ${wf.score}/100 | ${wf.grade} | ${wf.counts.error} | ${wf.counts.warning} | ${wf.blastRadius.unpinnedActions.length} | ${wf.blastRadius.compromisedIocs.length} |`,
    );
  }
  lines.push("");

  lines.push("## 3. Detailed Findings");
  lines.push("");
  if (audit.findings.length === 0) {
    lines.push("No security or compliance gaps detected across scanned GitHub Actions workflows.");
  } else {
    lines.push("| File:Line | Rule | Severity | CWE | Controls | Summary |");
    lines.push("|---|---|---|---|---|---|");
    for (const f of audit.findings) {
      const msg = f.message.replace(/\|/g, "\\|").replace(/\n/g, " ");
      lines.push(
        `| \`${f.file}:${f.line}\` | \`${f.ruleId}\` | ${f.severity.toUpperCase()} | ${f.cwe} | ${f.compliance.join(", ")} | ${msg} |`,
      );
    }
  }
  lines.push("");
  lines.push("---");
  lines.push(
    "_Produced locally by RunnerProof (an Oriancy product · https://runnerproof.oriancy.com/). Zero workflow YAML left your machine._",
  );
  lines.push("");
  return lines.join("\n");
}

export async function sha256Hex(input: string): Promise<string> {
  // Works seamlessly in both Node.js >=20 (globalThis.crypto.subtle) and modern browsers (WebCrypto)
  const encoder = new TextEncoder();
  const bytes = encoder.encode(input);
  const digest = await globalThis.crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export async function buildManifestSha256(entries: Record<string, string>): Promise<string> {
  const lines: string[] = [];
  for (const filename of Object.keys(entries).sort()) {
    const hash = await sha256Hex(entries[filename]);
    lines.push(`${hash}  ${filename}`);
  }
  return lines.join("\n") + "\n";
}
