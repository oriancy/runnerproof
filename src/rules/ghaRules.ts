import YAML, { isMap, isPair, isScalar, isSeq, LineCounter, Node, Pair } from "yaml";
import { BlastRadiusMatrix, Finding, WorkflowAuditResult } from "../engine/types";
import { KNOWN_COMPROMISED_SHAS, RULE_MAP } from "./catalog";

const FULL_SHA_RE = /^[0-9a-f]{40}$/i;
const SHORT_HEX_RE = /^[0-9a-f]{7,39}$/i;

const UNTRUSTED_EXPR_RE =
  /\$\{\{\s*github\.event\.(?:issue\.(?:title|body)|pull_request\.(?:title|body|head\.ref|head\.label|head\.repo\.default_branch)|comment\.body|review\.body|review_comment\.body|discussion\.(?:title|body)|pages\[\d+\]\.page_name|commits\[[^\]]+\]\.(?:message|author\.(?:name|email))|head_commit\.(?:message|author\.(?:name|email))|workflow_run\.(?:head_branch|head_commit\.message))\b[^}]*\}\}|\$\{\{\s*github\.head_ref\s*\}\}/gi;

const GHOSTACTION_EXFIL_RE =
  /(?:curl|wget|nc|ncat|http)\b[^\n]*(?:\$\{\{\s*secrets\.|\$\{?[A-Z0-9_]*(?:TOKEN|SECRET|KEY|PASSWORD)[A-Z0-9_]*\}?|\bprintenv\b|\benv\b|base64\s*\|\s*base64)|\b(?:printenv|env)\b[^\n]*\|\s*base64[^\n]*\|\s*(?:curl|wget|base64)/i;

const SHAI_HULUD_RE =
  /shai-?hulud|actions-runner\/.*config\.sh\s+--unattended|\bconfig\.sh\b[^\n]*--token|\bsvc\.sh\s+install\b|webhook\.site|oastify\.com|interact\.sh|pipedream\.net|requestbin\.net|burpcollaborator\.net/i;

const REMOTE_PIPE_SHELL_RE =
  /(?:curl|wget)\b[^\n|]+\|\s*(?:sudo\s+)?(?:ba|z|da|a)?sh\b|iex\s*\(\s*(?:irm|iwr|invoke-restmethod|invoke-webrequest)\b/i;

const UNPINNED_PKG_RE =
  /\b(?:npx\s+(?:--yes\s+|-y\s+)?(?:@[a-z0-9._-]+\/)?[a-z0-9._-]+(?:\s|$)|npm\s+i(?:nstall)?\s+-g\s+(?:@[a-z0-9._-]+\/)?[a-z0-9._-]+(?:\s|$)|pip3?\s+install\s+(?!--requirement\b|-r\b|-e\b|\.)[a-z0-9._-]+(?:\s|$)|go\s+install\s+\S+@latest\b)/i;

const STATIC_CLOUD_KEY_RE =
  /\b(?:AWS_ACCESS_KEY_ID|AWS_SECRET_ACCESS_KEY|GCP_SA_KEY|GOOGLE_CREDENTIALS|AZURE_CREDENTIALS)\b/;

const DEPLOY_JOB_RE = /\b(?:deploy|release|publish|prod|production)\b/i;
const RELEASE_CMD_RE = /\b(?:npm\s+publish|docker\s+push|gh\s+release\s+create|twine\s+upload|cargo\s+publish|wrangler\s+deploy)\b/i;

const TRUSTED_ACTION_OWNERS = new Set(["actions", "github"]);
const HIGH_RISK_WRITE_SCOPES = new Set([
  "contents",
  "packages",
  "actions",
  "deployments",
  "security-events",
  "id-token",
]);

function getLineCol(
  node: Node | Pair | null | undefined,
  lineCounter: LineCounter,
  fallbackLine = 1,
): { line: number; column: number } {
  if (!node) return { line: fallbackLine, column: 1 };
  const range =
    isPair(node)
      ? (node.key as Node | null)?.range ?? (node.value as Node | null)?.range
      : (node as Node).range;
  if (range && typeof range[0] === "number") {
    const pos = lineCounter.linePos(range[0]);
    return { line: pos.line, column: pos.col };
  }
  return { line: fallbackLine, column: 1 };
}

function getLineSnippet(lines: string[], lineNumber: number): string {
  const idx = Math.max(0, Math.min(lines.length - 1, lineNumber - 1));
  return (lines[idx] ?? "").trim().slice(0, 160);
}

function findMapPair(mapNode: unknown, keyName: string): Pair | undefined {
  if (!isMap(mapNode)) return undefined;
  for (const item of mapNode.items) {
    if (isScalar(item.key) && String(item.key.value) === keyName) {
      return item;
    }
  }
  return undefined;
}

function nodeToJS(node: unknown): unknown {
  if (!node) return undefined;
  if (isScalar(node)) return node.value;
  if (isSeq(node)) return node.items.map((x) => nodeToJS(x));
  if (isMap(node)) {
    const obj: Record<string, unknown> = {};
    for (const item of node.items) {
      if (isScalar(item.key)) {
        obj[String(item.key.value)] = nodeToJS(item.value);
      }
    }
    return obj;
  }
  return undefined;
}

function extractTriggers(onNode: unknown): string[] {
  if (!onNode) return [];
  if (isScalar(onNode)) return [String(onNode.value)];
  if (isSeq(onNode)) return onNode.items.filter(isScalar).map((s) => String(s.value));
  if (isMap(onNode)) {
    const out: string[] = [];
    for (const p of onNode.items) {
      if (isScalar(p.key)) out.push(String(p.key.value));
    }
    return out;
  }
  return [];
}

function extractSecretsReferenced(content: string): string[] {
  const found = new Set<string>();
  const re = /\bsecrets\.([A-Za-z_][A-Za-z0-9_]*)\b/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(content)) !== null) {
    found.add(m[1]);
  }
  return Array.from(found).sort();
}

function hasWritePermissions(permNode: unknown): {
  isWriteAll: boolean;
  writeScopes: string[];
  hasIdTokenWrite: boolean;
} {
  if (!permNode) return { isWriteAll: false, writeScopes: [], hasIdTokenWrite: false };
  if (isScalar(permNode)) {
    const val = String(permNode.value).trim();
    if (val === "write-all") {
      return { isWriteAll: true, writeScopes: ["write-all"], hasIdTokenWrite: true };
    }
    return { isWriteAll: false, writeScopes: [], hasIdTokenWrite: false };
  }
  if (isMap(permNode)) {
    const writeScopes: string[] = [];
    let hasIdTokenWrite = false;
    for (const item of permNode.items) {
      if (isScalar(item.key) && isScalar(item.value)) {
        const k = String(item.key.value);
        const v = String(item.value.value).trim();
        if (v === "write") {
          writeScopes.push(k);
          if (k === "id-token") hasIdTokenWrite = true;
        }
      }
    }
    return { isWriteAll: false, writeScopes, hasIdTokenWrite };
  }
  return { isWriteAll: false, writeScopes: [], hasIdTokenWrite: false };
}

function isVulnerableTjActionsVersion(ref: string): boolean {
  const lower = ref.toLowerCase();
  if (KNOWN_COMPROMISED_SHAS[lower]) return true;
  if (!FULL_SHA_RE.test(ref)) {
    // Tags/branches: v46.0.1+ are post-incident; unpinned major tags like v45, v44, v46, main are vulnerable/unsafe
    const m = ref.match(/^v?(\d+)\.(\d+)\.(\d+)$/i);
    if (m) {
      const maj = Number(m[1]);
      const min = Number(m[2]);
      const pat = Number(m[3]);
      if (maj > 46) return false;
      if (maj === 46 && (min > 0 || pat >= 1)) return false;
      return true;
    }
    // Any unpinned major tag like @v45 or @v46 or @main
    return true;
  }
  return false;
}

function computeScoreAndGrade(findings: Finding[]): { score: number; grade: "A" | "B" | "C" | "D" | "F" } {
  let penalty = 0;
  for (const f of findings) {
    if (f.pillar === "ioc-2025-2026") {
      penalty += 25;
    } else if (f.severity === "error") {
      penalty += 12;
    } else if (f.severity === "warning") {
      penalty += 5;
    } else {
      penalty += 2;
    }
  }
  const score = Math.max(0, 100 - penalty);
  let grade: "A" | "B" | "C" | "D" | "F" = "A";
  if (score < 40) grade = "F";
  else if (score < 60) grade = "D";
  else if (score < 75) grade = "C";
  else if (score < 90) grade = "B";
  return { score, grade };
}

export function auditWorkflowYaml(content: string, file = ".github/workflows/ci.yml"): WorkflowAuditResult {
  const lines = content.split(/\r?\n/);
  const lineCounter = new LineCounter();
  const doc = YAML.parseDocument(content, { lineCounter, keepSourceTokens: true });

  const findings: Finding[] = [];
  const pushFinding = (ruleId: string, line: number, column: number, message: string, snippetOverride?: string) => {
    const def = RULE_MAP.get(ruleId);
    if (!def) return;
    findings.push({
      ruleId: def.id,
      title: def.title,
      severity: def.severity,
      pillar: def.pillar,
      cwe: def.cwe,
      compliance: [...def.compliance],
      file,
      line,
      column,
      message,
      snippet: snippetOverride ?? getLineSnippet(lines, line),
      remediation: def.remediation,
      ...(def.iocRef ? { iocRef: def.iocRef } : {}),
    });
  };

  if (doc.errors.length > 0 || !isMap(doc.contents)) {
    const errMsg = doc.errors[0]?.message ?? "Workflow YAML root must be a mapping object.";
    return {
      file,
      workflowName: file,
      score: 0,
      grade: "F",
      findings: [],
      counts: { error: 0, warning: 0, info: 0, total: 0 },
      blastRadius: {
        triggers: [],
        hasUntrustedTrigger: false,
        topLevelPermissions: "invalid",
        unpinnedActions: [],
        compromisedIocs: [],
        referencedSecrets: extractSecretsReferenced(content),
        usesSelfHosted: false,
        jobCount: 0,
      },
      parseError: errMsg,
    };
  }

  const root = doc.contents;
  const namePair = findMapPair(root, "name");
  const workflowName = namePair && isScalar(namePair.value) ? String(namePair.value.value) : file;

  // Note: YAML 1.1 treats bare `on:` as boolean true in some parsers, YAML 1.2 keeps "on"
  const onPair = findMapPair(root, "on") ?? findMapPair(root, "true");
  const triggers = extractTriggers(onPair?.value);
  const hasPullRequestTarget = triggers.includes("pull_request_target");
  const hasWorkflowRun = triggers.includes("workflow_run");
  const hasUntrustedTrigger =
    hasPullRequestTarget ||
    triggers.includes("pull_request") ||
    triggers.includes("issue_comment") ||
    triggers.includes("discussion") ||
    triggers.includes("discussion_comment");
  const hasReleaseTrigger =
    triggers.includes("release") || triggers.includes("deployment") || triggers.includes("registry_package");

  const topPermPair = findMapPair(root, "permissions");
  const topPermInfo = hasWritePermissions(topPermPair?.value);
  const topPermLabel = !topPermPair
    ? "implicit-default (missing)"
    : isScalar(topPermPair.value)
      ? String(topPermPair.value.value)
      : isMap(topPermPair.value) && topPermPair.value.items.length === 0
        ? "none ({})"
        : topPermInfo.writeScopes.length > 0
          ? `write: ${topPermInfo.writeScopes.join(", ")}`
          : "read-only";

  const concurrencyPair = findMapPair(root, "concurrency");
  const jobsPair = findMapPair(root, "jobs");
  const unpinnedActions = new Set<string>();
  const compromisedIocs = new Set<string>();
  let usesSelfHosted = false;
  let jobCount = 0;

  // GHA018: top-level permissions: write-all
  if (topPermPair && topPermInfo.isWriteAll) {
    const pos = getLineCol(topPermPair, lineCounter);
    pushFinding(
      "GHA018",
      pos.line,
      pos.column,
      "Workflow grants `permissions: write-all` at top-level, giving every job and third-party action full write tokens.",
    );
  }

  // GHA019: top-level high-risk write permissions on untrusted PR trigger
  if (topPermPair && hasUntrustedTrigger) {
    const risky = topPermInfo.writeScopes.filter((s) => HIGH_RISK_WRITE_SCOPES.has(s));
    if (risky.length > 0) {
      const pos = getLineCol(topPermPair, lineCounter);
      pushFinding(
        "GHA019",
        pos.line,
        pos.column,
        `High-risk write permissions (${risky.join(", ")}) granted at top-level on untrusted trigger (${triggers.join(", ")}).`,
      );
    }
  }

  // GHA022: id-token: write granted globally at top-level
  if (topPermPair && topPermInfo.hasIdTokenWrite && !topPermInfo.isWriteAll) {
    const pos = getLineCol(topPermPair, lineCounter);
    pushFinding(
      "GHA022",
      pos.line,
      pos.column,
      "`id-token: write` is granted globally at workflow top-level; scope OIDC token minting strictly to the deploy/attestation job.",
    );
  }

  // GHA032: Missing workflow-level concurrency on push/PR triggers
  if (
    !concurrencyPair &&
    (triggers.includes("push") ||
      triggers.includes("pull_request") ||
      triggers.includes("pull_request_target") ||
      triggers.includes("workflow_dispatch"))
  ) {
    const pos = getLineCol(onPair ?? root, lineCounter);
    pushFinding(
      "GHA032",
      pos.line,
      pos.column,
      "Workflow lacks a `concurrency:` group guard, risking overlapping deployments and duplicate runner minutes.",
    );
  }

  // Check top-level env for static cloud credentials (GHA023)
  const topEnvPair = findMapPair(root, "env");
  if (topEnvPair && isMap(topEnvPair.value)) {
    for (const envItem of topEnvPair.value.items) {
      if (isScalar(envItem.key) && STATIC_CLOUD_KEY_RE.test(String(envItem.key.value))) {
        const pos = getLineCol(envItem, lineCounter);
        pushFinding(
          "GHA023",
          pos.line,
          pos.column,
          `Static cloud credential \`${String(envItem.key.value)}\` configured in workflow env; migrate to short-lived OIDC federation.`,
        );
      }
    }
  }

  let anyJobMissingPerms = false;
  let workflowHasReleaseAction = hasReleaseTrigger;
  let workflowHasProvenance = false;

  if (jobsPair && isMap(jobsPair.value)) {
    jobCount = jobsPair.value.items.length;
    for (const jobPair of jobsPair.value.items) {
      const jobId = isScalar(jobPair.key) ? String(jobPair.key.value) : "job";
      const jobNode = jobPair.value;
      const jobPos = getLineCol(jobPair, lineCounter);
      if (!isMap(jobNode)) continue;

      const jobPermPair = findMapPair(jobNode, "permissions");
      const jobPermInfo = hasWritePermissions(jobPermPair?.value);
      const effectiveWrite =
        topPermInfo.isWriteAll ||
        topPermInfo.writeScopes.length > 0 ||
        jobPermInfo.isWriteAll ||
        jobPermInfo.writeScopes.length > 0;

      if (!topPermPair && !jobPermPair) {
        anyJobMissingPerms = true;
      }

      // GHA018 at job level
      if (jobPermPair && jobPermInfo.isWriteAll) {
        const pos = getLineCol(jobPermPair, lineCounter);
        pushFinding(
          "GHA018",
          pos.line,
          pos.column,
          `Job \`${jobId}\` sets \`permissions: write-all\`. Replace with minimal explicit scopes.`,
        );
      }

      // GHA019 at job level on untrusted trigger
      if (jobPermPair && hasUntrustedTrigger) {
        const risky = jobPermInfo.writeScopes.filter((s) => HIGH_RISK_WRITE_SCOPES.has(s));
        if (risky.length > 0) {
          const pos = getLineCol(jobPermPair, lineCounter);
          pushFinding(
            "GHA019",
            pos.line,
            pos.column,
            `Job \`${jobId}\` grants high-risk write permissions (${risky.join(", ")}) on untrusted PR trigger.`,
          );
        }
      }

      // Reusable workflow call at job level: `jobs.<id>.uses`
      const jobUsesPair = findMapPair(jobNode, "uses");
      if (jobUsesPair && isScalar(jobUsesPair.value)) {
        const usesStr = String(jobUsesPair.value.value).trim();
        const pos = getLineCol(jobUsesPair, lineCounter);
        if (!usesStr.startsWith("./")) {
          const atIdx = usesStr.lastIndexOf("@");
          const ref = atIdx !== -1 ? usesStr.slice(atIdx + 1) : "";
          if (!FULL_SHA_RE.test(ref)) {
            unpinnedActions.add(usesStr);
            pushFinding(
              "GHA003",
              pos.line,
              pos.column,
              `Reusable workflow \`${usesStr}\` is not pinned to a full 40-character commit SHA.`,
            );
          }
        }
      }

      // GHA021: secrets: inherit
      const jobSecretsPair = findMapPair(jobNode, "secrets");
      if (jobSecretsPair && isScalar(jobSecretsPair.value) && String(jobSecretsPair.value.value).trim() === "inherit") {
        const pos = getLineCol(jobSecretsPair, lineCounter);
        pushFinding(
          "GHA021",
          pos.line,
          pos.column,
          `Job \`${jobId}\` passes \`secrets: inherit\` to a reusable workflow, exposing all repository and org secrets.`,
        );
      }

      // GHA027: self-hosted runner on untrusted PR trigger
      const runsOnPair = findMapPair(jobNode, "runs-on");
      const runsOnVal = nodeToJS(runsOnPair?.value);
      const runsOnList = Array.isArray(runsOnVal) ? runsOnVal.map(String) : runsOnVal ? [String(runsOnVal)] : [];
      if (runsOnList.some((r) => /self-hosted/i.test(r))) {
        usesSelfHosted = true;
        if (hasUntrustedTrigger) {
          const pos = getLineCol(runsOnPair, lineCounter, jobPos.line);
          pushFinding(
            "GHA027",
            pos.line,
            pos.column,
            `Job \`${jobId}\` executes on a \`self-hosted\` runner triggered by untrusted PR events (${triggers.join(", ")}).`,
          );
        }
      }

      // GHA028: missing timeout-minutes (skip reusable workflow caller jobs that have no steps/runs-on)
      const timeoutPair = findMapPair(jobNode, "timeout-minutes");
      if (!timeoutPair && !jobUsesPair) {
        pushFinding(
          "GHA028",
          jobPos.line,
          jobPos.column,
          `Job \`${jobId}\` does not set \`timeout-minutes\` (defaults to 360 minutes, risking runaway runner costs).`,
        );
      }

      // GHA004: Job container / services mutable image tags
      const checkImagePair = (imagePair: Pair | undefined, contextLabel: string) => {
        if (!imagePair) return;
        const val = isScalar(imagePair.value)
          ? String(imagePair.value.value)
          : isMap(imagePair.value)
            ? String(nodeToJS(findMapPair(imagePair.value, "image")?.value) ?? "")
            : "";
        if (val && !val.includes("@sha256:")) {
          const pos = getLineCol(imagePair, lineCounter, jobPos.line);
          pushFinding(
            "GHA004",
            pos.line,
            pos.column,
            `${contextLabel} image \`${val}\` is not pinned to an immutable \`@sha256:\` digest.`,
          );
        }
      };
      checkImagePair(findMapPair(jobNode, "container"), `Job \`${jobId}\` container`);
      const servicesPair = findMapPair(jobNode, "services");
      if (servicesPair && isMap(servicesPair.value)) {
        for (const svc of servicesPair.value.items) {
          checkImagePair(svc, `Service \`${isScalar(svc.key) ? String(svc.key.value) : "svc"}\``);
        }
      }

      // GHA023: Static cloud keys in job env
      const jobEnvPair = findMapPair(jobNode, "env");
      if (jobEnvPair && isMap(jobEnvPair.value)) {
        for (const envItem of jobEnvPair.value.items) {
          if (isScalar(envItem.key) && STATIC_CLOUD_KEY_RE.test(String(envItem.key.value))) {
            const pos = getLineCol(envItem, lineCounter);
            pushFinding(
              "GHA023",
              pos.line,
              pos.column,
              `Static cloud credential \`${String(envItem.key.value)}\` in job \`${jobId}\` env; use OIDC federation instead.`,
            );
          }
        }
      }

      // Check job steps
      const stepsPair = findMapPair(jobNode, "steps");
      const jobTextRange = jobNode.range ? content.slice(jobNode.range[0], jobNode.range[1]) : "";
      const jobUsesSecrets = /\bsecrets\.(?!GITHUB_TOKEN\b)[A-Za-z0-9_]+/.test(jobTextRange);
      let jobIsDeployOrRelease = DEPLOY_JOB_RE.test(jobId);

      if (stepsPair && isSeq(stepsPair.value)) {
        for (const stepNode of stepsPair.value.items) {
          if (!isMap(stepNode)) continue;

          const usesPair = findMapPair(stepNode, "uses");
          const withPair = findMapPair(stepNode, "with");
          const runPair = findMapPair(stepNode, "run");
          const stepEnvPair = findMapPair(stepNode, "env");

          if (usesPair && isScalar(usesPair.value)) {
            const usesStr = String(usesPair.value.value).trim();
            const pos = getLineCol(usesPair, lineCounter);
            const rawLine = lines[pos.line - 1] ?? "";

            if (/actions\/attest-build-provenance|slsa-framework\/slsa-github-generator|sigstore\/cosign/i.test(usesStr)) {
              workflowHasProvenance = true;
            }
            if (/docker\/build-push-action|softprops\/action-gh-release|cloudflare\/wrangler-action/i.test(usesStr)) {
              const pushVal = withPair ? nodeToJS(findMapPair(withPair.value, "push")?.value) : undefined;
              if (!/docker\/build-push-action/i.test(usesStr) || pushVal === true || pushVal === "true") {
                workflowHasReleaseAction = true;
                jobIsDeployOrRelease = true;
              }
            }

            // Docker action: uses: docker://...
            if (usesStr.startsWith("docker://")) {
              if (!usesStr.includes("@sha256:")) {
                unpinnedActions.add(usesStr);
                pushFinding(
                  "GHA004",
                  pos.line,
                  pos.column,
                  `Docker action \`${usesStr}\` uses a mutable tag instead of an immutable \`@sha256:\` digest.`,
                );
              }
            } else if (!usesStr.startsWith("./")) {
              const atIdx = usesStr.lastIndexOf("@");
              const repoPath = atIdx !== -1 ? usesStr.slice(0, atIdx) : usesStr;
              const ref = atIdx !== -1 ? usesStr.slice(atIdx + 1) : "";
              const owner = repoPath.split("/")[0]?.toLowerCase() ?? "";

              // Pillar 2 IOCs: GHA007 & GHA008
              if (/^tj-actions\/(?:changed-files|eslint-changed-files)$/i.test(repoPath)) {
                if (isVulnerableTjActionsVersion(ref)) {
                  compromisedIocs.add(`${usesStr} (CVE-2025-30066)`);
                  pushFinding(
                    "GHA007",
                    pos.line,
                    pos.column,
                    `Compromised/vulnerable \`${usesStr}\` matches CVE-2025-30066 (tj-actions supply-chain attack, CISA KEV). Rotate CI secrets and replace or pin >= v46.0.1 SHA.`,
                  );
                }
              }

              if (/^reviewdog\/action-/i.test(repoPath)) {
                const refLower = ref.toLowerCase();
                if (KNOWN_COMPROMISED_SHAS[refLower] || !FULL_SHA_RE.test(ref)) {
                  compromisedIocs.add(`${usesStr} (CVE-2025-30154)`);
                  pushFinding(
                    "GHA008",
                    pos.line,
                    pos.column,
                    `Unpinned or compromised \`${usesStr}\` matches CVE-2025-30154 (reviewdog supply-chain compromise). Pin to a verified post-incident 40-char SHA.`,
                  );
                }
              }

              // Pillar 1: SHA Pinning GHA001 / GHA002 / GHA005
              if (FULL_SHA_RE.test(ref)) {
                // Check GHA005: missing # vX.Y.Z comment
                if (!/#\s*v?\d+/.test(rawLine)) {
                  pushFinding(
                    "GHA005",
                    pos.line,
                    pos.column,
                    `Pinned action \`${repoPath}@${ref.slice(0, 10)}...\` is missing an inline version comment (e.g. \`# v4.2.2\`) for auditability & Dependabot/Renovate.`,
                  );
                }
              } else if (SHORT_HEX_RE.test(ref)) {
                unpinnedActions.add(usesStr);
                pushFinding(
                  "GHA002",
                  pos.line,
                  pos.column,
                  `Action \`${usesStr}\` uses a truncated commit hash (${ref.length} hex chars). Pin to the full 40-character SHA.`,
                );
              } else {
                unpinnedActions.add(usesStr);
                pushFinding(
                  "GHA001",
                  pos.line,
                  pos.column,
                  `Action \`${usesStr}\` is pinned to mutable ref \`@${ref || "missing"}\` instead of an immutable 40-character commit SHA.`,
                );
              }

              // GHA006: Unverified third-party action running in a job with write perms or secrets
              if (!TRUSTED_ACTION_OWNERS.has(owner) && (effectiveWrite || jobUsesSecrets)) {
                pushFinding(
                  "GHA006",
                  pos.line,
                  pos.column,
                  `Third-party action \`${repoPath}\` executes in job \`${jobId}\` which holds write permissions or secrets. Isolate third-party actions in read-only jobs.`,
                );
              }

              // actions/checkout checks: GHA011 & GHA020
              if (/^actions\/checkout$/i.test(repoPath)) {
                const refInput = withPair ? String(nodeToJS(findMapPair(withPair.value, "ref")?.value) ?? "") : "";
                if (
                  hasPullRequestTarget &&
                  /pull_request\.head|github\.head_ref|refs\/pull\/.*\/(?:head|merge)/i.test(refInput)
                ) {
                  pushFinding(
                    "GHA011",
                    pos.line,
                    pos.column,
                    `Critical Pwn Request RCE: \`pull_request_target\` checks out untrusted PR head (\`${refInput}\`) with privileged repository context.`,
                  );
                }

                const persistPair = withPair ? findMapPair(withPair.value, "persist-credentials") : undefined;
                const persistVal = persistPair ? nodeToJS(persistPair.value) : undefined;
                if (persistVal !== false && String(persistVal).toLowerCase() !== "false") {
                  pushFinding(
                    "GHA020",
                    pos.line,
                    pos.column,
                    "`actions/checkout` leaves `persist-credentials: true` (default), writing `GITHUB_TOKEN` into `.git/config` for all subsequent steps.",
                  );
                }
              }

              // GHA012: workflow_run + download-artifact
              if (hasWorkflowRun && /^actions\/download-artifact$/i.test(repoPath)) {
                pushFinding(
                  "GHA012",
                  pos.line,
                  pos.column,
                  "`workflow_run` downloads untrusted artifacts via `actions/download-artifact`; ensure outputs are treated as untrusted data and never executed.",
                );
              }

              // GHA016: Cache poisoning on pull_request_target / workflow_run or unsafe cache
              if (/^actions\/cache(?:\/save)?$/i.test(repoPath)) {
                const keyInput = withPair ? String(nodeToJS(findMapPair(withPair.value, "key")?.value) ?? "") : "";
                if (hasPullRequestTarget || hasWorkflowRun || /github\.event\.(?:pull_request|issue|comment)/i.test(keyInput)) {
                  pushFinding(
                    "GHA016",
                    pos.line,
                    pos.column,
                    "Cache write (`actions/cache`) on privileged or untrusted PR trigger creates a cache poisoning vector.",
                  );
                }
              }

              // GHA029: actions/upload-artifact overly broad path or high retention
              if (/^actions\/upload-artifact$/i.test(repoPath) && withPair) {
                const pathVal = String(nodeToJS(findMapPair(withPair.value, "path")?.value) ?? "").trim();
                const retVal = Number(nodeToJS(findMapPair(withPair.value, "retention-days")?.value) ?? 0);
                if (/^(?:\.|\.\.?\/|\*\*\/\*|\*|\.git|\.env)$/i.test(pathVal) || /\.env\b|\.git\b/i.test(pathVal)) {
                  pushFinding(
                    "GHA029",
                    pos.line,
                    pos.column,
                    `\`actions/upload-artifact\` uploads overly broad or sensitive path \`${pathVal}\`, risking secret/.git exposure.`,
                  );
                } else if (retVal > 30) {
                  pushFinding(
                    "GHA029",
                    pos.line,
                    pos.column,
                    `\`actions/upload-artifact\` sets \`retention-days: ${retVal}\` (> 30 days). Cap artifact retention to limit exposure window.`,
                  );
                }
              }

              // GHA023: Static cloud keys passed in action `with:`
              if (withPair && isMap(withPair.value)) {
                for (const wItem of withPair.value.items) {
                  const wk = isScalar(wItem.key) ? String(wItem.key.value) : "";
                  const wv = isScalar(wItem.value) ? String(wItem.value.value) : "";
                  if (
                    /^(?:aws-access-key-id|aws-secret-access-key|credentials_json|creds)$/i.test(wk) ||
                    STATIC_CLOUD_KEY_RE.test(wv)
                  ) {
                    const wPos = getLineCol(wItem, lineCounter);
                    pushFinding(
                      "GHA023",
                      wPos.line,
                      wPos.column,
                      `Static cloud credentials passed via \`${wk}\` in \`${repoPath}\`; migrate to OIDC (\`role-to-assume\` / Workload Identity Federation).`,
                    );
                  }
                }
              }

              // GHA013 inside actions/github-script `with.script`
              if (/^actions\/github-script$/i.test(repoPath) && withPair) {
                const scriptPair = findMapPair(withPair.value, "script");
                if (scriptPair && isScalar(scriptPair.value)) {
                  const scriptBody = String(scriptPair.value.value);
                  UNTRUSTED_EXPR_RE.lastIndex = 0;
                  const match = UNTRUSTED_EXPR_RE.exec(scriptBody);
                  if (match) {
                    const sPos = getLineCol(scriptPair, lineCounter);
                    pushFinding(
                      "GHA013",
                      sPos.line,
                      sPos.column,
                      `Script injection in \`actions/github-script\`: untrusted expression \`${match[0]}\` interpolated directly into JS script.`,
                      match[0],
                    );
                  }
                }
              }
            }
          }

          // Step env checks (GHA023)
          if (stepEnvPair && isMap(stepEnvPair.value)) {
            for (const envItem of stepEnvPair.value.items) {
              if (isScalar(envItem.key) && STATIC_CLOUD_KEY_RE.test(String(envItem.key.value))) {
                const pos = getLineCol(envItem, lineCounter);
                pushFinding(
                  "GHA023",
                  pos.line,
                  pos.column,
                  `Static cloud credential \`${String(envItem.key.value)}\` in step env; replace with OIDC federation.`,
                );
              }
            }
          }

          // Step `run:` analysis
          if (runPair && isScalar(runPair.value)) {
            const runScript = String(runPair.value.value);
            const runPos = getLineCol(runPair, lineCounter);

            if (RELEASE_CMD_RE.test(runScript)) {
              workflowHasReleaseAction = true;
              jobIsDeployOrRelease = true;
            }
            if (/cosign\s+sign|gh\s+attestation/i.test(runScript)) {
              workflowHasProvenance = true;
            }

            // GHA009: GhostAction / secret exfiltration
            if (GHOSTACTION_EXFIL_RE.test(runScript)) {
              compromisedIocs.add("GhostAction/Exfil pattern");
              pushFinding(
                "GHA009",
                runPos.line,
                runPos.column,
                "GhostAction / CI secret exfiltration pattern detected (outbound network transfer of secrets/env or double-base64 dump).",
              );
            }

            // GHA010: Shai-Hulud / malicious runner / C2 sink
            if (SHAI_HULUD_RE.test(runScript)) {
              compromisedIocs.add("Shai-Hulud / C2 sink IOC");
              pushFinding(
                "GHA010",
                runPos.line,
                runPos.column,
                "Shai-Hulud / malicious persistent runner or exfiltration sink domain detected in workflow step.",
              );
            }

            // GHA012: workflow_run + gh run download
            if (hasWorkflowRun && /\bgh\s+run\s+download\b/i.test(runScript)) {
              pushFinding(
                "GHA012",
                runPos.line,
                runPos.column,
                "`workflow_run` downloads workflow artifacts via `gh run download`; do not execute downloaded artifacts.",
              );
            }

            // GHA013: Untrusted GitHub expression directly in run:
            UNTRUSTED_EXPR_RE.lastIndex = 0;
            const injMatch = UNTRUSTED_EXPR_RE.exec(runScript);
            if (injMatch) {
              pushFinding(
                "GHA013",
                runPos.line,
                runPos.column,
                `Script injection: untrusted expression \`${injMatch[0]}\` interpolated directly into \`run:\` shell command. Pass via \`env:\` instead.`,
                injMatch[0],
              );
            }

            // GHA014: Unvalidated write to $GITHUB_ENV
            if (/>>\s*["']?\$?\{?GITHUB_ENV\}?["']?/.test(runScript)) {
              const hasRandomDelim = /dd\s+if=\/dev\/urandom|openssl\s+rand|uuidgen|EOF_/.test(runScript);
              if (!hasRandomDelim) {
                pushFinding(
                  "GHA014",
                  runPos.line,
                  runPos.column,
                  "Unvalidated write to `$GITHUB_ENV` without randomized heredoc delimiter risks environment variable injection (`NODE_OPTIONS`, `LD_PRELOAD`).",
                );
              }
            }

            // GHA015: Unvalidated write to $GITHUB_PATH
            if (/>>\s*["']?\$?\{?GITHUB_PATH\}?["']?/.test(runScript)) {
              pushFinding(
                "GHA015",
                runPos.line,
                runPos.column,
                "Dynamic write to `$GITHUB_PATH` risks PATH hijacking across subsequent workflow steps.",
              );
            }

            // GHA024: Direct ${{ secrets.* }} inside run:
            const secMatch = runScript.match(/\$\{\{\s*secrets\.[A-Za-z0-9_]+\s*\}\}/);
            if (secMatch) {
              pushFinding(
                "GHA024",
                runPos.line,
                runPos.column,
                `Secret expression \`${secMatch[0]}\` interpolated directly in \`run:\` shell script. Bind via step \`env:\` instead.`,
                secMatch[0],
              );
            }

            // GHA025: curl/wget piped to shell
            if (REMOTE_PIPE_SHELL_RE.test(runScript)) {
              pushFinding(
                "GHA025",
                runPos.line,
                runPos.column,
                "Unverified remote script piped directly to shell (`curl|sh` / `wget|bash`). Download and verify SHA-256 checksum first.",
              );
            }

            // GHA026: Unpinned package manager execution
            const pkgMatch = runScript.match(UNPINNED_PKG_RE);
            if (pkgMatch) {
              const rawMatch = pkgMatch[0].trim();
              const isPinned = /@\d|==/.test(rawMatch);
              if (!isPinned) {
                pushFinding(
                  "GHA026",
                  runPos.line,
                  runPos.column,
                  `Unpinned package manager command (\`${rawMatch}\`) in CI pulls mutable upstream packages. Pin exact versions or use lockfiles.`,
                  rawMatch,
                );
              }
            }
          }
        }
      }

      // GHA030: Deploy/release job missing `environment:` gate
      if (jobIsDeployOrRelease && !findMapPair(jobNode, "environment")) {
        pushFinding(
          "GHA030",
          jobPos.line,
          jobPos.column,
          `Deploy/release job \`${jobId}\` lacks a GitHub \`environment:\` protection gate (required reviewers & branch rules for SOC 2 CC8.1).`,
        );
      }
    }
  }

  // GHA017: Missing explicit permissions block
  if (!topPermPair && anyJobMissingPerms) {
    const pos = getLineCol(onPair ?? root, lineCounter);
    pushFinding(
      "GHA017",
      pos.line,
      pos.column,
      "Workflow lacks an explicit `permissions:` block (top-level or per-job), inheriting default `GITHUB_TOKEN` permissions.",
    );
  }

  // GHA031: Release/publish workflow missing build provenance attestation
  if (workflowHasReleaseAction && !workflowHasProvenance) {
    const pos = getLineCol(onPair ?? root, lineCounter);
    pushFinding(
      "GHA031",
      pos.line,
      pos.column,
      "Release/publish workflow lacks SLSA build provenance attestation (`actions/attest-build-provenance` or Cosign signing).",
    );
  }

  const counts = {
    error: findings.filter((f) => f.severity === "error").length,
    warning: findings.filter((f) => f.severity === "warning").length,
    info: findings.filter((f) => f.severity === "info").length,
    total: findings.length,
  };
  const { score, grade } = computeScoreAndGrade(findings);

  const blastRadius: BlastRadiusMatrix = {
    triggers,
    hasUntrustedTrigger,
    topLevelPermissions: topPermLabel,
    unpinnedActions: Array.from(unpinnedActions).sort(),
    compromisedIocs: Array.from(compromisedIocs).sort(),
    referencedSecrets: extractSecretsReferenced(content),
    usesSelfHosted,
    jobCount,
  };

  return {
    file,
    workflowName,
    score,
    grade,
    findings,
    counts,
    blastRadius,
  };
}
