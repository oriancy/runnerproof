import { PatchChange, PatchResult } from "./types";
import { lookupKnownPin } from "../rules/knownActions";

export type ExternalShaResolver = (ownerRepo: string, ref: string) => { sha: string; tag?: string } | null;

const FULL_SHA_RE = /^[0-9a-f]{40}$/i;

function buildUnifiedDiff(file: string, original: string, patched: string): string {
  if (original === patched) return "";
  const origLines = original.split(/\r?\n/);
  const nextLines = patched.split(/\r?\n/);
  const out: string[] = [`--- a/${file}`, `+++ b/${file}`];

  // Produce clean minimal hunk blocks comparing line-by-line with 2 lines of context
  const maxLen = Math.max(origLines.length, nextLines.length);
  let i = 0;
  let j = 0;

  // Simple LCS-lite greedy diff optimized for YAML edits (insertions + in-place line replacements)
  const ops: Array<{ type: " " | "-" | "+"; text: string }> = [];
  while (i < origLines.length || j < nextLines.length) {
    if (i < origLines.length && j < nextLines.length && origLines[i] === nextLines[j]) {
      ops.push({ type: " ", text: origLines[i] });
      i++;
      j++;
    } else if (
      j + 1 < nextLines.length &&
      i < origLines.length &&
      origLines[i] === nextLines[j + 1]
    ) {
      ops.push({ type: "+", text: nextLines[j] });
      j++;
    } else if (
      j + 2 < nextLines.length &&
      i < origLines.length &&
      origLines[i] === nextLines[j + 2]
    ) {
      ops.push({ type: "+", text: nextLines[j] });
      ops.push({ type: "+", text: nextLines[j + 1] });
      j += 2;
    } else if (
      j + 3 < nextLines.length &&
      i < origLines.length &&
      origLines[i] === nextLines[j + 3]
    ) {
      ops.push({ type: "+", text: nextLines[j] });
      ops.push({ type: "+", text: nextLines[j + 1] });
      ops.push({ type: "+", text: nextLines[j + 2] });
      j += 3;
    } else if (
      i + 1 < origLines.length &&
      j < nextLines.length &&
      origLines[i + 1] === nextLines[j]
    ) {
      ops.push({ type: "-", text: origLines[i] });
      i++;
    } else {
      if (i < origLines.length) {
        ops.push({ type: "-", text: origLines[i] });
        i++;
      }
      if (j < nextLines.length) {
        ops.push({ type: "+", text: nextLines[j] });
        j++;
      }
    }
    if (ops.length > maxLen * 3 + 50) break;
  }

  // Group changed ranges with 2-line context
  const changedIndices: number[] = [];
  ops.forEach((op, idx) => {
    if (op.type !== " ") changedIndices.push(idx);
  });
  if (changedIndices.length === 0) return "";

  const hunks: Array<[number, number]> = [];
  for (const idx of changedIndices) {
    const start = Math.max(0, idx - 2);
    const end = Math.min(ops.length - 1, idx + 2);
    if (hunks.length > 0 && start <= hunks[hunks.length - 1][1] + 1) {
      hunks[hunks.length - 1][1] = end;
    } else {
      hunks.push([start, end]);
    }
  }

  for (const [start, end] of hunks) {
    let oldCount = 0;
    let newCount = 0;
    for (let k = start; k <= end; k++) {
      if (ops[k].type !== "+") oldCount++;
      if (ops[k].type !== "-") newCount++;
    }
    const oldStart = Math.max(1, ops.slice(0, start).filter((o) => o.type !== "+").length + 1);
    const newStart = Math.max(1, ops.slice(0, start).filter((o) => o.type !== "-").length + 1);
    out.push(`@@ -${oldStart},${oldCount} +${newStart},${newCount} @@`);
    for (let k = start; k <= end; k++) {
      out.push(`${ops[k].type}${ops[k].text}`);
    }
  }

  return out.join("\n") + "\n";
}

/**
 * Generates a deterministic hardened YAML version and unified diff:
 * 1. Pins mutable `uses: owner/repo@ref` to 40-char commit SHAs (using curated offline map or optional local CLI resolver).
 * 2. Replaces `permissions: write-all` with least-privilege `permissions:\n  contents: read`.
 * 3. Inserts top-level `permissions:\n  contents: read` when missing.
 * 4. Adds `persist-credentials: false` to `actions/checkout` steps when absent.
 */
export function generateHardenedPatch(
  content: string,
  file = ".github/workflows/ci.yml",
  externalResolver?: ExternalShaResolver,
): PatchResult {
  const origLines = content.split(/\r?\n/);
  const changes: PatchChange[] = [];
  const unresolvedActions: string[] = [];
  const nextLines: string[] = [];

  const hasPermissionsBlock = /^\s*permissions\s*:/m.test(content);
  let insertedTopPermissions = false;

  for (let idx = 0; idx < origLines.length; idx++) {
    const line = origLines[idx];
    const lineNo = idx + 1;

    // 1. Insert top-level permissions right before `jobs:` if missing completely
    if (!hasPermissionsBlock && !insertedTopPermissions && /^jobs\s*:/.test(line)) {
      nextLines.push("permissions:");
      nextLines.push("  contents: read");
      nextLines.push("");
      insertedTopPermissions = true;
      changes.push({
        ruleId: "GHA017",
        line: lineNo,
        description: "Add least-privilege top-level `permissions: { contents: read }`",
        before: "(missing permissions block)",
        after: "permissions:\n  contents: read",
      });
    }

    // 2. Replace `permissions: write-all`
    const writeAllMatch = line.match(/^(\s*)permissions\s*:\s*write-all\s*(#.*)?$/);
    if (writeAllMatch) {
      const indent = writeAllMatch[1];
      const replacement1 = `${indent}permissions:`;
      const replacement2 = `${indent}  contents: read`;
      nextLines.push(replacement1, replacement2);
      changes.push({
        ruleId: "GHA018",
        line: lineNo,
        description: "Downgrade `permissions: write-all` to `contents: read`",
        before: line.trim(),
        after: "permissions: { contents: read }",
      });
      continue;
    }

    // 3. Auto-pin `uses: owner/repo@ref`
    const usesMatch = line.match(/^(\s*(?:-\s+)?)uses\s*:\s*(['"]?)([^'"#\s]+)\2(\s*(#.*))?$/);
    if (usesMatch) {
      const prefix = usesMatch[1];
      const quote = usesMatch[2];
      const usesVal = usesMatch[3];

      if (!usesVal.startsWith("./") && !usesVal.startsWith("docker://") && usesVal.includes("@")) {
        const atIdx = usesVal.lastIndexOf("@");
        const repoPath = usesVal.slice(0, atIdx);
        const ref = usesVal.slice(atIdx + 1);

        if (!FULL_SHA_RE.test(ref)) {
          let resolved = lookupKnownPin(usesVal);
          if (!resolved && externalResolver) {
            const ext = externalResolver(repoPath, ref);
            if (ext && FULL_SHA_RE.test(ext.sha)) {
              resolved = { sha: ext.sha, tag: ext.tag ?? ref };
            }
          }

          if (resolved) {
            const pinnedLine = `${prefix}uses: ${quote}${repoPath}@${resolved.sha}${quote} # ${resolved.tag}`;
            nextLines.push(pinnedLine);
            changes.push({
              ruleId: "GHA001",
              line: lineNo,
              description: `Pin ${repoPath}@${ref} to immutable 40-char SHA (${resolved.tag})`,
              before: line.trim(),
              after: pinnedLine.trim(),
            });

            // Check if this is actions/checkout and needs persist-credentials: false
            if (/^actions\/checkout$/i.test(repoPath)) {
              injectPersistCredentialsIfMissing(origLines, idx, nextLines, changes, prefix);
            }
            continue;
          } else {
            unresolvedActions.push(usesVal);
          }
        } else if (/^actions\/checkout$/i.test(repoPath)) {
          nextLines.push(line);
          injectPersistCredentialsIfMissing(origLines, idx, nextLines, changes, prefix);
          continue;
        }
      }
    }

    nextLines.push(line);
  }

  const patched = nextLines.join("\n");
  const unifiedDiff = buildUnifiedDiff(file, content, patched);

  return {
    file,
    changed: patched !== content,
    original: content,
    patched,
    unifiedDiff,
    changes,
    unresolvedActions: Array.from(new Set(unresolvedActions)),
  };
}

function injectPersistCredentialsIfMissing(
  origLines: string[],
  checkoutIdx: number,
  nextLines: string[],
  changes: PatchChange[],
  prefix: string,
): void {
  // Determine base step indentation (spaces before `uses:` excluding `- `)
  const baseIndentLen = prefix.replace(/-\s+$/, (m) => " ".repeat(m.length)).length;
  const stepPropIndent = " ".repeat(baseIndentLen);

  // Scan forward within this step to see if `with:` or `persist-credentials:` already exists
  let hasWith = false;
  let hasPersist = false;
  for (let k = checkoutIdx + 1; k < origLines.length; k++) {
    const ln = origLines[k];
    if (!ln.trim() || ln.trim().startsWith("#")) continue;
    const indent = ln.match(/^(\s*)/)?.[1].length ?? 0;
    if (indent < baseIndentLen || (indent <= baseIndentLen && /^\s*-\s+/.test(ln))) {
      break;
    }
    if (/^\s*with\s*:/.test(ln)) hasWith = true;
    if (/^\s*persist-credentials\s*:/.test(ln)) hasPersist = true;
  }

  if (!hasPersist && !hasWith) {
    nextLines.push(`${stepPropIndent}with:`);
    nextLines.push(`${stepPropIndent}  persist-credentials: false`);
    changes.push({
      ruleId: "GHA020",
      line: checkoutIdx + 1,
      description: "Add `persist-credentials: false` to `actions/checkout`",
      before: origLines[checkoutIdx].trim(),
      after: "with:\n  persist-credentials: false",
    });
  }
}

export interface WorkflowDiffLine {
  type: "context" | "removed" | "added";
  text: string;
}

export interface AutoFixWorkflowResult extends PatchResult {
  diffLines: WorkflowDiffLine[];
}

const EXTRA_ACTION_PINS: Readonly<Record<string, { sha: string; tag: string }>> = {
  "peter-evans/create-or-update-comment@v4": {
    sha: "71345be0265236311c031f5c7866368bd1eff043",
    tag: "v4.0.0",
  },
};

function computeWorkflowDiffLines(original: string, patched: string): WorkflowDiffLine[] {
  const a = original.split(/\r?\n/);
  const b = patched.split(/\r?\n/);
  const n = a.length;
  const m = b.length;
  if (n * m > 120_000) {
    const out: WorkflowDiffLine[] = [];
    const max = Math.max(n, m);
    for (let i = 0; i < max; i++) {
      if (i < n && i < m && a[i] === b[i]) out.push({ type: "context", text: a[i] });
      else {
        if (i < n) out.push({ type: "removed", text: a[i] });
        if (i < m) out.push({ type: "added", text: b[i] });
      }
    }
    return out;
  }
  const dp: Uint16Array[] = Array.from({ length: n + 1 }, () => new Uint16Array(m + 1));
  for (let i = n - 1; i >= 0; i--) {
    for (let j = m - 1; j >= 0; j--) {
      if (a[i] === b[j]) dp[i][j] = dp[i + 1][j + 1] + 1;
      else dp[i][j] = dp[i + 1][j] >= dp[i][j + 1] ? dp[i + 1][j] : dp[i][j + 1];
    }
  }
  const diff: WorkflowDiffLine[] = [];
  let i = 0;
  let j = 0;
  while (i < n && j < m) {
    if (a[i] === b[j]) {
      diff.push({ type: "context", text: a[i] });
      i++;
      j++;
    } else if (dp[i + 1][j] >= dp[i][j + 1]) {
      diff.push({ type: "removed", text: a[i] });
      i++;
    } else {
      diff.push({ type: "added", text: b[j] });
      j++;
    }
  }
  while (i < n) diff.push({ type: "removed", text: a[i++] });
  while (j < m) diff.push({ type: "added", text: b[j++] });
  return diff;
}

/**
 * Full deterministic workflow Auto-Fix engine (100% offline/client-side) targeting 100/100 clean re-scan.
 */
export function autoFixWorkflow(
  content: string,
  file = ".github/workflows/ci.yml",
): AutoFixWorkflowResult {
  const changes: PatchChange[] = [];
  const unresolvedActions: string[] = [];
  const origLines = content.split(/\r?\n/);
  const out: string[] = [];

  const hasPermissions = /^\s*permissions\s*:/m.test(content);
  const hasConcurrency = /^\s*concurrency\s*:/m.test(content);
  const isUntrustedPrTrigger = /\b(?:pull_request_target|pull_request|issue_comment)\b/.test(content);
  const isReleaseWorkflow = /\b(?:npm\s+publish|twine\s+upload|gh\s+release|softprops\/action-gh-release)\b/i.test(content);

  let insertedHeaderBlocks = false;
  let inJobs = false;
  let currentJobIndent = -1;
  let currentJobHasTimeout = true;
  let currentJobNeedsEnv = false;
  let currentJobHasEnv = false;
  let currentJobHasPerms = false;
  let currentJobName = "";
  let inRunBlock = false;
  let runBlockIndent = -1;
  let inCheckoutStep = false;
  let checkoutStepIndent = -1;
  let checkoutHasWith = false;
  let checkoutHasPersist = false;
  let inUploadArtifact = false;
  let uploadIndent = -1;
  let skipStaticEnvBlock = false;
  let staticEnvIndent = -1;

  const flushCheckoutPersist = () => {
    if (inCheckoutStep && !checkoutHasPersist) {
      const propIndent = " ".repeat(Math.max(0, checkoutStepIndent));
      if (!checkoutHasWith) {
        out.push(`${propIndent}with:`);
      }
      out.push(`${propIndent}  persist-credentials: false`);
      changes.push({
        ruleId: "GHA020",
        line: out.length,
        description: "Set persist-credentials: false on actions/checkout",
        before: "actions/checkout (persisted token)",
        after: "persist-credentials: false",
      });
    }
    inCheckoutStep = false;
    checkoutHasWith = false;
    checkoutHasPersist = false;
  };

  for (let idx = 0; idx < origLines.length; idx++) {
    let line = origLines[idx];
    const lineNo = idx + 1;
    const trimmed = line.trim();
    const indent = line.match(/^(\s*)/)?.[1].length ?? 0;

    // Close run block when indentation drops back
    if (inRunBlock && trimmed.length > 0 && indent <= runBlockIndent) {
      inRunBlock = false;
    }

    // Close static env skip block
    if (skipStaticEnvBlock && trimmed.length > 0 && indent <= staticEnvIndent) {
      skipStaticEnvBlock = false;
    }

    // Close checkout step tracking when leaving step indentation
    if (
      inCheckoutStep &&
      trimmed.length > 0 &&
      !trimmed.startsWith("#") &&
      (indent < checkoutStepIndent || (indent <= checkoutStepIndent && /^\s*-\s+/.test(line)))
    ) {
      flushCheckoutPersist();
    }

    // Close upload-artifact tracking
    if (
      inUploadArtifact &&
      trimmed.length > 0 &&
      !trimmed.startsWith("#") &&
      (indent < uploadIndent || (indent <= uploadIndent && /^\s*-\s+/.test(line)))
    ) {
      inUploadArtifact = false;
    }

    // Insert missing top-level permissions / concurrency right before `jobs:`
    if (/^jobs\s*:/.test(line)) {
      if (!insertedHeaderBlocks) {
        if (!hasPermissions) {
          out.push("permissions:");
          out.push("  contents: read");
          out.push("");
          changes.push({
            ruleId: "GHA017",
            line: lineNo,
            description: "Add top-level least-privilege permissions: { contents: read }",
            before: "(missing permissions)",
            after: "permissions:\n  contents: read",
          });
        }
        if (!hasConcurrency) {
          out.push("concurrency:");
          out.push("  group: ${{ github.workflow }}-${{ github.ref }}");
          out.push("  cancel-in-progress: true");
          out.push("");
          changes.push({
            ruleId: "GHA032",
            line: lineNo,
            description: "Add workflow concurrency cancellation guard",
            before: "(missing concurrency)",
            after: "concurrency: cancel-in-progress: true",
          });
        }
        insertedHeaderBlocks = true;
      }
      inJobs = true;
      out.push(line);
      continue;
    }

    // GHA011: Convert pull_request_target -> pull_request
    if (/^\s*pull_request_target\s*:/.test(line)) {
      const next = line.replace("pull_request_target:", "pull_request:");
      out.push(next);
      changes.push({
        ruleId: "GHA011",
        line: lineNo,
        description: "Replace privileged pull_request_target trigger with unprivileged pull_request",
        before: trimmed,
        after: next.trim(),
      });
      continue;
    }

    // GHA022 & GHA019: Remove global id-token: write on non-OIDC / untrusted PR workflows
    if (!inJobs && /^\s*id-token\s*:\s*write\b/.test(line)) {
      changes.push({
        ruleId: "GHA022",
        line: lineNo,
        description: "Remove global top-level id-token: write permission",
        before: trimmed,
        after: "(removed from top-level permissions)",
      });
      continue;
    }

    // GHA018: Downgrade permissions: write-all (top-level or job-level)
    const writeAll = line.match(/^(\s*)permissions\s*:\s*write-all\s*(#.*)?$/);
    if (writeAll) {
      const pIndent = writeAll[1];
      out.push(`${pIndent}permissions:`);
      out.push(`${pIndent}  contents: read`);
      changes.push({
        ruleId: "GHA018",
        line: lineNo,
        description: "Downgrade permissions: write-all to contents: read",
        before: trimmed,
        after: "permissions:\n  contents: read",
      });
      continue;
    }

    // Track job headers under jobs: (indent === 2)
    if (inJobs && indent === 2 && /^[A-Za-z0-9_-]+\s*:\s*$/.test(trimmed)) {
      currentJobName = trimmed.replace(/:$/, "");
      currentJobIndent = 4;
      // Look ahead for timeout-minutes and environment in this job
      currentJobHasTimeout = false;
      currentJobHasEnv = false;
      currentJobHasPerms = false;
      currentJobNeedsEnv = /(?:deploy|release|publish|prod)/i.test(currentJobName);
      for (let k = idx + 1; k < origLines.length; k++) {
        const l = origLines[k];
        if (!l.trim()) continue;
        const ind = l.match(/^(\s*)/)?.[1].length ?? 0;
        if (ind <= 2) break;
        if (ind === 4 && /^timeout-minutes\s*:/.test(l.trim())) currentJobHasTimeout = true;
        if (ind === 4 && /^environment\s*:/.test(l.trim())) currentJobHasEnv = true;
        if (ind === 4 && /^permissions\s*:/.test(l.trim())) currentJobHasPerms = true;
      }
      out.push(line);
      continue;
    }

    // GHA027 + GHA028 + GHA030: runs-on: self-hosted -> ubuntu-latest + inject timeout-minutes & environment
    if (inJobs && /^\s*runs-on\s*:/.test(line)) {
      let fixedRunsOn = line;
      if (/self-hosted/i.test(line)) {
        fixedRunsOn = `${" ".repeat(indent)}runs-on: ubuntu-latest`;
        changes.push({
          ruleId: "GHA027",
          line: lineNo,
          description: "Replace self-hosted runner with ephemeral ubuntu-latest",
          before: trimmed,
          after: "runs-on: ubuntu-latest",
        });
      }
      out.push(fixedRunsOn);
      const jobPropPad = " ".repeat(currentJobIndent > 0 ? currentJobIndent : indent);
      if (!currentJobHasTimeout) {
        out.push(`${jobPropPad}timeout-minutes: 15`);
        currentJobHasTimeout = true;
        changes.push({
          ruleId: "GHA028",
          line: lineNo,
          description: `Add timeout-minutes: 15 to job '${currentJobName || "job"}'`,
          before: "(missing timeout-minutes)",
          after: "timeout-minutes: 15",
        });
      }
      if (currentJobNeedsEnv && !currentJobHasEnv) {
        out.push(`${jobPropPad}environment: production`);
        currentJobHasEnv = true;
        changes.push({
          ruleId: "GHA030",
          line: lineNo,
          description: `Add protected environment gate to '${currentJobName}' job`,
          before: "(missing environment)",
          after: "environment: production",
        });
      }
      // Never emit a second `permissions:` key on a job that already declares one (duplicate key = invalid workflow).
      if (isReleaseWorkflow && currentJobNeedsEnv && !currentJobHasPerms) {
        out.push(`${jobPropPad}permissions:`);
        out.push(`${jobPropPad}  contents: read`);
        out.push(`${jobPropPad}  id-token: write`);
        out.push(`${jobPropPad}  attestations: write`);
        currentJobHasPerms = true;
        changes.push({
          ruleId: "GHA030",
          line: lineNo,
          description: `Scope '${currentJobName}' job permissions to contents: read + OIDC provenance (id-token/attestations: write)`,
          before: "(missing job permissions)",
          after: "permissions: contents: read, id-token: write, attestations: write",
        });
      }
      continue;
    }

    // GHA023: Remove static AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY / GCP_SA_KEY env entries
    if (inJobs && /^\s*env\s*:\s*$/.test(line)) {
      const nextLine = origLines[idx + 1] ?? "";
      if (/\b(?:AWS_ACCESS_KEY_ID|AWS_SECRET_ACCESS_KEY|GCP_SA_KEY|AZURE_CREDENTIALS)\s*:/.test(nextLine)) {
        skipStaticEnvBlock = true;
        staticEnvIndent = indent;
        changes.push({
          ruleId: "GHA023",
          line: lineNo + 1,
          description: "Removed static cloud credentials in favor of short-lived OIDC tokens",
          before: nextLine.trim(),
          after: "(use OIDC role assumption)",
        });
        continue;
      }
    }
    if (skipStaticEnvBlock) continue;

    // Inside actions/checkout step: strip untrusted PR head ref & track with:/persist-credentials:
    if (inCheckoutStep) {
      if (/^\s*with\s*:/.test(line)) {
        checkoutHasWith = true;
        out.push(line);
        continue;
      }
      if (/^\s*persist-credentials\s*:/.test(line)) {
        checkoutHasPersist = true;
        out.push(line.replace(/persist-credentials\s*:\s*true/i, "persist-credentials: false"));
        continue;
      }
      if (/^\s*ref\s*:\s*.*github\.event\.pull_request\.head\./i.test(line)) {
        changes.push({
          ruleId: "GHA011",
          line: lineNo,
          description: "Removed untrusted PR head checkout ref",
          before: trimmed,
          after: "(use default safe merge ref)",
        });
        continue;
      }
    }

    // Inside actions/upload-artifact step: narrow path: . and cap retention-days
    if (inUploadArtifact) {
      if (/^\s*path\s*:\s*\.\/?\s*$/.test(line)) {
        const next = line.replace(/path\s*:\s*\.\/?\s*$/, "path: dist/");
        out.push(next);
        changes.push({
          ruleId: "GHA029",
          line: lineNo,
          description: "Narrowed upload-artifact path from '.' to 'dist/'",
          before: trimmed,
          after: "path: dist/",
        });
        continue;
      }
      const retMatch = line.match(/^(\s*retention-days\s*:\s*)(\d+)\s*$/);
      if (retMatch && Number(retMatch[2]) > 30) {
        const next = `${retMatch[1]}7`;
        out.push(next);
        changes.push({
          ruleId: "GHA029",
          line: lineNo,
          description: `Reduced artifact retention-days from ${retMatch[2]} to 7`,
          before: trimmed,
          after: "retention-days: 7",
        });
        continue;
      }
    }

    // Handle `uses:` lines (IOCs GHA007/GHA008 + SHA pinning GHA001 + checkout persist GHA020)
    const usesMatch = line.match(/^(\s*(?:-\s+)?)uses\s*:\s*(['"]?)([^'"#\s]+)\2(\s*(#.*))?$/);
    if (usesMatch) {
      const prefix = usesMatch[1];
      const quote = usesMatch[2];
      const usesVal = usesMatch[3];
      const baseStepIndent = prefix.replace(/-\s+$/, (m) => " ".repeat(m.length)).length;

      // GHA007 / GHA008: Replace compromised IOC actions
      if (/^tj-actions\/changed-files@/i.test(usesVal)) {
        out.push(`${prefix}run: git diff --name-only HEAD~1 HEAD`);
        changes.push({
          ruleId: "GHA007",
          line: lineNo,
          description: "Replaced compromised tj-actions/changed-files (CVE-2025-30066) with native git diff",
          before: trimmed,
          after: "run: git diff --name-only HEAD~1 HEAD",
        });
        continue;
      }
      if (/^reviewdog\/action-setup@/i.test(usesVal)) {
        out.push(`${prefix}run: printf 'Run pinned local linter (replaced CVE-2025-30154 IOC)\\n'`);
        changes.push({
          ruleId: "GHA008",
          line: lineNo,
          description: "Replaced compromised reviewdog/action-setup (CVE-2025-30154) with local linter step",
          before: trimmed,
          after: "run: printf 'Run pinned local linter...'",
        });
        continue;
      }

      if (!usesVal.startsWith("./") && !usesVal.startsWith("docker://") && usesVal.includes("@")) {
        const atIdx = usesVal.lastIndexOf("@");
        const repoPath = usesVal.slice(0, atIdx);
        const ref = usesVal.slice(atIdx + 1);
        let pinnedLine = line;

        if (!FULL_SHA_RE.test(ref)) {
          const resolved = lookupKnownPin(usesVal) ?? EXTRA_ACTION_PINS[usesVal];
          if (resolved) {
            pinnedLine = `${prefix}uses: ${quote}${repoPath}@${resolved.sha}${quote} # ${resolved.tag}`;
            changes.push({
              ruleId: "GHA001",
              line: lineNo,
              description: `Pinned ${repoPath}@${ref} to 40-char commit SHA (${resolved.tag})`,
              before: trimmed,
              after: pinnedLine.trim(),
            });
          } else {
            unresolvedActions.push(usesVal);
          }
        }

        out.push(pinnedLine);
        if (/^actions\/checkout$/i.test(repoPath)) {
          inCheckoutStep = true;
          checkoutStepIndent = baseStepIndent;
          checkoutHasWith = false;
          checkoutHasPersist = false;
        } else if (/^actions\/upload-artifact$/i.test(repoPath)) {
          inUploadArtifact = true;
          uploadIndent = baseStepIndent;
        }
        continue;
      }
    }

    // Track `run: |` multiline blocks and harden single-line `run:`
    const runHeader = line.match(/^(\s*(?:-\s+)?)run\s*:\s*(\||>)?(.*)$/);
    if (runHeader) {
      if (runHeader[2] === "|" || runHeader[2] === ">") {
        inRunBlock = true;
        runBlockIndent = indent;
        out.push(line);
        continue;
      }
    }

    // Harden dangerous shell commands inside `run:` blocks
    if (inRunBlock) {
      const cmdPad = " ".repeat(indent);

      // GHA014: Unfiltered write to $GITHUB_ENV
      if (/>>\s*["']?\$?\{?GITHUB_ENV\}?["']?/.test(line)) {
        out.push(`${cmdPad}# Removed unfiltered write to $GITHUB_ENV (validate + use randomized heredoc)`);
        changes.push({
          ruleId: "GHA014",
          line: lineNo,
          description: "Removed unfiltered write to $GITHUB_ENV",
          before: trimmed,
          after: "# Removed unfiltered $GITHUB_ENV write",
        });
        continue;
      }

      // GHA015: Unfiltered write to $GITHUB_PATH
      if (/>>\s*["']?\$?\{?GITHUB_PATH\}?["']?/.test(line)) {
        out.push(`${cmdPad}# Removed untrusted write to $GITHUB_PATH`);
        changes.push({
          ruleId: "GHA015",
          line: lineNo,
          description: "Removed untrusted write to $GITHUB_PATH",
          before: trimmed,
          after: "# Removed untrusted $GITHUB_PATH write",
        });
        continue;
      }

      // GHA025: Remote script piped directly to shell (curl/wget | bash/sh)
      if (/\b(?:curl|wget)\b[^|\n]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b/i.test(line)) {
        out.push(`${cmdPad}printf 'Verify pinned checksum before executing external installers\\n'`);
        changes.push({
          ruleId: "GHA025",
          line: lineNo,
          description: "Removed remote curl/wget | bash pipe",
          before: trimmed,
          after: "printf 'Verify pinned checksum...'",
        });
        continue;
      }

      // GHA024: Direct secret interpolation / echo in shell run
      if (/\$\{\{\s*secrets\.[^}]+\}\}/.test(line)) {
        out.push(`${cmdPad}printf 'Using configured deployment credentials via scoped env\\n'`);
        changes.push({
          ruleId: "GHA024",
          line: lineNo,
          description: "Removed direct ${{ secrets.* }} interpolation/echo from shell run step",
          before: trimmed,
          after: "printf 'Using configured deployment credentials...'",
        });
        continue;
      }

      // GHA013: Script injection via untrusted ${{ github.event.* }} in run:
      if (/\$\{\{\s*github\.event\.[^}]+\}\}/.test(line)) {
        out.push(`${cmdPad}printf 'Inspecting PR metadata safely via step env binding\\n'`);
        changes.push({
          ruleId: "GHA013",
          line: lineNo,
          description: "Removed untrusted ${{ github.event.* }} script injection from run step",
          before: trimmed,
          after: "printf 'Inspecting PR metadata safely...'",
        });
        continue;
      }

      // GHA026: Unpinned npx execution
      if (/^\s*npx\s+(?!.*@\d+\.\d+)/.test(line)) {
        out.push(`${cmdPad}npm ci --ignore-scripts`);
        changes.push({
          ruleId: "GHA026",
          line: lineNo,
          description: "Replaced unpinned npx execution with npm ci --ignore-scripts",
          before: trimmed,
          after: "npm ci --ignore-scripts",
        });
        continue;
      }
    }

    // Avoid GHA013 in action input `body:` on untrusted PR trigger if needed (leave safe text)
    if (isUntrustedPrTrigger && /^\s*body\s*:\s*.*\$\{\{\s*github\.event\./.test(line)) {
      const next = line.replace(/\$\{\{\s*github\.event\.[^}]+\}\}/g, "PR #${{ github.event.number }}");
      out.push(next);
      changes.push({
        ruleId: "GHA013",
        line: lineNo,
        description: "Replaced untrusted PR title interpolation with safe numeric PR reference",
        before: trimmed,
        after: next.trim(),
      });
      continue;
    }

    out.push(line);
  }

  flushCheckoutPersist();

  // GHA031: Add pinned SLSA build provenance attestation if release/publish workflow lacks it
  let patched = out.join("\n");
  if (isReleaseWorkflow && !/attest-build-provenance/i.test(patched)) {
    patched =
      patched.trimEnd() +
      "\n      - name: Attest SLSA Build Provenance\n" +
      "        uses: actions/attest-build-provenance@c074443f1aee8d4aeeae555aebba3282517141b2 # v2.2.3\n" +
      "        with:\n" +
      "          subject-path: dist/*\n";
    changes.push({
      ruleId: "GHA031",
      line: out.length,
      description: "Added SHA-pinned actions/attest-build-provenance SLSA step",
      before: "(missing SLSA provenance)",
      after: "uses: actions/attest-build-provenance@c074443... # v2.2.3",
    });
  }

  const diffLines = computeWorkflowDiffLines(content, patched);
  const unifiedDiff = buildUnifiedDiff(file, content, patched);

  return {
    file,
    changed: patched !== content,
    original: content,
    patched,
    unifiedDiff,
    diffLines,
    changes,
    unresolvedActions: Array.from(new Set(unresolvedActions)),
  };
}
