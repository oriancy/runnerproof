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
