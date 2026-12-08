import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { auditWorkflowsSealed, WorkflowInput } from "../engine/auditor";
import { ExternalShaResolver, generateHardenedPatch } from "../engine/patcher";
import {
  buildManifestSha256,
  exportAuditorMarkdown,
  exportFindingsCsv,
  exportSarif210,
  RUNNERPROOF_VERSION,
} from "../exporters/exporters";
import {
  activatePolarLicense,
  isWithinOfflineGrace,
  StoredLicenseState,
  validatePolarLicense,
} from "../licensing/polarLicense";

const LICENSE_FILE = path.join(os.homedir(), ".runnerproof", "license.json");

function loadStoredLicense(): StoredLicenseState | null {
  try {
    if (!fs.existsSync(LICENSE_FILE)) return null;
    return JSON.parse(fs.readFileSync(LICENSE_FILE, "utf8")) as StoredLicenseState;
  } catch {
    return null;
  }
}

function saveStoredLicense(state: StoredLicenseState): void {
  const dir = path.dirname(LICENSE_FILE);
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(LICENSE_FILE, JSON.stringify(state, null, 2), { mode: 0o600 });
}

function discoverWorkflowFiles(targetPath: string, reposDirMode: boolean): WorkflowInput[] {
  const results: WorkflowInput[] = [];
  const absTarget = path.resolve(targetPath);

  const collectFromWorkflowsDir = (wfDir: string, baseRel: string) => {
    if (!fs.existsSync(wfDir) || !fs.statSync(wfDir).isDirectory()) return;
    for (const entry of fs.readdirSync(wfDir).sort()) {
      if (!/\.ya?ml$/i.test(entry)) continue;
      const full = path.join(wfDir, entry);
      if (!fs.statSync(full).isFile()) continue;
      const rel = path.join(baseRel, ".github", "workflows", entry).replace(/\\/g, "/");
      results.push({ file: rel, content: fs.readFileSync(full, "utf8") });
    }
  };

  if (!fs.existsSync(absTarget)) {
    throw new Error(`Target path does not exist: ${absTarget}`);
  }

  const stat = fs.statSync(absTarget);
  if (stat.isFile()) {
    results.push({
      file: path.relative(process.cwd(), absTarget) || path.basename(absTarget),
      content: fs.readFileSync(absTarget, "utf8"),
    });
    return results;
  }

  if (reposDirMode) {
    for (const sub of fs.readdirSync(absTarget).sort()) {
      const repoPath = path.join(absTarget, sub);
      if (fs.statSync(repoPath).isDirectory()) {
        collectFromWorkflowsDir(path.join(repoPath, ".github", "workflows"), sub);
      }
    }
    return results;
  }

  // Check if directory itself is .github/workflows or repo root
  const directWfDir = path.join(absTarget, ".github", "workflows");
  if (fs.existsSync(directWfDir)) {
    collectFromWorkflowsDir(directWfDir, "");
  } else {
    for (const entry of fs.readdirSync(absTarget).sort()) {
      if (!/\.ya?ml$/i.test(entry)) continue;
      const full = path.join(absTarget, entry);
      if (fs.statSync(full).isFile()) {
        results.push({ file: entry, content: fs.readFileSync(full, "utf8") });
      }
    }
  }
  return results;
}

function createGitLsRemoteResolver(): ExternalShaResolver {
  const cache = new Map<string, { sha: string; tag?: string } | null>();
  return (ownerRepo: string, ref: string) => {
    const parts = ownerRepo.split("/");
    if (parts.length < 2) return null;
    const repoKey = `${parts[0]}/${parts[1]}`;
    const cacheKey = `${repoKey}@${ref}`;
    if (cache.has(cacheKey)) return cache.get(cacheKey) ?? null;

    try {
      const repoUrl = `https://github.com/${repoKey}.git`;
      const stdout = execFileSync("git", ["ls-remote", repoUrl, `refs/tags/${ref}^{}`, `refs/tags/${ref}`, `refs/heads/${ref}`], {
        encoding: "utf8",
        stdio: ["ignore", "pipe", "ignore"],
        timeout: 8000,
      });
      const lines = stdout.trim().split(/\r?\n/).filter(Boolean);
      // Prefer peeled annotated tag `^{}` commit SHA if available
      const peeled = lines.find((l) => l.includes("^{}"));
      const chosen = peeled ?? lines[0];
      if (chosen) {
        const sha = chosen.split(/\s+/)[0];
        if (/^[0-9a-f]{40}$/i.test(sha)) {
          const val = { sha, tag: ref };
          cache.set(cacheKey, val);
          return val;
        }
      }
    } catch {
      // Offline or unreachable repo
    }
    cache.set(cacheKey, null);
    return null;
  };
}

async function ensureProLicense(cliKey?: string): Promise<boolean> {
  const key = cliKey ?? process.env.RUNNERPROOF_LICENSE_KEY;
  const stored = loadStoredLicense();

  if (!key && stored && isWithinOfflineGrace(stored)) {
    return true;
  }

  const keyToCheck = key ?? stored?.key;
  if (!keyToCheck) return false;

  try {
    const res = await validatePolarLicense(keyToCheck, stored?.activationId);
    if (res.valid) {
      saveStoredLicense({
        key: keyToCheck.trim(),
        activationId: stored?.activationId,
        status: "active",
        lastVerifiedAt: Date.now(),
        expiresAt: res.expiresAt ?? null,
      });
      return true;
    }
    return false;
  } catch {
    // Fallback to offline grace if network unavailable and previously validated
    if (stored && stored.key === keyToCheck.trim() && isWithinOfflineGrace(stored)) {
      return true;
    }
    return false;
  }
}

function printHelp(): void {
  console.log(`RunnerProof CLI v${RUNNERPROOF_VERSION} — Local Zero-Telemetry GitHub Actions Security Auditor

Usage:
  runnerproof-cli [target] [options]
  runnerproof-cli activate <RNPR-...|ORIQ-...>

Options:
  --format <text|json|sarif|markdown|csv|pack>  Output format (sarif/markdown/csv/pack require Pro license)
  --out <path>                                  Output file path (or directory for --format pack)
  --fix                                         Auto-pin actions & harden workflows in-place (Pro)
  --dry-run                                     Show unified YAML diff without writing files
  --resolve-remote                              Resolve unknown third-party action SHAs locally via git ls-remote
  --repos-dir                                   Audit multiple repositories under <target> (Team Pro)
  --fail-on <error|warning>                     Exit code 1 if findings match severity threshold
  --license-key <RNPR-...|ORIQ-...>             Polar.sh Pro or Quartet license key (or set RUNNERPROOF_LICENSE_KEY)
  --version                                     Print version
  --help                                        Show this help message
`);
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  if (args.includes("--help") || args.includes("-h")) {
    printHelp();
    return;
  }
  if (args.includes("--version") || args.includes("-v")) {
    console.log(RUNNERPROOF_VERSION);
    return;
  }

  if (args[0] === "activate") {
    const key = args[1];
    if (!key) {
      console.error("Usage: runnerproof-cli activate <RNPR-...|ORIQ-...>");
      process.exit(1);
    }
    const label = `${os.hostname()}-${os.platform()}`;
    const state = await activatePolarLicense(key, label);
    saveStoredLicense(state);
    console.log(`RunnerProof Pro license activated (seat: ${label}, offline grace: 14 days).`);
    return;
  }

  let target = ".";
  let format = "text";
  let outPath = "";
  let fixMode = false;
  let dryRun = false;
  let resolveRemote = false;
  let reposDir = false;
  let failOn = "";
  let cliLicenseKey: string | undefined;

  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "audit" || a === "pin") {
      if (a === "pin") fixMode = true;
      continue;
    }
    if (a === "--format" && args[i + 1]) {
      format = args[++i];
    } else if (a === "--out" && args[i + 1]) {
      outPath = args[++i];
    } else if (a === "--fix" || a === "--write") {
      fixMode = true;
    } else if (a === "--dry-run" || a === "--diff") {
      dryRun = true;
    } else if (a === "--resolve-remote") {
      resolveRemote = true;
    } else if (a === "--repos-dir") {
      reposDir = true;
    } else if (a === "--fail-on" && args[i + 1]) {
      failOn = args[++i];
    } else if (a === "--license-key" && args[i + 1]) {
      cliLicenseKey = args[++i];
    } else if (!a.startsWith("-")) {
      target = a;
    }
  }

  const requiresPro =
    ["sarif", "markdown", "csv", "pack"].includes(format) || fixMode || reposDir;
  if (requiresPro) {
    const ok = await ensureProLicense(cliLicenseKey);
    if (!ok) {
      console.error(
        "Pro license required for SARIF/Markdown/CSV/Pack exports, --fix auto-pinning, or --repos-dir org audits.\n" +
          "Activate with: runnerproof-cli activate RNPR-... / ORIQ-... (or set RUNNERPROOF_LICENSE_KEY).\n" +
          "Get a one-time license at https://runnerproof.oriancy.com/",
      );
      process.exit(2);
    }
  }

  const inputs = discoverWorkflowFiles(target, reposDir);
  if (inputs.length === 0) {
    console.error(`No .github/workflows/*.yml files found under ${path.resolve(target)}`);
    process.exit(1);
  }

  if (fixMode || dryRun) {
    const resolver = resolveRemote ? createGitLsRemoteResolver() : undefined;
    for (const item of inputs) {
      const res = generateHardenedPatch(item.content, item.file, resolver);
      if (res.changed) {
        if (dryRun) {
          console.log(res.unifiedDiff);
        } else if (fixMode) {
          const fullPath = path.resolve(target, item.file);
          const actualPath = fs.existsSync(fullPath) ? fullPath : path.resolve(target);
          fs.writeFileSync(actualPath, res.patched, "utf8");
          console.log(`Hardened ${item.file} (${res.changes.length} changes applied)`);
        }
      } else {
        console.log(`No automated changes needed for ${item.file}`);
      }
      if (res.unresolvedActions.length > 0) {
        console.log(`  Unresolved third-party actions (run with --resolve-remote): ${res.unresolvedActions.join(", ")}`);
      }
    }
    return;
  }

  const audit = await auditWorkflowsSealed(inputs);

  if (format === "pack") {
    const outDir = path.resolve(outPath || "runnerproof-evidence");
    fs.mkdirSync(outDir, { recursive: true });
    const sarifStr = JSON.stringify(exportSarif210(audit), null, 2) + "\n";
    const csvStr = exportFindingsCsv(audit);
    const jsonStr = JSON.stringify(audit, null, 2) + "\n";
    const mdStr = exportAuditorMarkdown(audit, audit.sha256);
    const manifestStr = await buildManifestSha256({
      "audit-report.md": mdStr,
      "findings.csv": csvStr,
      "runnerproof.sarif": sarifStr,
      "summary.json": jsonStr,
    });
    fs.writeFileSync(path.join(outDir, "audit-report.md"), mdStr, "utf8");
    fs.writeFileSync(path.join(outDir, "findings.csv"), csvStr, "utf8");
    fs.writeFileSync(path.join(outDir, "runnerproof.sarif"), sarifStr, "utf8");
    fs.writeFileSync(path.join(outDir, "summary.json"), jsonStr, "utf8");
    fs.writeFileSync(path.join(outDir, "MANIFEST.sha256"), manifestStr, "utf8");
    console.log(`Evidence pack written to ${outDir} (5 files including MANIFEST.sha256).`);
  } else {
    let rendered = "";
    if (format === "json") {
      rendered = JSON.stringify(audit, null, 2) + "\n";
    } else if (format === "sarif") {
      rendered = JSON.stringify(exportSarif210(audit), null, 2) + "\n";
    } else if (format === "markdown") {
      rendered = exportAuditorMarkdown(audit, audit.sha256);
    } else if (format === "csv") {
      rendered = exportFindingsCsv(audit);
    } else {
      const summaryLines = [
        `RunnerProof v${RUNNERPROOF_VERSION} — ${audit.totals.files} workflow(s) · Score ${audit.totals.averageScore}/100 (Grade ${audit.totals.grade})`,
        `Findings: ${audit.totals.error} error(s), ${audit.totals.warning} warning(s), ${audit.totals.info} info`,
        "",
      ];
      for (const f of audit.findings) {
        summaryLines.push(
          `[${f.severity.toUpperCase()}] ${f.ruleId} ${f.file}:${f.line} — ${f.message}`,
        );
      }
      const tipRoot = fs.statSync(path.resolve(target)).isDirectory() ? path.resolve(target) : path.dirname(path.resolve(target));
      let quartetTip = "Tip: Oriancy DevSecOps Quartet (StackGuard · LeastProof · ComplyProof) — 100% local CLI tools → https://oriancy.com/#quartet-bundles";
      try {
        const rootEntries = fs.readdirSync(tipRoot);
        if (rootEntries.includes("mcp.json") || rootEntries.includes("docker-compose.yml")) {
          quartetTip = "Tip: MCP/Docker configs detected — audit 72 security rules locally with StackGuard (https://stackguard.oriancy.com/)";
        } else if (rootEntries.some((e) => e.endsWith(".tf"))) {
          quartetTip = "Tip: Terraform files detected — audit AWS IAM & Terraform least-privilege locally with LeastProof (https://leastproof.oriancy.com/)";
        } else if (rootEntries.includes("package.json") || rootEntries.includes("requirements.txt")) {
          quartetTip = "Tip: Project manifests detected — generate a local EU AI Act / DORA AI-BOM with ComplyProof (https://complyproof.oriancy.com/)";
        }
      } catch {
        // ignore directory inspection errors
      }
      summaryLines.push("", quartetTip);
      rendered = summaryLines.join("\n") + "\n";
    }

    if (outPath) {
      fs.writeFileSync(path.resolve(outPath), rendered, "utf8");
      console.log(`Written ${format} report to ${outPath}`);
    } else {
      process.stdout.write(rendered);
    }
  }

  if (failOn === "error" && audit.totals.error > 0) {
    process.exit(1);
  }
  if (failOn === "warning" && (audit.totals.error > 0 || audit.totals.warning > 0)) {
    process.exit(1);
  }
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
});
