#!/usr/bin/env node
/**
 * Reproducible, deterministic Pro Solo & Team ZIP packager for RunnerProof.
 * Guarantees byte-for-byte identical SHA-256 across repeated builds.
 */
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  chmodSync,
  copyFileSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  utimesSync,
  writeFileSync,
} from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(__dirname, "..");
const PKG = JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8"));
const VERSION = PKG.version;
const FIXED_TIME = new Date("2026-12-08T12:00:00Z");
const RELEASE_DIR = join(ROOT, "release");

function sha256File(filePath) {
  return createHash("sha256").update(readFileSync(filePath)).digest("hex");
}

function collectFilesSorted(baseDir, currentDir = baseDir) {
  const entries = readdirSync(currentDir, { withFileTypes: true }).sort((a, b) =>
    a.name.localeCompare(b.name),
  );
  const files = [];
  for (const entry of entries) {
    const full = join(currentDir, entry.name);
    if (entry.isDirectory()) {
      files.push(...collectFilesSorted(baseDir, full));
    } else if (entry.isFile()) {
      files.push(relative(baseDir, full));
    }
  }
  return files;
}

function normalizeTimestamps(dirPath) {
  const entries = readdirSync(dirPath, { withFileTypes: true });
  for (const entry of entries) {
    const full = join(dirPath, entry.name);
    if (entry.isDirectory()) normalizeTimestamps(full);
    utimesSync(full, FIXED_TIME, FIXED_TIME);
  }
  utimesSync(dirPath, FIXED_TIME, FIXED_TIME);
}

function createDeterministicZip(stageDir, zipPath) {
  if (existsSync(zipPath)) rmSync(zipPath, { force: true });
  normalizeTimestamps(stageDir);
  const relFiles = collectFilesSorted(stageDir);
  execFileSync("zip", ["-X", "-q", zipPath, "-@"], {
    cwd: stageDir,
    input: `${relFiles.join("\n")}\n`,
    stdio: ["pipe", "inherit", "inherit"],
  });
}

function build() {
  const cliPath = join(ROOT, "dist", "cli.js");
  if (!existsSync(cliPath)) {
    throw new Error("dist/cli.js missing — run `npm run build:cli` first.");
  }
  mkdirSync(RELEASE_DIR, { recursive: true });

  const soloStage = join(RELEASE_DIR, ".stage-solo");
  const teamStage = join(RELEASE_DIR, ".stage-team");
  rmSync(soloStage, { recursive: true, force: true });
  rmSync(teamStage, { recursive: true, force: true });
  mkdirSync(soloStage, { recursive: true });
  mkdirSync(teamStage, { recursive: true });

  // Solo pack
  copyFileSync(cliPath, join(soloStage, "runnerproof-cli.js"));
  chmodSync(join(soloStage, "runnerproof-cli.js"), 0o755);
  copyFileSync(join(ROOT, "LICENSE"), join(soloStage, "LICENSE"));
  copyFileSync(
    join(ROOT, "team-pack", "03-soc2-cc81-slsa-cra-control-matrix.md"),
    join(soloStage, "03-soc2-cc81-slsa-cra-control-matrix.md"),
  );
  copyFileSync(
    join(ROOT, "team-pack", "05-runnerproof-gate.yml"),
    join(soloStage, "05-runnerproof-gate.yml"),
  );
  writeFileSync(
    join(soloStage, "README.txt"),
    [
      `RunnerProof Pro — Solo CI/CD Auditor & CLI (v${VERSION})`,
      "===================================================",
      "100% local, zero-telemetry GitHub Actions supply-chain auditor & SHA auto-pinner (32 rules).",
      "",
      "License keys accepted: RunnerProof Pro (RNPR-*) OR Oriancy DevSecOps Quartet (ORIQ-*).",
      "",
      "Quickstart (Node.js >= 20, zero npm dependencies):",
      "  node runnerproof-cli.js activate RNPR-YOUR-LICENSE-KEY   # or ORIQ-YOUR-QUARTET-KEY",
      "  node runnerproof-cli.js . --format sarif --out runnerproof.sarif",
      "  node runnerproof-cli.js . --format pack --out ./auditor-evidence",
      "  node runnerproof-cli.js . --fix --resolve-remote",
      "",
      "Support: https://runnerproof.oriancy.com/support.html · support@oriancy.com",
      "",
    ].join("\n"),
    "utf8",
  );

  const soloZip = join(RELEASE_DIR, `runnerproof-solo-v${VERSION}.zip`);
  createDeterministicZip(soloStage, soloZip);

  // Team pack
  copyFileSync(cliPath, join(teamStage, "runnerproof-cli.js"));
  chmodSync(join(teamStage, "runnerproof-cli.js"), 0o755);
  copyFileSync(join(ROOT, "LICENSE"), join(teamStage, "LICENSE"));
  for (const name of readdirSync(join(ROOT, "team-pack")).sort()) {
    copyFileSync(join(ROOT, "team-pack", name), join(teamStage, name));
  }
  writeFileSync(
    join(teamStage, "README.txt"),
    [
      `RunnerProof Team — Org CI/CD Auditor & CRA/SOC 2 Pack (v${VERSION})`,
      "==============================================================",
      "100% local, zero-telemetry GitHub Actions supply-chain auditor (32 rules), SHA auto-pinner,",
      "multi-repo org scanner, and SOC 2 CC8.1 / SLSA v1.0 / EU CRA Art. 14 evidence pack.",
      "",
      "License keys accepted: RunnerProof Team (RNPR-*) OR Oriancy DevSecOps Quartet (ORIQ-*).",
      "",
      "Included:",
      "  - runnerproof-cli.js (zero-dep Node.js >= 20 CLI, 15 machine activations)",
      "  - 01-github-org-sha-policy-checklist.md",
      "  - 02-renovate.json & 02-dependabot.yml (pinDigests + 7-day anti-worm cooldown)",
      "  - 03-soc2-cc81-slsa-cra-control-matrix.md",
      "  - 04-ci-security-rfp-answers.md",
      "  - 05-runnerproof-gate.yml (GitHub Code Scanning SARIF PR Gate)",
      "",
      "Quickstart:",
      "  node runnerproof-cli.js activate RNPR-YOUR-LICENSE-KEY   # or ORIQ-YOUR-QUARTET-KEY",
      "  node runnerproof-cli.js --repos-dir ./org-repos --format pack --out ./auditor-evidence",
      "  node runnerproof-cli.js . --fix --resolve-remote",
      "",
      "Support: https://runnerproof.oriancy.com/support.html · support@oriancy.com",
      "",
    ].join("\n"),
    "utf8",
  );

  const teamZip = join(RELEASE_DIR, `runnerproof-team-v${VERSION}.zip`);
  createDeterministicZip(teamStage, teamZip);

  rmSync(soloStage, { recursive: true, force: true });
  rmSync(teamStage, { recursive: true, force: true });

  console.log(`${soloZip}  ${statSync(soloZip).size} bytes  sha256=${sha256File(soloZip)}`);
  console.log(`${teamZip}  ${statSync(teamZip).size} bytes  sha256=${sha256File(teamZip)}`);
}

build();
