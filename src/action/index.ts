import { spawnSync } from "node:child_process";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

function getInput(name: string, fallback = ""): string {
  const envKey = `INPUT_${name.replace(/ /g, "_").toUpperCase()}`;
  const val = process.env[envKey];
  return val !== undefined && val.trim().length > 0 ? val.trim() : fallback;
}

function setOutput(name: string, value: string): void {
  const outPath = process.env.GITHUB_OUTPUT;
  if (!outPath) return;
  fs.appendFileSync(outPath, `${name}=${value}${os.EOL}`, "utf8");
}

function main(): void {
  const targetPath = getInput("path", ".");
  const failOn = getInput("fail-on", "error");
  const format = getInput("format", "text");
  const outFile = getInput("out", "");
  const sarifFile = getInput("sarif-file", "");
  const licenseKey = getInput("license-key", process.env.RUNNERPROOF_LICENSE_KEY || "");

  const cliScript = path.resolve(__dirname, "cli.js");
  const env: NodeJS.ProcessEnv = { ...process.env };
  if (licenseKey) {
    env.RUNNERPROOF_LICENSE_KEY = licenseKey;
  }

  // First run local JSON scan (0 network) to extract counts/score accurately
  const jsonRun = spawnSync(process.execPath, [cliScript, targetPath, "--format", "json"], {
    encoding: "utf8",
    env,
  });

  let findingsCount = 0;
  let score = 100;
  let grade = "A";
  if (jsonRun.status === 0 && jsonRun.stdout) {
    try {
      const parsed = JSON.parse(jsonRun.stdout) as {
        findings?: unknown[];
        totals?: { averageScore?: number; grade?: string };
      };
      findingsCount = Array.isArray(parsed.findings) ? parsed.findings.length : 0;
      if (parsed.totals?.averageScore !== undefined) score = parsed.totals.averageScore;
      if (parsed.totals?.grade) grade = parsed.totals.grade;
    } catch {
      // Ignore parse failure
    }
  }

  // Primary run with requested format / fail-on
  const effectiveFormat = sarifFile && licenseKey ? "sarif" : format;
  const effectiveOut = sarifFile && licenseKey ? sarifFile : outFile;

  const args = [cliScript, targetPath, "--format", effectiveFormat];
  if (effectiveOut) {
    args.push("--out", effectiveOut);
  }
  if (failOn && failOn !== "none") {
    args.push("--fail-on", failOn);
  }

  const result = spawnSync(process.execPath, args, {
    stdio: "inherit",
    env,
  });

  setOutput("findings-count", String(findingsCount));
  setOutput("score", String(score));
  setOutput("grade", grade);
  setOutput(
    "sarif-file",
    effectiveFormat === "sarif" && effectiveOut && fs.existsSync(path.resolve(effectiveOut))
      ? effectiveOut
      : "",
  );

  process.exit(result.status ?? 1);
}

main();
