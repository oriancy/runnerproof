import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import core from "../dist/core.cjs";

const { auditWorkflowYaml, generateHardenedPatch, RULE_CATALOG } = core;

const CLI_PATH = path.resolve(process.cwd(), "dist/cli.js");

describe("Built-in 3 Browser Examples & CLI Integration", () => {
  it("Hardened Clean example produces 0 findings and 100/100 Grade A", () => {
    const clean = `name: Hardened CI Pipeline
on:
  pull_request:
    branches: [main]
  push:
    branches: [main]

permissions:
  contents: read

concurrency:
  group: \${{ github.workflow }}-\${{ github.ref }}
  cancel-in-progress: true

jobs:
  test-and-build:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
        with:
          persist-credentials: false
      - uses: actions/setup-node@39370e3970a6d050c480ffad7ff0ed4d3fdee5af # v4.1.0
        with:
          node-version: "22"
      - name: Install & Test
        run: |
          npm ci --ignore-scripts
          npm test
      - name: Upload build output
        uses: actions/upload-artifact@b4b15b8c7c6ac21ea08fcf65892d2ee8f75cf882 # v4.4.3
        with:
          name: dist-bundle
          path: dist/
          retention-days: 7
`;
    const res = auditWorkflowYaml(clean, ".github/workflows/ci-hardened.yml");
    assert.equal(res.findings.length, 0);
    assert.equal(res.score, 100);
    assert.equal(res.grade, "A");
  });

  it("CLI audits a local temp repo in JSON mode and returns SHA-256 seal", () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "rp-cli-"));
    const wfDir = path.join(tmp, ".github", "workflows");
    fs.mkdirSync(wfDir, { recursive: true });
    fs.writeFileSync(
      path.join(wfDir, "ci.yml"),
      `name: Demo\non: push\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - uses: tj-actions/changed-files@v45\n`,
    );

    try {
      const stdout = execFileSync(process.execPath, [CLI_PATH, tmp, "--format", "json"], {
        encoding: "utf8",
      });
      const parsed = JSON.parse(stdout);
      assert.equal(parsed.tool, "RunnerProof");
      assert.equal(parsed.totals.files, 1);
      assert.ok(parsed.findings.some((f) => f.ruleId === "GHA001"));
      assert.ok(parsed.findings.some((f) => f.ruleId === "GHA007"));
      assert.ok(parsed.findings.some((f) => f.ruleId === "GHA017"));
      assert.ok(/^[0-9a-f]{64}$/.test(parsed.sha256));
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("CLI --dry-run outputs unified YAML diff without modifying file on disk", () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "rp-dry-"));
    const wfDir = path.join(tmp, ".github", "workflows");
    fs.mkdirSync(wfDir, { recursive: true });
    const wfFile = path.join(wfDir, "ci.yml");
    const orig = `name: Demo\non: push\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n`;
    fs.writeFileSync(wfFile, orig);

    try {
      const stdout = execFileSync(process.execPath, [CLI_PATH, tmp, "--dry-run"], {
        encoding: "utf8",
      });
      assert.ok(stdout.includes("--- a/"));
      assert.ok(stdout.includes("11bd71901bbe5b1630ceea73d27597364c9af683"));
      assert.equal(fs.readFileSync(wfFile, "utf8"), orig);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("CLI enforces Pro license gate on --format sarif when unlicensed", () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "rp-gate-"));
    const wfDir = path.join(tmp, ".github", "workflows");
    fs.mkdirSync(wfDir, { recursive: true });
    fs.writeFileSync(path.join(wfDir, "ci.yml"), "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n");

    try {
      let exitCode = 0;
      try {
        execFileSync(process.execPath, [CLI_PATH, tmp, "--format", "sarif"], {
          encoding: "utf8",
          env: { ...process.env, HOME: tmp, RUNNERPROOF_LICENSE_KEY: "" },
          stdio: "pipe",
        });
      } catch (err) {
        exitCode = err.status;
      }
      assert.equal(exitCode, 2);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("CLI --fail-on error returns exit code 1 when errors exist", () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "rp-fail-"));
    const wfDir = path.join(tmp, ".github", "workflows");
    fs.mkdirSync(wfDir, { recursive: true });
    fs.writeFileSync(path.join(wfDir, "ci.yml"), "on: push\npermissions: write-all\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n");

    try {
      let exitCode = 0;
      try {
        execFileSync(process.execPath, [CLI_PATH, tmp, "--fail-on", "error"], {
          encoding: "utf8",
          stdio: "pipe",
        });
      } catch (err) {
        exitCode = err.status;
      }
      assert.equal(exitCode, 1);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("Every rule in RULE_CATALOG has non-empty title, summary, remediation, pillar", () => {
    assert.equal(RULE_CATALOG.length, 32);
    for (const r of RULE_CATALOG) {
      assert.ok(r.title.length > 10);
      assert.ok(r.summary.length > 20);
      assert.ok(r.remediation.length > 15);
      assert.ok(r.pillar.length > 3);
    }
    const patchCheck = generateHardenedPatch("on: push\npermissions:\n  contents: read\n", "ci.yml");
    assert.equal(patchCheck.changed, false);
  });

  it("Pwn Request example triggers GHA011, GHA013, GHA014, GHA018, GHA025, GHA026, GHA027, GHA029", () => {
    const pwn = `name: PR Auto-Comment & Build
on:
  pull_request_target:
    types: [opened, synchronize]
permissions: write-all
jobs:
  verify-pr:
    runs-on: self-hosted
    steps:
      - uses: actions/checkout@v4
        with:
          ref: \${{ github.event.pull_request.head.sha }}
      - name: Greet PR author
        run: |
          echo "Inspecting PR: \${{ github.event.pull_request.title }}"
          echo "PR_TITLE=\${{ github.event.pull_request.title }}" >> $GITHUB_ENV
          curl -sSL https://get.example-tool.io/install.sh | bash
          npx untrusted-linter
      - name: Upload workspace
        uses: actions/upload-artifact@v4
        with:
          name: debug-bundle
          path: .
          retention-days: 90
`;
    const res = auditWorkflowYaml(pwn, ".github/workflows/pr-labeler.yml");
    const ids = new Set(res.findings.map((f) => f.ruleId));
    for (const expected of ["GHA001", "GHA011", "GHA013", "GHA014", "GHA018", "GHA020", "GHA025", "GHA026", "GHA027", "GHA028", "GHA029"]) {
      assert.ok(ids.has(expected), `Expected ${expected} in Pwn Request example`);
    }
    assert.equal(res.grade, "F");
  });

  it("Supply-Chain IOC example triggers GHA007, GHA008, GHA017, GHA023, GHA024, GHA030, GHA031", () => {
    const ioc = `name: Release & Changed Files Audit
on:
  push:
    branches: [main]
jobs:
  deploy:
    runs-on: ubuntu-latest
    env:
      AWS_ACCESS_KEY_ID: \${{ secrets.AWS_ACCESS_KEY_ID }}
    steps:
      - uses: actions/checkout@v4
      - uses: tj-actions/changed-files@v45
      - uses: reviewdog/action-setup@v1
      - run: |
          echo "Using token \${{ secrets.DEPLOY_TOKEN }}"
          npm publish
`;
    const res = auditWorkflowYaml(ioc, ".github/workflows/release-supply-chain.yml");
    const ids = new Set(res.findings.map((f) => f.ruleId));
    for (const expected of ["GHA001", "GHA007", "GHA008", "GHA017", "GHA020", "GHA023", "GHA024", "GHA028", "GHA030", "GHA031"]) {
      assert.ok(ids.has(expected), `Expected ${expected} in Supply-Chain IOC example`);
    }
    assert.ok(res.blastRadius.compromisedIocs.length >= 2);
  });

  it("Blast radius accurately records triggers, secrets, unpinned actions, and self-hosted runners", () => {
    const wf = `on: [pull_request, push]\npermissions:\n  contents: read\nconcurrency:\n  group: g\njobs:\n  j1:\n    runs-on: [self-hosted, linux]\n    timeout-minutes: 10\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          persist-credentials: false\n      - run: echo ok\n        env:\n          TOK: \${{ secrets.MY_SECRET }}\n`;
    const res = auditWorkflowYaml(wf, "wf.yml");
    assert.deepEqual(res.blastRadius.triggers, ["pull_request", "push"]);
    assert.equal(res.blastRadius.hasUntrustedTrigger, true);
    assert.equal(res.blastRadius.usesSelfHosted, true);
    assert.deepEqual(res.blastRadius.referencedSecrets, ["MY_SECRET"]);
    assert.deepEqual(res.blastRadius.unpinnedActions, ["actions/checkout@v4"]);
  });

  it("GHA001 allows local ./ actions without flagging unpinned SHA", () => {
    const wf = `on: push\npermissions:\n  contents: read\nconcurrency:\n  group: g\njobs:\n  j1:\n    runs-on: ubuntu-latest\n    timeout-minutes: 10\n    steps:\n      - uses: ./.github/actions/local-helper\n`;
    const res = auditWorkflowYaml(wf, "local.yml");
    assert.equal(res.findings.length, 0);
  });

  it("GHA017 passes when every job declares job-level permissions even without top-level permissions", () => {
    const wf = `on: push\nconcurrency:\n  group: g\njobs:\n  j1:\n    permissions:\n      contents: read\n    runs-on: ubuntu-latest\n    timeout-minutes: 10\n    steps:\n      - run: echo ok\n`;
    const res = auditWorkflowYaml(wf, "job-perms.yml");
    assert.equal(res.findings.some((f) => f.ruleId === "GHA017"), false);
  });

  it("GHA029 passes on clean dist/ upload with retention-days <= 30", () => {
    const wf = `on: push\npermissions:\n  contents: read\nconcurrency:\n  group: g\njobs:\n  j1:\n    runs-on: ubuntu-latest\n    timeout-minutes: 10\n    steps:\n      - uses: actions/upload-artifact@b4b15b8c7c6ac21ea08fcf65892d2ee8f75cf882 # v4.4.3\n        with:\n          path: dist/\n          retention-days: 14\n`;
    const res = auditWorkflowYaml(wf, "artifact.yml");
    assert.equal(res.findings.length, 0);
  });

  it("GHA007 allows post-incident tj-actions/changed-files >= v46.0.1 pinned to 40-char SHA", () => {
    const wf = `on: push\npermissions:\n  contents: read\nconcurrency:\n  group: g\njobs:\n  j1:\n    runs-on: ubuntu-latest\n    timeout-minutes: 10\n    steps:\n      - uses: tj-actions/changed-files@2f7c5bfce28377bc069a65ba478de0a74aa0ca32 # v46.0.1\n`;
    const res = auditWorkflowYaml(wf, "tj-fixed.yml");
    assert.equal(res.findings.some((f) => f.ruleId === "GHA007"), false);
  });

  it("GHA008 detects known compromised reviewdog SHA 639252259a29368088446c50563930381228666a", () => {
    const wf = `on: push\npermissions:\n  contents: read\nconcurrency:\n  group: g\njobs:\n  j1:\n    runs-on: ubuntu-latest\n    timeout-minutes: 10\n    steps:\n      - uses: reviewdog/action-setup@639252259a29368088446c50563930381228666a # v1\n`;
    const res = auditWorkflowYaml(wf, "rd-ioc.yml");
    assert.equal(res.findings.some((f) => f.ruleId === "GHA008"), true);
  });

  it("GHA012 detects workflow_run with gh run download", () => {
    const wf = `on:\n  workflow_run:\n    workflows: [PR]\n    types: [completed]\npermissions:\n  contents: read\njobs:\n  j1:\n    runs-on: ubuntu-latest\n    timeout-minutes: 10\n    steps:\n      - run: gh run download 12345\n`;
    const res = auditWorkflowYaml(wf, "wr.yml");
    assert.equal(res.findings.some((f) => f.ruleId === "GHA012"), true);
  });

  it("GHA026 flags pip install without == and passes with pinned requirement", () => {
    const bad = `on: push\npermissions:\n  contents: read\nconcurrency:\n  group: g\njobs:\n  j1:\n    runs-on: ubuntu-latest\n    timeout-minutes: 10\n    steps:\n      - run: pip install requests\n`;
    const good = `on: push\npermissions:\n  contents: read\nconcurrency:\n  group: g\njobs:\n  j1:\n    runs-on: ubuntu-latest\n    timeout-minutes: 10\n    steps:\n      - run: pip install requests==2.32.3\n`;
    assert.equal(auditWorkflowYaml(bad, "p.yml").findings.some((f) => f.ruleId === "GHA026"), true);
    assert.equal(auditWorkflowYaml(good, "p.yml").findings.some((f) => f.ruleId === "GHA026"), false);
  });

  it("GHA025 flags wget | sh and passes regular curl download", () => {
    const bad = `on: push\npermissions:\n  contents: read\nconcurrency:\n  group: g\njobs:\n  j1:\n    runs-on: ubuntu-latest\n    timeout-minutes: 10\n    steps:\n      - run: wget -qO- https://example.com/run.sh | sh\n`;
    const good = `on: push\npermissions:\n  contents: read\nconcurrency:\n  group: g\njobs:\n  j1:\n    runs-on: ubuntu-latest\n    timeout-minutes: 10\n    steps:\n      - run: curl -fsSLO https://example.com/tool.tar.gz\n`;
    assert.equal(auditWorkflowYaml(bad, "w.yml").findings.some((f) => f.ruleId === "GHA025"), true);
    assert.equal(auditWorkflowYaml(good, "w.yml").findings.some((f) => f.ruleId === "GHA025"), false);
  });
});
