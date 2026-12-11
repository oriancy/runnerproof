import { describe, it } from "node:test";
import assert from "node:assert/strict";
import core from "../dist/core.cjs";

const {
  auditWorkflowsSealed,
  generateHardenedPatch,
  exportSarif210,
  exportAuditorMarkdown,
  exportFindingsCsv,
  escapeCsvCell,
  buildManifestSha256,
  sha256Hex,
  validatePolarLicense,
  activatePolarLicense,
  isWithinOfflineGrace,
  isValidKeyFormat,
  POLAR_ORGANIZATION_ID,
} = core;

const SAMPLE_VULNERABLE = `name: Vulnerable CI
on:
  pull_request:
    branches: [main]

permissions: write-all

jobs:
  ci:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
      - uses: tj-actions/changed-files@v45
      - run: echo "=CMD|' /C calc'!A0"
`;

describe("Auto-Pinner & Hardened YAML Diff", () => {
  it("pins known actions to 40-char SHAs, downgrades write-all, adds persist-credentials: false", () => {
    const patch = generateHardenedPatch(SAMPLE_VULNERABLE, ".github/workflows/ci.yml");
    assert.equal(patch.changed, true);
    assert.ok(patch.patched.includes("actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2"));
    assert.ok(patch.patched.includes("actions/setup-node@39370e3970a6d050c480ffad4ff0ed4d3fdee5af # v4.1.0"));
    assert.ok(patch.patched.includes("persist-credentials: false"));
    assert.ok(!patch.patched.includes("permissions: write-all"));
    assert.ok(patch.patched.includes("contents: read"));
    assert.ok(patch.unifiedDiff.includes("--- a/.github/workflows/ci.yml"));
    assert.ok(patch.unifiedDiff.includes("+++ b/.github/workflows/ci.yml"));
    assert.ok(patch.unresolvedActions.includes("tj-actions/changed-files@v45"));
  });

  it("inserts top-level permissions when missing and is idempotent on second run", () => {
    const noPerms = `on: push\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n`;
    const first = generateHardenedPatch(noPerms, ".github/workflows/build.yml");
    assert.equal(first.changed, true);
    assert.ok(first.patched.includes("permissions:\n  contents: read"));
    const second = generateHardenedPatch(first.patched, ".github/workflows/build.yml");
    assert.equal(second.changed, false);
    assert.equal(second.unifiedDiff, "");
  });

  it("uses custom external SHA resolver when provided", () => {
    const custom = `on: push\npermissions:\n  contents: read\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: acme/custom-action@v2\n`;
    const patch = generateHardenedPatch(custom, "ci.yml", (repo, ref) => {
      if (repo === "acme/custom-action" && ref === "v2") {
        return { sha: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", tag: "v2.3.1" };
      }
      return null;
    });
    assert.equal(patch.changed, true);
    assert.ok(patch.patched.includes("acme/custom-action@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa # v2.3.1"));
    assert.equal(patch.unresolvedActions.length, 0);
  });
});

describe("Exporters — SARIF 2.1.0, Markdown Dossier, CSV Anti-Injection & SHA-256 Manifest", () => {
  it("exports valid SARIF 2.1.0 with 32 rules and mapped findings", async () => {
    const audit = await auditWorkflowsSealed([
      { file: ".github/workflows/ci.yml", content: SAMPLE_VULNERABLE },
    ]);
    assert.ok(audit.sha256 && /^[0-9a-f]{64}$/.test(audit.sha256));

    const sarif = exportSarif210(audit);
    assert.equal(sarif.version, "2.1.0");
    assert.equal(sarif.$schema, "https://json.schemastore.org/sarif-2.1.0.json");
    assert.equal(sarif.runs.length, 1);
    assert.equal(sarif.runs[0].tool.driver.name, "RunnerProof");
    assert.equal(sarif.runs[0].tool.driver.rules.length, 32);
    assert.ok(sarif.runs[0].results.length >= 4);
    assert.ok(sarif.runs[0].results.some((r) => r.ruleId === "GHA007"));
  });

  it("neutralizes CSV formula injection (=, +, -, @, tab, CR)", async () => {
    assert.equal(escapeCsvCell("=SUM(A1:A2)"), "'=SUM(A1:A2)");
    assert.equal(escapeCsvCell("+1+2"), "'+1+2");
    assert.equal(escapeCsvCell("-cmd"), "'-cmd");
    assert.equal(escapeCsvCell("@evil"), "'@evil");
    assert.equal(escapeCsvCell("normal, text"), '"normal, text"');

    const audit = await auditWorkflowsSealed([
      { file: "=evil.yml", content: SAMPLE_VULNERABLE },
    ]);
    const csv = exportFindingsCsv(audit);
    assert.ok(csv.startsWith("File,Line,RuleID,Severity,Pillar,CWE,ComplianceControls,IOCRef,Title,Message,Remediation\n"));
    assert.ok(csv.includes("'=evil.yml"));
  });

  it("produces Auditor Markdown Dossier & valid MANIFEST.sha256", async () => {
    const audit = await auditWorkflowsSealed([
      { file: ".github/workflows/ci.yml", content: SAMPLE_VULNERABLE },
    ]);
    const md = exportAuditorMarkdown(audit, audit.sha256);
    assert.ok(md.includes("EU CRA Art. 14"));
    assert.ok(md.includes("SOC 2 CC8.1"));
    assert.ok(md.includes("SLSA v1.0"));
    assert.ok(md.includes("ISO 27001 A.8.25"));
    assert.ok(md.includes(audit.sha256));

    const manifest = await buildManifestSha256({
      "audit-report.md": md,
      "findings.csv": exportFindingsCsv(audit),
    });
    const expectedHash = await sha256Hex(md);
    assert.ok(manifest.includes(`${expectedHash}  audit-report.md`));
  });
});

describe("Polar.sh License Validation (Mocked, Zero Backend)", () => {
  it("validates RNPR-* and ORIQ-* key format and rejects invalid prefix", async () => {
    assert.equal(isValidKeyFormat("RNPR-ABCD-1234-EFGH"), true);
    assert.equal(isValidKeyFormat("ORIQ-ABCD-1234-EFGH"), true);
    assert.equal(isValidKeyFormat("STKG-ABCD-1234-EFGH"), false);

    const res = await validatePolarLicense("BAD-KEY", undefined, async () => {
      throw new Error("Should not call network on invalid prefix");
    });
    assert.equal(res.valid, false);
    assert.equal(res.statusCode, 400);

    const quartetRes = await validatePolarLicense("ORIQ-QUARTET-9999-XXXX", undefined, async (_url, init) => {
      const parsed = JSON.parse(init.body);
      assert.equal(parsed.key, "ORIQ-QUARTET-9999-XXXX");
      assert.equal(parsed.organization_id, POLAR_ORGANIZATION_ID);
      return {
        ok: true,
        status: 200,
        async json() {
          return { status: "granted", expires_at: null };
        },
      };
    });
    assert.equal(quartetRes.valid, true);
    const quartetAct = await activatePolarLicense("ORIQ-QUARTET-9999-XXXX", "ci-runner", async () => ({
      ok: true,
      status: 200,
      async json() {
        return { id: "act_oriq_rp", license_key: { status: "granted", expires_at: null } };
      },
    }));
    assert.equal(quartetAct.activationId, "act_oriq_rp");
  });

  it("validates active RNPR-* license against Polar Customer Portal endpoint", async () => {
    let capturedUrl = "";
    let capturedBody = "";
    const mockFetch = async (url, init) => {
      capturedUrl = url;
      capturedBody = init.body;
      return {
        ok: true,
        status: 200,
        async json() {
          return { status: "granted", expires_at: null };
        },
      };
    };

    const res = await validatePolarLicense("RNPR-TEST-9999-XXXX", undefined, mockFetch);
    assert.equal(res.valid, true);
    assert.equal(res.statusCode, 200);
    assert.equal(capturedUrl, "https://api.polar.sh/v1/customer-portal/license-keys/validate");
    assert.ok(capturedBody.includes(POLAR_ORGANIZATION_ID));
  });

  it("rejects revoked or expired Polar license and enforces 14-day offline grace", async () => {
    const revokedFetch = async () => ({
      ok: true,
      status: 200,
      async json() {
        return { status: "revoked", expires_at: null };
      },
    });
    const res = await validatePolarLicense("RNPR-REVOKED-1234", undefined, revokedFetch);
    assert.equal(res.valid, false);

    const activated = await activatePolarLicense("RNPR-ACTIVE-1234", "mac-studio", async () => ({
      ok: true,
      status: 200,
      async json() {
        return { id: "act_123", license_key: { status: "active", expires_at: null } };
      },
    }));
    assert.equal(activated.activationId, "act_123");
    assert.equal(isWithinOfflineGrace(activated, activated.lastVerifiedAt + 1000), true);
    assert.equal(isWithinOfflineGrace(activated, activated.lastVerifiedAt + 15 * 86400 * 1000), false);
  });
});
