import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import core from "../dist/core.cjs";

const SITE_DIR = path.resolve(process.cwd(), "site");

function loadBrowserBundle() {
  const code = fs.readFileSync(path.join(SITE_DIR, "runnerproof-bundle.js"), "utf8");
  let netCalls = 0;
  const blocked = () => {
    netCalls++;
    throw new Error("Network call forbidden in 0-egress checker");
  };
  const sandbox = {
    console,
    performance: globalThis.performance,
    TextEncoder: globalThis.TextEncoder,
    Uint8Array: globalThis.Uint8Array,
    crypto: globalThis.crypto,
    fetch: blocked,
    XMLHttpRequest: blocked,
    WebSocket: blocked,
  };
  sandbox.window = sandbox;
  sandbox.self = sandbox;
  sandbox.globalThis = sandbox;
  vm.runInNewContext(code, sandbox, { filename: "runnerproof-bundle.js" });
  return { rp: sandbox.RunnerProofScanner, getNetCalls: () => netCalls };
}

describe("RunnerProof Auto-Fix Diff & SARIF 2.1.0 Checker Parity", () => {
  it("autoFixWorkflow hardens VULNERABLE_EXAMPLE, pwnRequest, and supplyChainIoc from 0/100 to 100/100 on real re-scan", async () => {
    const { rp, getNetCalls } = loadBrowserBundle();
    assert.equal(typeof rp.autoFixWorkflow, "function");
    assert.equal(typeof core.autoFixWorkflow, "function");

    const js = fs.readFileSync(path.join(SITE_DIR, "checker-ui.js"), "utf8");
    const m = js.match(/const VULNERABLE_EXAMPLE = \{[\s\S]*?content: `([\s\S]*?)`,/);
    assert.ok(m, "Could not extract VULNERABLE_EXAMPLE");
    const vulnExample = m[1].replace(/\\\$\{/g, "${").replace(/\\\\n/g, "\\n");

    const cases = [
      { name: "VULNERABLE_EXAMPLE", file: ".github/workflows/pr-triage.yml", content: vulnExample },
      { name: "pwnRequest", file: rp.WORKFLOW_EXAMPLES.pwnRequest.file, content: rp.WORKFLOW_EXAMPLES.pwnRequest.content },
      { name: "supplyChainIoc", file: rp.WORKFLOW_EXAMPLES.supplyChainIoc.file, content: rp.WORKFLOW_EXAMPLES.supplyChainIoc.content },
    ];

    for (const tc of cases) {
      const before = rp.auditWorkflowYaml(tc.content, tc.file);
      assert.ok(before.score < 50, `Expected ${tc.name} score < 50, got ${before.score}`);
      assert.ok(before.findings.length >= 10);

      const fix = rp.autoFixWorkflow(tc.content, tc.file);
      assert.equal(fix.changed, true);
      assert.ok(fix.changes.length >= 5);
      assert.ok(fix.diffLines.some((d) => d.type === "removed"));
      assert.ok(fix.diffLines.some((d) => d.type === "added"));

      // Node & browser parity
      const nodeFix = core.autoFixWorkflow(tc.content, tc.file);
      assert.equal(nodeFix.patched, fix.patched);

      // Real re-scan on fixed output must hit 100/100 (0 findings, valid YAML)
      const after = rp.auditWorkflowYaml(fix.patched, tc.file);
      assert.equal(after.parseError, undefined, `YAML parse error after autoFix on ${tc.name}: ${after.parseError}`);
      assert.equal(
        after.findings.length,
        0,
        `Expected 0 findings after autoFix on ${tc.name}, remaining: ${after.findings.map((f) => f.ruleId + "@L" + f.line).join(", ")}`,
      );
      assert.equal(after.score, 100, `Expected 100/100 after autoFix on ${tc.name}, got ${after.score}`);

      // SARIF 2.1.0 check on before audit
      const sealed = await rp.auditWorkflowsSealed([{ file: tc.file, content: tc.content }]);
      const sarif = rp.exportSarif210(sealed);
      assert.equal(sarif.version, "2.1.0");
      assert.equal(sarif.runs[0].tool.driver.name, "RunnerProof");
      assert.equal(sarif.runs[0].results.length, sealed.findings.length);
    }

    assert.equal(getNetCalls(), 0, "0 network calls allowed");
  });

  it("checker.html exposes Auto-Fix Diff, Apply & Re-Scan, SARIF 2.1.0, Print Report, and /go/quartet link", () => {
    const html = fs.readFileSync(path.join(SITE_DIR, "checker.html"), "utf8");
    for (const token of [
      'id="load-ioc-btn"',
      'id="checker-preview-diff"',
      'id="checker-apply-fix"',
      'id="checker-copy-fixed"',
      'id="checker-download-sarif"',
      'id="checker-print-report"',
      'href="/go/quartet"',
    ]) {
      assert.ok(html.includes(token), `RunnerProof checker.html missing ${token}`);
    }

    const uiJs = fs.readFileSync(path.join(SITE_DIR, "checker-ui.js"), "utf8");
    assert.equal(uiJs.includes("innerHTML"), false, "RunnerProof checker-ui.js must never use innerHTML");

    const trivyPin = core.lookupKnownPin("aquasecurity/trivy-action@master");
    assert.deepEqual(trivyPin, { sha: "ed142fd0673e97e23eac54620cfb913e5ce36c25", tag: "v0.36.0" });
  });
});
