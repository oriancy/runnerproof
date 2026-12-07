import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

test("RunnerProof scanner enforces PREVIEW_LINE_LIMIT = 3 on Pro exports & diff while preserving PR badge copy", () => {
  const js = fs.readFileSync(path.join(ROOT, "site", "scanner-ui.js"), "utf8");
  assert.ok(js.includes("const PREVIEW_LINE_LIMIT = 3"), "PREVIEW_LINE_LIMIT = 3 defined");
  assert.ok(js.includes("slicePreviewLines("), "slicePreviewLines helper used");
  assert.ok(js.includes('data-testid", "pro-export-gate"') || js.includes("pro-export-gate"), "pro-export-gate present");
  assert.ok(js.includes("diff-export-gate"), "diff preview gated to 3 lines when locked");
  assert.ok(!js.includes("mdLines.slice(0, 26)"), "old 26-line free dossier leak removed");
  assert.ok(js.includes("rp-copy-pr-badge"), "Copy README Badge & PR Security Summary intact");
  assert.ok(js.includes("OriancyUnlockProviders.runnerproof"), "dynamic local checklist provider registered");
});

test("waitlist.js v2 unlocks runnerproof-gha-hardening-checklist-2026.md via Blob & prefills Polar customer_email", () => {
  const code = fs.readFileSync(path.join(ROOT, "site", "waitlist.js"), "utf8");
  assert.ok(!code.includes("innerHTML"), "waitlist.js must not use innerHTML");
  const sandbox = {
    window: { location: { origin: "https://runnerproof.oriancy.com" } },
    URL,
    Blob,
  };
  sandbox.globalThis = sandbox;
  vm.runInNewContext(code, sandbox);

  const api = sandbox.OriancyWaitlist;
  const pack = api.resolvePack({ dataset: { product: "runnerproof", source: "runnerproof-home" } });
  assert.equal(pack.filename, "runnerproof-gha-hardening-checklist-2026.md");
  const polarUrl = api.buildPolarPrefillUrl(pack.polarUrl, "sec@acme.io", "runnerproof", "runnerproof-home");
  assert.ok(polarUrl.startsWith("https://buy.polar.sh/polar_cl_R1Dv8vy1a8cYwpaF0p3oyocRHiqEk0jpfm6Cu1Jpv4n"));
  assert.ok(polarUrl.includes("customer_email=sec%40acme.io"));
  const payload = api.buildChecklistPayload(pack, "sec@acme.io");
  assert.ok(payload.content.includes("CVE-2025-30066") && payload.content.includes("permissions"));
});
