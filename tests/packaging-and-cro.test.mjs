import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import YAML from "yaml";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

test("action.yml and .pre-commit-hooks.yaml are valid Marketplace/pre-commit YAML", () => {
  const action = YAML.parse(fs.readFileSync(path.join(ROOT, "action.yml"), "utf8"));
  assert.ok(action.name && action.description);
  assert.ok(action.branding?.icon && action.branding?.color);
  assert.equal(action.runs?.using, "node20");
  assert.equal(action.runs?.main, "dist/action.js");
  assert.ok(fs.existsSync(path.join(ROOT, "dist", "action.js")), "dist/action.js must exist");
  assert.ok(action.inputs?.path && action.inputs?.["fail-on"] && action.inputs?.["license-key"]);
  assert.ok(action.outputs?.["findings-count"] && action.outputs?.["sarif-file"]);

  const hooks = YAML.parse(fs.readFileSync(path.join(ROOT, ".pre-commit-hooks.yaml"), "utf8"));
  assert.ok(Array.isArray(hooks) && hooks.length >= 1);
  assert.equal(hooks[0].id, "runnerproof");
  assert.equal(hooks[0].language, "node");
});

test("site/index.html includes live Preview Pro Output, Expense Email, comparison & clean vendor note", () => {
  const html = fs.readFileSync(path.join(ROOT, "site", "index.html"), "utf8");
  const js = fs.readFileSync(path.join(ROOT, "site", "scanner-ui.js"), "utf8");
  assert.ok(html.includes('id="pro-preview-shell"'), "index.html has pro-preview-shell");
  assert.ok(js.includes("Preview Pro Output"), "scanner-ui.js renders Preview Pro Output");
  assert.ok(html.includes("Expense Email"), "index.html includes Expense Email CTA");
  assert.ok(html.includes("mailto:?subject="), "Expense Email uses pre-filled mailto:");
  assert.ok(!html.includes("StackBlueprint storefront"), "no confusing StackBlueprint storefront label");
  assert.ok(!html.includes("upload-sarif@v3"), "no unpinned upload-sarif@v3 in site snippets");
  assert.ok(html.includes("FOUNDING") && html.includes("$111.20") && html.includes("$39.20"), "index.html displays FOUNDING -20% launch promo");
  assert.ok(html.includes("https://stackguard.oriancy.com/checker.html"), "index.html cross-links to StackGuard checker");
  const checker = fs.readFileSync(path.join(ROOT, "site", "checker.html"), "utf8");
  assert.ok(checker.includes("FOUNDING") && checker.includes("https://stackguard.oriancy.com/checker.html"), "checker.html includes FOUNDING promo and StackGuard checker cross-link");

  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, "package.json"), "utf8"));
  assert.equal(pkg.author, "Oriancy");
  assert.equal(pkg.publishConfig?.access, "public");
});
