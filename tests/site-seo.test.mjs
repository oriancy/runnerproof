import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import core from "../dist/core.cjs";

const { RULE_CATALOG } = core;
const SITE_DIR = path.resolve(process.cwd(), "site");

const SOLO_CTA = "https://buy.polar.sh/polar_cl_R1Dv8vy1a8cYwpaF0p3oyocRHiqEk0jpfm6Cu1Jpv4n";
const TEAM_CTA = "https://buy.polar.sh/polar_cl_0hOgebsvGIL4pPcvVWDS0m5LC7EIFxrVRcalc416Y0j";

function extractJsonLd(html) {
  const blocks = [];
  const re = /<script type="application\/ld\+json">([\s\S]*?)<\/script>/g;
  let m;
  while ((m = re.exec(html)) !== null) {
    const parsed = JSON.parse(m[1]); if (Array.isArray(parsed["@graph"])) { blocks.push(parsed, ...parsed["@graph"]); } else { blocks.push(parsed); }
  }
  return blocks;
}

describe("Site SEO Pages, Compliance Matrix & Internal Linking", () => {
  it("All 10 public site files exist", () => {
    const required = [
      "index.html",
      "github-actions-security-scanner.html",
      "github-actions-sha-pinning-checker.html",
      "pull-request-target-rce-checker.html",
      "eu-cra-cicd-compliance-2026.html",
      "support.html",
      "privacy.html",
      "sitemap.xml",
      "llms.txt",
      "robots.txt",
    ];
    for (const file of required) {
      assert.ok(fs.existsSync(path.join(SITE_DIR, file)), `Missing site/${file}`);
    }
  });

  it("pull-request-target-rce-checker.html has pre-loaded scanner, WebApplication + FAQPage JSON-LD, and Polar CTAs", () => {
    const html = fs.readFileSync(path.join(SITE_DIR, "pull-request-target-rce-checker.html"), "utf8");
    assert.ok(html.includes('data-default-example="pwnRequest"'));
    assert.ok(html.includes('<script src="/runnerproof-bundle.js"></script>'));
    assert.ok(html.includes('<script src="/scanner-ui.js"></script>'));
    assert.ok(html.includes('href="https://runnerproof.oriancy.com/pull-request-target-rce-checker.html"'));
    assert.ok(html.includes(SOLO_CTA));
    assert.ok(html.includes(TEAM_CTA));
    assert.ok(html.includes('href="https://oriancy.com/"'));

    const ld = extractJsonLd(html);
    assert.ok(ld.some((b) => b["@type"] === "WebApplication"));
    assert.ok(ld.some((b) => b["@type"] === "FAQPage" && Array.isArray(b.mainEntity) && b.mainEntity.length >= 3));
  });

  it("eu-cra-cicd-compliance-2026.html has embedded scanner, WebApplication + FAQPage JSON-LD, Polar CTAs, and exact 32-rule mapping", () => {
    const html = fs.readFileSync(path.join(SITE_DIR, "eu-cra-cicd-compliance-2026.html"), "utf8");
    assert.ok(html.includes('data-default-example="supplyChainIoc"'));
    assert.ok(html.includes('<script src="/runnerproof-bundle.js"></script>'));
    assert.ok(html.includes('<script src="/scanner-ui.js"></script>'));
    assert.ok(html.includes('href="https://runnerproof.oriancy.com/eu-cra-cicd-compliance-2026.html"'));
    assert.ok(html.includes("September 11, 2026"));
    assert.ok(html.includes(SOLO_CTA));
    assert.ok(html.includes(TEAM_CTA));
    assert.ok(html.includes('href="https://oriancy.com/"'));

    const ld = extractJsonLd(html);
    assert.ok(ld.some((b) => b["@type"] === "WebApplication"));
    assert.ok(ld.some((b) => b["@type"] === "FAQPage" && Array.isArray(b.mainEntity) && b.mainEntity.length >= 3));

    // Verify every rule GHA001-GHA032 appears in its own table row with exact EU CRA / SOC 2 / SLSA mapping
    const rowRe = /<tr>\s*<td><code>(GHA\d{3})<\/code><\/td>([\s\S]*?)<\/tr>/g;
    const rows = new Map();
    let m;
    while ((m = rowRe.exec(html)) !== null) {
      rows.set(m[1], m[2]);
    }
    assert.equal(rows.size, 32, "Expected all 32 rules in compliance matrix");

    for (const rule of RULE_CATALOG) {
      const row = rows.get(rule.id);
      assert.ok(row, `Missing compliance row for ${rule.id}`);
      const hasCra = rule.compliance.includes("EU CRA Art. 14");
      const hasCc81 = rule.compliance.includes("SOC 2 CC8.1");
      const hasCc68 = rule.compliance.includes("SOC 2 CC6.8");
      const hasSlsa = rule.compliance.includes("SLSA v1.0");
      assert.equal(row.includes("Art. 14"), hasCra, `${rule.id} EU CRA Art. 14 mismatch`);
      assert.equal(row.includes("CC8.1"), hasCc81, `${rule.id} SOC 2 CC8.1 mismatch`);
      assert.equal(row.includes("CC6.8"), hasCc68, `${rule.id} SOC 2 CC6.8 mismatch`);
      assert.equal(row.includes("SLSA v1.0"), hasSlsa, `${rule.id} SLSA v1.0 mismatch`);
    }
  });

  it("index.html, sitemap.xml, and llms.txt reference both new pages and https://oriancy.com/", () => {
    const indexHtml = fs.readFileSync(path.join(SITE_DIR, "index.html"), "utf8");
    const sitemap = fs.readFileSync(path.join(SITE_DIR, "sitemap.xml"), "utf8");
    const llms = fs.readFileSync(path.join(SITE_DIR, "llms.txt"), "utf8");

    for (const content of [indexHtml, sitemap, llms]) {
      assert.ok(content.includes("pull-request-target-rce-checker.html"));
      assert.ok(content.includes("eu-cra-cicd-compliance-2026.html"));
    }
    assert.ok(indexHtml.includes("https://oriancy.com/"));
    assert.ok(llms.includes("https://oriancy.com/"));
  });

  it("Wave 4 CVE & remediation guides exist with TechArticle + FAQPage JSON-LD, embedded scanner, Polar CTAs, Quartet links, and sitemap/llms/index coverage", () => {
    const QUARTET_SOLO = "https://buy.polar.sh/polar_cl_xiP6MgTNEa7FvtiUf53Vh8FB3UvMM1QYjR0mH0VbT6Y";
    const QUARTET_TEAM = "https://buy.polar.sh/polar_cl_hnJpkutnVnBghDVEi8mMHl9kWItLkTCf6kN440UiWh1";
    const guides = [
      "fix-tj-actions-changed-files-cve-2025-30066.html",
      "fix-github-actions-script-injection.html",
      "fix-github-actions-permissions-write-all.html",
      "github-actions-soc2-cc81-evidence-guide.html",
    ];
    const indexHtml = fs.readFileSync(path.join(SITE_DIR, "index.html"), "utf8");
    const sitemap = fs.readFileSync(path.join(SITE_DIR, "sitemap.xml"), "utf8");
    const llms = fs.readFileSync(path.join(SITE_DIR, "llms.txt"), "utf8");

    for (const file of guides) {
      const fullPath = path.join(SITE_DIR, file);
      assert.ok(fs.existsSync(fullPath), `Missing site/${file}`);
      const html = fs.readFileSync(fullPath, "utf8");
      assert.ok(html.includes(`<link rel="canonical" href="https://runnerproof.oriancy.com/${file}" />`), `Canonical mismatch in ${file}`);
      assert.ok(html.includes('<script src="/runnerproof-bundle.js"></script>'), `Missing bundle in ${file}`);
      assert.ok(html.includes('<script src="/scanner-ui.js"></script>'), `Missing scanner-ui in ${file}`);
      assert.ok(html.includes(SOLO_CTA), `Missing Solo CTA in ${file}`);
      assert.ok(html.includes(TEAM_CTA), `Missing Team CTA in ${file}`);
      assert.ok(html.includes(QUARTET_SOLO), `Missing Quartet Solo CTA in ${file}`);
      assert.ok(html.includes(QUARTET_TEAM), `Missing Quartet Team CTA in ${file}`);
      assert.ok(html.includes('data-cta="free-scan"'), `Missing hero free-scan CTA in ${file}`);
      assert.ok(html.includes('data-cta="paid-pro"'), `Missing hero paid-pro CTA in ${file}`);

      const ld = extractJsonLd(html);
      assert.ok(ld.some((b) => b["@type"] === "TechArticle"), `Missing TechArticle JSON-LD in ${file}`);
      assert.ok(ld.some((b) => b["@type"] === "FAQPage" && Array.isArray(b.mainEntity) && b.mainEntity.length >= 3), `Missing FAQPage JSON-LD in ${file}`);

      assert.ok(indexHtml.includes(file), `index.html missing link to ${file}`);
      assert.ok(sitemap.includes(`https://runnerproof.oriancy.com/${file}`), `sitemap.xml missing ${file}`);
      assert.ok(llms.includes(`https://runnerproof.oriancy.com/${file}`), `llms.txt missing ${file}`);
    }
  });
});
