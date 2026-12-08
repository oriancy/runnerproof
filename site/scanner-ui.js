(function () {
  "use strict";

  const rp = window.RunnerProofScanner;
  if (!rp) return;

  const yamlEl = document.getElementById("yaml-input");
  const filenameEl = document.getElementById("filename-input");
  const fileInputEl = document.getElementById("workflow-file-input");
  const dropZoneEl = document.getElementById("drop-zone");
  const runBtn = document.getElementById("run-scan-btn");
  const resultsEl = document.getElementById("scan-results");
  const diffEl = document.getElementById("yaml-diff-output");
  const diffMetaEl = document.getElementById("diff-meta");
  const downloadJsonBtn = document.getElementById("download-json-btn");
  const copyDiffBtn = document.getElementById("copy-diff-btn");

  const licenseInputEl = document.getElementById("polar-license-input");
  const licenseBtn = document.getElementById("validate-license-btn");
  const licenseStatusEl = document.getElementById("license-status");
  const proExportRowEl = document.getElementById("pro-export-row");
  const exportSarifBtn = document.getElementById("export-sarif-btn");
  const exportMdBtn = document.getElementById("export-md-btn");
  const exportCsvBtn = document.getElementById("export-csv-btn");
  const exportManifestBtn = document.getElementById("export-manifest-btn");
  const proPreviewEl = document.getElementById("pro-preview-shell");

  if (!yamlEl || !resultsEl) return;

  let lastAudit = null;
  let lastPatch = null;
  let proUnlocked = false;
  let uploadedBatch = [];
  let activePreviewTab = "sarif";

  const PREVIEW_LINE_LIMIT = 3;
  const POLAR_SOLO_URL = "https://buy.polar.sh/polar_cl_R1Dv8vy1a8cYwpaF0p3oyocRHiqEk0jpfm6Cu1Jpv4n";
  const POLAR_TEAM_URL = "https://buy.polar.sh/polar_cl_0hOgebsvGIL4pPcvVWDS0m5LC7EIFxrVRcalc416Y0j";
  const POLAR_QUARTET_URL = "https://buy.polar.sh/polar_cl_xiP6MgTNEa7FvtiUf53Vh8FB3UvMM1QYjR0mH0VbT6Y?discount_code=FOUNDING";

  function slicePreviewLines(fullText, maxLines) {
    const allLines = String(fullText || "").split("\n");
    const visible = allLines.slice(0, maxLines);
    const hiddenLines = Math.max(0, allLines.length - visible.length);
    return {
      previewText: visible.join("\n"),
      totalLines: allLines.length,
      hiddenLines,
    };
  }

  function renderDiffSection(patch) {
    if (!diffEl) return;
    const existingGate = diffEl.parentNode ? diffEl.parentNode.querySelector('[data-testid="diff-export-gate"]') : null;
    if (existingGate) existingGate.remove();

    if (patch && patch.changed && patch.unifiedDiff) {
      const sliced = proUnlocked
        ? { previewText: patch.unifiedDiff, totalLines: patch.unifiedDiff.split("\n").length, hiddenLines: 0 }
        : slicePreviewLines(patch.unifiedDiff, PREVIEW_LINE_LIMIT);
      diffEl.textContent = sliced.previewText;
      if (diffMetaEl) {
        const unresolvedNote =
          patch.unresolvedActions.length > 0
            ? ` · ${patch.unresolvedActions.length} custom/third-party action(s) require local CLI (--fix --resolve-remote): ${patch.unresolvedActions.join(", ")}`
            : "";
        const lockNote =
          !proUnlocked && sliced.hiddenLines > 0
            ? ` · Showing first ${PREVIEW_LINE_LIMIT} of ${sliced.totalLines} diff lines (+${sliced.hiddenLines} lines locked in browser preview)`
            : "";
        diffMetaEl.textContent = `${patch.changes.length} deterministic hardening edit(s) generated offline (curated official SHA snapshot ${rp.KNOWN_ACTIONS_SNAPSHOT_DATE})${unresolvedNote}${lockNote}`;
      }
      if (!proUnlocked && sliced.hiddenLines > 0 && diffEl.parentNode) {
        const gate = document.createElement("div");
        gate.className = "pro-gate-box";
        gate.setAttribute("data-testid", "diff-export-gate");

        const meta = document.createElement("div");
        meta.className = "pro-gate-meta";
        const span = document.createElement("span");
        const badge = document.createElement("span");
        badge.className = "pro-gate-badge";
        badge.textContent = "Pro Auto-Fix Diff";
        span.appendChild(badge);
        span.appendChild(
          document.createTextNode(
            `Showing first ${PREVIEW_LINE_LIMIT} of ${sliced.totalLines} unified YAML diff lines (${patch.changes.length} hardening edit(s)). +${sliced.hiddenLines} lines locked in browser preview.`
          )
        );
        meta.appendChild(span);
        gate.appendChild(meta);

        const actions = document.createElement("div");
        actions.className = "pro-gate-actions";
        const soloLink = document.createElement("a");
        soloLink.className = "btn btn-primary btn-sm";
        soloLink.href = POLAR_SOLO_URL;
        soloLink.rel = "noopener";
        soloLink.textContent = "Unlock Full Diff & CLI (--fix) — $49";
        const teamLink = document.createElement("a");
        teamLink.className = "btn btn-secondary btn-sm";
        teamLink.href = POLAR_TEAM_URL;
        teamLink.rel = "noopener";
        teamLink.textContent = "Pro Team (10 seats) — $99";
        actions.appendChild(soloLink);
        actions.appendChild(teamLink);
        gate.appendChild(actions);

        diffEl.parentNode.insertBefore(gate, diffEl.nextSibling);
      }
    } else {
      diffEl.textContent = "# No automated YAML diff needed for this workflow.";
      if (diffMetaEl) {
        diffMetaEl.textContent = "Workflow already passes automated SHA-pinning and permissions hardening.";
      }
    }
  }

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function downloadBlob(filename, content, mime) {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  async function runAudit() {
    const fileLabel = (filenameEl && filenameEl.value.trim()) || ".github/workflows/ci.yml";
    const inputs =
      uploadedBatch.length > 0
        ? uploadedBatch
        : [{ file: fileLabel, content: yamlEl.value }];

    lastAudit = await rp.auditWorkflowsSealed(inputs);
    lastPatch = rp.generateHardenedPatch(inputs[0].content, inputs[0].file);
    renderResults(lastAudit, lastPatch);
  }

  function renderResults(audit, patch) {
    const gradeClass = "grade-" + audit.totals.grade.toLowerCase();
    const firstWf = audit.files[0];

    let html = "";
    html += `<div class="summary-grid">`;
    html += `<div class="metric-box"><div class="metric-label">Security Score</div><div class="metric-val ${gradeClass}">${audit.totals.averageScore}/100 (${audit.totals.grade})</div></div>`;
    html += `<div class="metric-box"><div class="metric-label">Critical / Errors</div><div class="metric-val">${audit.totals.error}</div></div>`;
    html += `<div class="metric-box"><div class="metric-label">Warnings / Info</div><div class="metric-val">${audit.totals.warning} / ${audit.totals.info}</div></div>`;
    html += `<div class="metric-box"><div class="metric-label">Workflows Scanned</div><div class="metric-val">${audit.totals.files}</div></div>`;
    html += `</div>`;

    if (firstWf && firstWf.parseError) {
      html += `<div class="finding-card sev-error"><strong>YAML Parse Error:</strong> ${escapeHtml(firstWf.parseError)}</div>`;
    }

    if (firstWf && !firstWf.parseError) {
      const br = firstWf.blastRadius;
      html += `<div class="blast-grid">`;
      html += `<div class="blast-item"><strong>Triggers:</strong> ${escapeHtml(br.triggers.join(", ") || "none")}</div>`;
      html += `<div class="blast-item"><strong>Top Permissions:</strong> ${escapeHtml(br.topLevelPermissions)}</div>`;
      html += `<div class="blast-item"><strong>Unpinned Actions:</strong> ${br.unpinnedActions.length}</div>`;
      html += `<div class="blast-item"><strong>Supply-Chain IOCs:</strong> ${br.compromisedIocs.length > 0 ? escapeHtml(br.compromisedIocs.join(", ")) : "0 detected"}</div>`;
      html += `<div class="blast-item"><strong>Secrets Referenced:</strong> ${escapeHtml(br.referencedSecrets.join(", ") || "none")}</div>`;
      html += `<div class="blast-item"><strong>SHA-256 Report Seal:</strong> <code>${escapeHtml((audit.sha256 || "").slice(0, 16))}…</code></div>`;
      html += `</div>`;
    }

    html += `<div class="plg-share-bar" style="display:flex;flex-wrap:wrap;align-items:center;gap:10px;margin:12px 0 16px;">`;
    html += `<button type="button" class="btn btn-secondary btn-sm" id="rp-copy-pr-badge">Copy README Badge &amp; PR Security Summary</button>`;
    html += `<span id="rp-copy-pr-status" style="font-size:0.84rem;color:var(--ink-muted,#4b5563);" aria-live="polite"></span>`;
    html += `</div>`;

    if (audit.findings.length === 0 && (!firstWf || !firstWf.parseError)) {
      html += `<div class="finding-card" style="border-left-color: var(--green);">`;
      html += `<div class="finding-head"><span class="badge badge-pass">PASS · 0 FINDINGS</span><strong>Hardened workflow verified across all 32 rules (GHA001–GHA032)</strong></div>`;
      html += `<p class="finding-msg">Zero unpinned actions, zero 2025–2026 supply-chain IOCs, least-privilege permissions, and hardened checkout verified locally in-browser.</p>`;
      html += `</div>`;
    } else {
      html += `<div class="finding-list">`;
      for (const f of audit.findings) {
        const badgeCls = f.severity === "error" ? "badge-error" : f.severity === "warning" ? "badge-warning" : "badge-info";
        html += `<div class="finding-card sev-${f.severity}">`;
        html += `<div class="finding-head">`;
        html += `<span class="badge ${badgeCls}">${escapeHtml(f.severity)}</span>`;
        html += `<code>${escapeHtml(f.ruleId)}</code>`;
        html += `<strong>${escapeHtml(f.title)}</strong>`;
        html += `<span class="finding-meta">${escapeHtml(f.file)}:${f.line} · ${escapeHtml(f.cwe)}</span>`;
        html += `</div>`;
        html += `<p class="finding-msg">${escapeHtml(f.message)}</p>`;
        html += `<p class="finding-fix"><strong>Fix:</strong> ${escapeHtml(f.remediation)} <strong>Controls:</strong> ${escapeHtml(f.compliance.join(", "))}</p>`;
        html += `</div>`;
      }
      html += `</div>`;
    }

    resultsEl.innerHTML = html;

    const rpCopyBtn = document.getElementById("rp-copy-pr-badge");
    const rpCopyStatus = document.getElementById("rp-copy-pr-status");
    if (rpCopyBtn) {
      rpCopyBtn.addEventListener("click", async () => {
        const badgeColor = audit.totals.error === 0 ? "16a34a" : "d97706";
        const badgeMsg = audit.totals.error === 0 ? "SHA%20Pinned" : `${audit.totals.error}%20errors`;
        const topFinding = audit.findings[0]
          ? `${audit.findings[0].ruleId} — ${audit.findings[0].title}`
          : "0 findings across 32 GHA supply-chain rules";
        const md = [
          `[![RunnerProof CI](https://img.shields.io/badge/RunnerProof-${badgeMsg}-${badgeColor})](https://runnerproof.oriancy.com?utm_source=github&utm_medium=readme_badge)`,
          "",
          `### RunnerProof Supply-Chain Audit — Score ${audit.totals.averageScore}/100 (Grade ${audit.totals.grade})`,
          "| Severity | Count | Key Finding |",
          "| --- | ---: | --- |",
          `| Error / Critical | ${audit.totals.error} | ${audit.totals.error > 0 ? topFinding : "No compromised IOC or Pwn Request detected"} |`,
          `| Warning | ${audit.totals.warning} | ${audit.totals.warning > 0 && audit.totals.error === 0 ? topFinding : "—"} |`,
          `| Info | ${audit.totals.info} | ${audit.totals.files} workflow(s) audited locally |`,
          "",
          "*Scanned 100% locally (0 bytes uploaded) with [RunnerProof](https://runnerproof.oriancy.com?utm_source=pr_comment) · [All 32 Rules (`GHA001–GHA032`)](https://runnerproof.oriancy.com/rules.html)*",
        ].join("\n");
        try {
          await navigator.clipboard.writeText(md);
          if (rpCopyStatus) rpCopyStatus.textContent = "Copied README badge & PR Security Summary Markdown to clipboard.";
        } catch {
          if (rpCopyStatus) rpCopyStatus.textContent = "Clipboard unavailable — check browser clipboard permissions.";
        }
      });
    }

    renderDiffSection(patch);
    renderProPreview(audit);
  }

  async function renderProPreview(audit) {
    if (!proPreviewEl || !audit) return;
    proPreviewEl.hidden = false;

    const fullSarif = JSON.stringify(rp.exportSarif210(audit), null, 2);
    const fullMd = rp.exportAuditorMarkdown(audit, audit.sha256);
    const fullCsv = rp.exportFindingsCsv(audit);
    const fullManifest = await rp.buildManifestSha256({
      "runnerproof-auditor-dossier.md": fullMd,
      "runnerproof-findings.csv": fullCsv,
      "runnerproof.sarif": fullSarif + "\n",
    });

    const fullContent =
      activePreviewTab === "sarif"
        ? fullSarif
        : activePreviewTab === "dossier"
          ? fullMd
          : fullManifest;
    const sliced = proUnlocked
      ? { previewText: fullContent, totalLines: fullContent.split("\n").length, hiddenLines: 0 }
      : slicePreviewLines(fullContent, PREVIEW_LINE_LIMIT);

    proPreviewEl.innerHTML = "";

    const head = document.createElement("div");
    head.className = "pro-preview-head";
    const titleWrap = document.createElement("div");
    const h3 = document.createElement("h3");
    h3.textContent = proUnlocked
      ? "Preview Pro Output — Full Exports Unlocked"
      : "Preview Pro Output (First 3 Lines) — Generated Live from Your Scan";
    const sub = document.createElement("p");
    sub.className = "pro-preview-sub";
    sub.textContent =
      audit.totals.error > 0
        ? `${audit.totals.error} blocking error(s) detected — RunnerProof Pro CLI pins workflows to 40-char commit SHAs and exports full SARIF 2.1.0, EU CRA / SOC 2 CC8.1 dossier & SHA-256 manifest ($49 one-time).`
        : "Browser diagnostics above stay 100% free and instant. Full SARIF 2.1.0 exports, SOC 2 CC8.1 / EU CRA Art. 14 Markdown dossiers, and SHA-256 manifests are unlocked with RunnerProof Pro.";
    titleWrap.appendChild(h3);
    titleWrap.appendChild(sub);
    head.appendChild(titleWrap);
    proPreviewEl.appendChild(head);

    const tabs = document.createElement("div");
    tabs.className = "pro-preview-tabs";
    tabs.setAttribute("role", "tablist");
    const tabDefs = [
      { id: "sarif", label: "SARIF 2.1.0 (GitHub Code Scanning)" },
      { id: "dossier", label: "EU CRA / SOC 2 CC8.1 Dossier (.md)" },
      { id: "manifest", label: "MANIFEST.sha256 (Tamper-Evident Seal)" },
    ];
    for (const td of tabDefs) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "pro-tab-btn" + (activePreviewTab === td.id ? " is-active" : "");
      btn.setAttribute("role", "tab");
      btn.setAttribute("aria-selected", activePreviewTab === td.id ? "true" : "false");
      btn.setAttribute("data-pro-tab", td.id);
      btn.textContent = td.label;
      btn.addEventListener("click", () => {
        activePreviewTab = td.id;
        renderProPreview(lastAudit);
      });
      tabs.appendChild(btn);
    }
    proPreviewEl.appendChild(tabs);

    const pre = document.createElement("pre");
    pre.className = "pro-preview-code";
    pre.setAttribute("data-testid", "pro-preview-code");
    pre.textContent = sliced.previewText;
    proPreviewEl.appendChild(pre);

    const gateBox = document.createElement("div");
    gateBox.className = "pro-gate-box";
    gateBox.setAttribute("data-testid", "pro-export-gate");

    const gateMeta = document.createElement("div");
    gateMeta.className = "pro-gate-meta";
    const gateSummary = document.createElement("span");
    const gateBadge = document.createElement("span");
    gateBadge.className = "pro-gate-badge";
    gateBadge.textContent = proUnlocked ? "Pro Unlocked" : "Pro Export";
    gateSummary.appendChild(gateBadge);

    const tabLabel =
      activePreviewTab === "sarif"
        ? "SARIF 2.1.0"
        : activePreviewTab === "dossier"
          ? "EU CRA / SOC 2 CC8.1 Dossier"
          : "MANIFEST.sha256";
    const summaryCopy = proUnlocked
      ? `Showing all ${sliced.totalLines} ${tabLabel} lines (${audit.findings.length} findings). Use the Pro Export buttons below to download.`
      : `Showing first ${PREVIEW_LINE_LIMIT} of ${sliced.totalLines} ${tabLabel} lines (${audit.findings.length} findings across ${audit.totals.files} workflow(s)). +${sliced.hiddenLines} lines locked in browser preview.`;
    gateSummary.appendChild(document.createTextNode(summaryCopy));
    gateMeta.appendChild(gateSummary);
    gateBox.appendChild(gateMeta);

    const actions = document.createElement("div");
    actions.className = "pro-gate-actions";

    const soloA = document.createElement("a");
    soloA.className = "btn btn-primary btn-sm";
    soloA.href = POLAR_SOLO_URL;
    soloA.rel = "noopener";
    soloA.setAttribute("data-cta", "scanner-unlock-pro-49");
    soloA.textContent = "Unlock Full SARIF & Dossier — $49";

    const teamA = document.createElement("a");
    teamA.className = "btn btn-secondary btn-sm";
    teamA.href = POLAR_TEAM_URL;
    teamA.rel = "noopener";
    teamA.setAttribute("data-cta", "scanner-unlock-pro-99");
    teamA.textContent = "Pro Team (10 seats) — $99";

    const quartetA = document.createElement("a");
    quartetA.className = "btn btn-secondary btn-sm";
    quartetA.href = POLAR_QUARTET_URL;
    quartetA.rel = "noopener";
    quartetA.textContent = "All 4 DevSecOps Tools — $111.20 Founding (reg. $139)";

    actions.appendChild(soloA);
    actions.appendChild(teamA);
    actions.appendChild(quartetA);
    gateBox.appendChild(actions);

    const guarantee = document.createElement("p");
    guarantee.className = "pro-gate-guarantee";
    guarantee.textContent =
      "One-time payment via Polar.sh (no subscription) · Instant MoR VAT invoice · 14-day money-back guarantee · Includes offline CLI, GitHub Action & pre-commit hook.";
    gateBox.appendChild(guarantee);
    proPreviewEl.appendChild(gateBox);
  }

  function loadExample(key) {
    const ex = rp.WORKFLOW_EXAMPLES[key];
    if (!ex) return;
    uploadedBatch = [];
    yamlEl.value = ex.content;
    if (filenameEl) filenameEl.value = ex.file;
    runAudit();
  }

  function loadSnippet(snippetId, filenameOverride) {
    const tpl = document.getElementById(snippetId);
    if (!tpl) return;
    uploadedBatch = [];
    const text = tpl.content ? tpl.content.textContent : tpl.textContent || "";
    yamlEl.value = text.replace(/^\r?\n/, "").trimEnd();
    const fname = filenameOverride || tpl.getAttribute("data-filename") || ".github/workflows/ci.yml";
    if (filenameEl) filenameEl.value = fname;
    runAudit();
  }

  document.querySelectorAll("[data-example]").forEach((btn) => {
    btn.addEventListener("click", () => {
      loadExample(btn.getAttribute("data-example"));
    });
  });

  document.querySelectorAll("[data-snippet]").forEach((btn) => {
    btn.addEventListener("click", () => {
      loadSnippet(btn.getAttribute("data-snippet"), btn.getAttribute("data-filename"));
    });
  });

  if (runBtn) {
    runBtn.addEventListener("click", () => {
      uploadedBatch = [];
      runAudit();
    });
  }

  async function handleFiles(fileList) {
    const items = [];
    for (const file of Array.from(fileList)) {
      if (!/\.ya?ml$/i.test(file.name)) continue;
      const text = await file.text();
      items.push({ file: `.github/workflows/${file.name}`, content: text });
    }
    if (items.length === 0) return;
    uploadedBatch = items;
    yamlEl.value = items[0].content;
    if (filenameEl) filenameEl.value = items[0].file;
    runAudit();
  }

  if (fileInputEl) {
    fileInputEl.addEventListener("change", (e) => {
      if (e.target.files) handleFiles(e.target.files);
    });
  }

  if (dropZoneEl) {
    dropZoneEl.addEventListener("dragover", (e) => {
      e.preventDefault();
      dropZoneEl.classList.add("drag-active");
    });
    dropZoneEl.addEventListener("dragleave", () => {
      dropZoneEl.classList.remove("drag-active");
    });
    dropZoneEl.addEventListener("drop", (e) => {
      e.preventDefault();
      dropZoneEl.classList.remove("drag-active");
      if (e.dataTransfer && e.dataTransfer.files) {
        handleFiles(e.dataTransfer.files);
      }
    });
  }

  if (downloadJsonBtn) {
    downloadJsonBtn.addEventListener("click", () => {
      if (!lastAudit) return;
      downloadBlob("runnerproof-audit-summary.json", JSON.stringify(lastAudit, null, 2) + "\n", "application/json");
    });
  }

  if (copyDiffBtn) {
    copyDiffBtn.addEventListener("click", async () => {
      if (!lastPatch || !lastPatch.unifiedDiff) return;
      if (!proUnlocked) {
        copyDiffBtn.textContent = "Full Diff Locked — Unlock Pro ($49)";
        setTimeout(() => (copyDiffBtn.textContent = "Copy Hardened YAML Diff"), 2000);
        if (proPreviewEl && typeof proPreviewEl.scrollIntoView === "function") {
          proPreviewEl.scrollIntoView({ behavior: "smooth", block: "nearest" });
        }
        return;
      }
      try {
        await navigator.clipboard.writeText(lastPatch.unifiedDiff);
        copyDiffBtn.textContent = "Copied YAML Diff";
        setTimeout(() => (copyDiffBtn.textContent = "Copy Hardened YAML Diff"), 1600);
      } catch {
        downloadBlob("runnerproof-hardened.diff", lastPatch.unifiedDiff, "text/plain");
      }
    });
  }

  if (licenseBtn && licenseInputEl) {
    licenseBtn.addEventListener("click", async () => {
      const key = licenseInputEl.value.trim();
      if (!rp.isValidKeyFormat(key)) {
        if (licenseStatusEl) {
          licenseStatusEl.textContent = "Invalid format — RunnerProof Polar keys start with RNPR-.";
        }
        return;
      }
      if (licenseStatusEl) licenseStatusEl.textContent = "Validating key directly with Polar.sh Customer Portal API…";
      try {
        const res = await rp.validatePolarLicense(key);
        if (res.valid) {
          proUnlocked = true;
          if (licenseStatusEl) licenseStatusEl.textContent = "Pro license verified — Full diff, SARIF 2.1.0, Auditor Markdown, CSV & SHA-256 Manifest unlocked locally.";
          if (proExportRowEl) proExportRowEl.hidden = false;
          if (lastPatch) renderDiffSection(lastPatch);
          if (lastAudit) renderProPreview(lastAudit);
        } else {
          if (licenseStatusEl) licenseStatusEl.textContent = res.reason || "License key could not be verified.";
        }
      } catch {
        if (licenseStatusEl) licenseStatusEl.textContent = "Network error reaching api.polar.sh. Retry when online or use runnerproof-cli locally.";
      }
    });
  }

  if (exportSarifBtn) {
    exportSarifBtn.addEventListener("click", () => {
      if (!proUnlocked || !lastAudit) return;
      downloadBlob("runnerproof.sarif", JSON.stringify(rp.exportSarif210(lastAudit), null, 2) + "\n", "application/json");
    });
  }

  if (exportMdBtn) {
    exportMdBtn.addEventListener("click", () => {
      if (!proUnlocked || !lastAudit) return;
      downloadBlob("runnerproof-auditor-dossier.md", rp.exportAuditorMarkdown(lastAudit, lastAudit.sha256), "text/markdown");
    });
  }

  if (exportCsvBtn) {
    exportCsvBtn.addEventListener("click", () => {
      if (!proUnlocked || !lastAudit) return;
      downloadBlob("runnerproof-findings.csv", rp.exportFindingsCsv(lastAudit), "text/csv");
    });
  }

  if (exportManifestBtn) {
    exportManifestBtn.addEventListener("click", async () => {
      if (!proUnlocked || !lastAudit) return;
      const md = rp.exportAuditorMarkdown(lastAudit, lastAudit.sha256);
      const csv = rp.exportFindingsCsv(lastAudit);
      const sarif = JSON.stringify(rp.exportSarif210(lastAudit), null, 2) + "\n";
      const manifest = await rp.buildManifestSha256({
        "runnerproof-auditor-dossier.md": md,
        "runnerproof-findings.csv": csv,
        "runnerproof.sarif": sarif,
      });
      downloadBlob("MANIFEST.sha256", manifest, "text/plain");
    });
  }

  // Dynamic local checklist enrichment for waitlist.js v2 (0 bytes uploaded)
  window.OriancyUnlockProviders = window.OriancyUnlockProviders || {};
  window.OriancyUnlockProviders.runnerproof = ({ email, defaultPack }) => {
    const base = defaultPack.buildMarkdown();
    if (!lastAudit) {
      return `${base}\n\n---\nPrepared locally for: ${email}\n`;
    }
    const rules = Array.from(new Set((lastAudit.findings || []).map((f) => `${f.ruleId} (${f.title})`))).slice(0, 10);
    const summaryBlock = [
      "## Your Local Browser Scan Snapshot (0 Bytes Uploaded)",
      `- **Score**: ${lastAudit.totals.averageScore}/100 (Grade ${lastAudit.totals.grade})`,
      `- **Findings**: ${lastAudit.totals.error} error(s), ${lastAudit.totals.warning} warning(s), ${lastAudit.totals.info} info across ${lastAudit.totals.files} workflow(s)`,
      rules.length > 0 ? `- **Triggered Rules**: ${rules.join(", ")}` : "- **Triggered Rules**: None (PASS)",
      "",
    ].join("\n");
    return `${summaryBlock}${base}\n\n---\nPrepared locally for: ${email}\n`;
  };

  // Auto-load initial snippet or example on page boot (0 network requests!)
  const initialSnippet = document.body.getAttribute("data-initial-snippet");
  if (initialSnippet && document.getElementById(initialSnippet)) {
    loadSnippet(initialSnippet);
  } else {
    const defaultExample = document.body.getAttribute("data-default-example") || "pwnRequest";
    loadExample(defaultExample);
  }
})();
