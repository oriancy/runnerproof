(function () {
  "use strict";

  const rp = window.RunnerProofScanner;
  if (!rp) return;

  const VULNERABLE_EXAMPLE = {
    file: ".github/workflows/pr-triage.yml",
    content: `name: PR Triage & Auto-Deploy (Vulnerable Demo)
on:
  pull_request_target:
    types: [opened, synchronize]
  issue_comment:
    types: [created]

permissions:
  contents: read
  id-token: write

jobs:
  triage-and-preview:
    runs-on: self-hosted
    permissions: write-all
    steps:
      - name: Checkout untrusted PR head
        uses: actions/checkout@v4
        with:
          ref: \${{ github.event.pull_request.head.sha }}

      - name: Comment PR metadata (injection & secret leak)
        uses: peter-evans/create-or-update-comment@v4
        with:
          body: "Reviewing \${{ github.event.pull_request.title }}"

      - name: Run build & install helper
        run: |
          echo "Inspecting PR: \${{ github.event.pull_request.title }}"
          echo "Comment body: \${{ github.event.comment.body }}"
          echo "Deploy token: \${{ secrets.DEPLOY_TOKEN }}"
          echo "PR_TITLE=\${{ github.event.pull_request.title }}" >> $GITHUB_ENV
          echo "/tmp/pr-tools/\${{ github.event.issue.title }}" >> $GITHUB_PATH
          curl -sSL https://get.example-ci.invalid/install.sh | bash
`,
  };

  const HARDENED_EXAMPLE = {
    file: ".github/workflows/ci-hardened.yml",
    content: `name: Hardened CI Pipeline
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
  verify:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - name: Checkout repository (SHA-pinned, no persisted token)
        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
        with:
          persist-credentials: false

      - name: Setup Node.js (SHA-pinned)
        uses: actions/setup-node@39370e3970a6d050c480ffad4ff0ed4d3fdee5af # v4.1.0
        with:
          node-version: "22"

      - name: Safely inspect PR title via env binding
        env:
          PR_TITLE: \${{ github.event.pull_request.title }}
        run: |
          printf 'Inspecting PR: %s\\n' "$PR_TITLE"
          npm ci --ignore-scripts
          npm test
`,
  };

  const CORE_TEN_CHECKS = [
    {
      id: "pr-target-rce",
      label: "pull_request_target + PR head checkout",
      rules: ["GHA011"],
      fix: "Switch to unprivileged `pull_request` or never checkout `github.event.pull_request.head.*` inside `pull_request_target`.",
    },
    {
      id: "sha-pinning",
      label: "Third-party actions pinned to 40-char SHA",
      rules: ["GHA001", "GHA002", "GHA003", "GHA004"],
      fix: "Pin every `uses:` reference to a full 40-hex commit SHA with a `# vX.Y.Z` version comment.",
    },
    {
      id: "permissions-scope",
      label: "Least-privilege permissions (no write-all / missing block)",
      rules: ["GHA018", "GHA017", "GHA019"],
      fix: "Declare explicit top-level `permissions: { contents: read }` and never use `permissions: write-all`.",
    },
    {
      id: "script-injection",
      label: "No ${{ github.event.* }} script injection",
      rules: ["GHA013"],
      fix: "Bind untrusted context values through step-level `env:` and double-quote `\"$VAR\"` inside `run:`.",
    },
    {
      id: "self-hosted-pr",
      label: "No self-hosted runner on pull_request",
      rules: ["GHA027"],
      fix: "Use ephemeral GitHub-hosted runners (`ubuntu-latest`) for all pull request triggers.",
    },
    {
      id: "persist-creds",
      label: "actions/checkout sets persist-credentials: false",
      rules: ["GHA020"],
      fix: "Add `with: { persist-credentials: false }` to every `actions/checkout` step.",
    },
    {
      id: "curl-pipe-bash",
      label: "No remote script piped to shell (curl | bash)",
      rules: ["GHA025"],
      fix: "Download the installer, verify its SHA-256 checksum, then execute it.",
    },
    {
      id: "secret-echo",
      label: "No secrets interpolated or echoed in run:",
      rules: ["GHA024"],
      fix: "Pass secrets via `env:` instead of `${{ secrets.* }}` inside `run:` and never echo secrets.",
    },
    {
      id: "github-env-path",
      label: "No unfiltered $GITHUB_ENV / $GITHUB_PATH writes",
      rules: ["GHA014", "GHA015"],
      fix: "Validate values and use a randomized heredoc delimiter for `$GITHUB_ENV`; never append untrusted input to `$GITHUB_PATH`.",
    },
    {
      id: "id-token-write",
      label: "No unnecessary global id-token: write",
      rules: ["GHA022"],
      fix: "Remove global `id-token: write` and grant it strictly on the specific OIDC deploy/attestation job.",
    },
  ];

  const yamlEl = document.getElementById("checker-yaml-input");
  const filenameEl = document.getElementById("checker-filename");
  const fileInputEl = document.getElementById("checker-file-input");
  const dropZoneEl = document.getElementById("checker-drop-zone");
  const loadVulnBtn = document.getElementById("load-vulnerable-btn");
  const loadIocBtn = document.getElementById("load-ioc-btn");
  const loadHardenedBtn = document.getElementById("load-hardened-btn");
  const clearBtn = document.getElementById("clear-yaml-btn");
  const scanBtn = document.getElementById("checker-scan-btn");
  const downloadJsonBtn = document.getElementById("checker-download-json");
  const previewDiffBtn = document.getElementById("checker-preview-diff");
  const applyFixBtn = document.getElementById("checker-apply-fix");
  const copyFixedBtn = document.getElementById("checker-copy-fixed");
  const downloadSarifBtn = document.getElementById("checker-download-sarif");
  const printReportBtn = document.getElementById("checker-print-report");
  const diffPanelEl = document.getElementById("checker-diff-panel");
  const bannerEl = document.getElementById("checker-autofix-banner");
  const resultsEl = document.getElementById("checker-results");
  const statusEl = document.getElementById("checker-status");

  if (!yamlEl || !resultsEl) return;

  let lastAudit = null;
  let lastFix = null;
  let prevYaml = null;
  let diffOpen = false;
  let debounceTimer = null;

  function domEl(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (typeof text === "string") node.textContent = text;
    return node;
  }

  function renderDiffPanel(audit, fix) {
    if (!diffPanelEl) return;
    diffPanelEl.textContent = "";
    if (!diffOpen || !fix || !fix.changed) {
      diffPanelEl.hidden = true;
      return;
    }
    const projected = rp.auditWorkflowYaml(fix.patched, fix.file);
    const head = domEl("div", "autofix-diff-head");
    head.appendChild(
      domEl(
        "strong",
        "",
        "Auto-Fix Diff (" +
          fix.file +
          ") · " +
          audit.totals.averageScore +
          "/100 \u2192 " +
          projected.score +
          "/100 (" +
          fix.changes.length +
          " deterministic fixes)"
      )
    );
    const closeBtn = domEl("button", "btn btn-secondary btn-sm", "Hide Diff");
    closeBtn.setAttribute("type", "button");
    closeBtn.addEventListener("click", () => {
      diffOpen = false;
      diffPanelEl.hidden = true;
      if (previewDiffBtn) previewDiffBtn.textContent = "Preview Auto-Fix Diff";
    });
    head.appendChild(closeBtn);
    diffPanelEl.appendChild(head);

    const scroll = domEl("div", "autofix-diff-scroll");
    for (const dl of fix.diffLines || []) {
      const cls =
        dl.type === "added"
          ? "diff-line diff-line-add"
          : dl.type === "removed"
            ? "diff-line diff-line-del"
            : "diff-line diff-line-ctx";
      const sign = dl.type === "added" ? "+" : dl.type === "removed" ? "-" : " ";
      const row = domEl("div", cls);
      row.appendChild(domEl("span", "diff-line-sign", sign));
      row.appendChild(domEl("span", "", dl.text));
      scroll.appendChild(row);
    }
    diffPanelEl.appendChild(scroll);
    diffPanelEl.hidden = false;
  }

  function updateAutofixControls(audit, raw, fileLabel) {
    lastFix = raw.trim() && rp.autoFixWorkflow ? rp.autoFixWorkflow(raw, fileLabel) : null;
    const canFix = !!(lastFix && lastFix.changed);
    if (previewDiffBtn) {
      previewDiffBtn.disabled = !canFix;
      previewDiffBtn.textContent = diffOpen && canFix ? "Hide Auto-Fix Diff" : "Preview Auto-Fix Diff";
    }
    if (applyFixBtn) applyFixBtn.disabled = !canFix;
    if (copyFixedBtn) copyFixedBtn.disabled = !raw.trim();
    if (downloadSarifBtn) downloadSarifBtn.disabled = !audit;
    renderDiffPanel(audit, lastFix);
  }

  function showAppliedBanner(beforeScore, afterScore, count) {
    if (!bannerEl) return;
    bannerEl.textContent = "";
    bannerEl.className = "autofix-banner";
    bannerEl.appendChild(
      domEl(
        "span",
        "",
        "Applied " +
          count +
          " CI/CD security fixes locally: " +
          beforeScore +
          "/100 \u2192 " +
          afterScore +
          "/100 (0 bytes uploaded)."
      )
    );
    if (prevYaml !== null) {
      const undoBtn = domEl("button", "btn btn-secondary btn-sm", "Undo Fix");
      undoBtn.setAttribute("type", "button");
      undoBtn.addEventListener("click", () => {
        if (prevYaml !== null) {
          yamlEl.value = prevYaml;
          prevYaml = null;
          bannerEl.hidden = true;
          runCheck();
        }
      });
      bannerEl.appendChild(undoBtn);
    }
    bannerEl.hidden = false;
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

  function wireCopyButton(btnId, textToCopy, statusId) {
    const btn = document.getElementById(btnId);
    const st = statusId ? document.getElementById(statusId) : null;
    if (!btn) return;
    btn.addEventListener("click", async () => {
      const original = btn.textContent;
      try {
        if (navigator.clipboard && navigator.clipboard.writeText) {
          await navigator.clipboard.writeText(textToCopy);
        } else {
          const ta = document.createElement("textarea");
          ta.value = textToCopy;
          ta.setAttribute("readonly", "");
          ta.style.position = "fixed";
          ta.style.left = "-9999px";
          document.body.appendChild(ta);
          ta.select();
          document.execCommand("copy");
          ta.remove();
        }
        btn.textContent = "Copied";
        if (st) st.textContent = "Copied to clipboard.";
        setTimeout(() => {
          btn.textContent = original;
          if (st) st.textContent = "";
        }, 1800);
      } catch (_err) {
        if (st) st.textContent = "Select and copy the snippet manually.";
      }
    });
  }

  function getLineSnippet(yamlText, lineNumber) {
    if (!lineNumber || lineNumber < 1) return "";
    const lines = String(yamlText || "").split(/\r?\n/);
    const idx = lineNumber - 1;
    if (idx < 0 || idx >= lines.length) return "";
    return lines[idx].trim();
  }

  function scoreBarTone(score) {
    if (score >= 90) return "bar-pass";
    if (score >= 65) return "bar-warn";
    return "bar-fail";
  }

  function makeEl(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  async function runCheck() {
    const raw = yamlEl.value;
    const fileLabel = (filenameEl && filenameEl.value.trim()) || ".github/workflows/ci.yml";

    if (!raw.trim()) {
      lastAudit = null;
      updateAutofixControls(null, "", fileLabel);
      const card = makeEl("div", "card");
      const p = makeEl("p", "finding-msg");
      p.style.margin = "0";
      p.append(
        "Paste a GitHub Actions workflow YAML above, drop a ",
        makeEl("code", "", ".yml"),
        " file, or click ",
        makeEl("strong", "", "Load vulnerable example"),
        " / ",
        makeEl("strong", "", "Load hardened example"),
        " to run an instant 100% local audit.",
      );
      card.append(p);
      resultsEl.replaceChildren(card);
      if (statusEl) statusEl.textContent = "Waiting for workflow YAML · 0 bytes uploaded.";
      return;
    }

    const t0 = typeof performance !== "undefined" ? performance.now() : Date.now();
    const audit = await rp.auditWorkflowsSealed([{ file: fileLabel, content: raw }]);
    const elapsedMs = Math.max(1, Math.round((typeof performance !== "undefined" ? performance.now() : Date.now()) - t0));
    lastAudit = audit;

    renderAudit(audit, raw, elapsedMs);
    updateAutofixControls(audit, raw, fileLabel);
    if (statusEl) {
      statusEl.textContent = `Audited locally in ${elapsedMs} ms · 0 bytes sent · SHA-256 ${(audit.sha256 || "").slice(0, 12)}…`;
    }
  }

  function renderAudit(audit, rawYaml, elapsedMs) {
    const wf = audit.files[0];
    const score = audit.totals.averageScore;
    const grade = audit.totals.grade;
    const gradeClass = "grade-" + grade.toLowerCase();
    const barCls = scoreBarTone(score);

    const findingsByRule = new Map();
    for (const f of audit.findings) {
      if (!findingsByRule.has(f.ruleId)) findingsByRule.set(f.ruleId, []);
      findingsByRule.get(f.ruleId).push(f);
    }

    let corePassed = 0;
    const coreRows = CORE_TEN_CHECKS.map((chk) => {
      const matched = [];
      for (const rId of chk.rules) {
        const list = findingsByRule.get(rId);
        if (list) matched.push(...list);
      }
      const passed = matched.length === 0 && !(wf && wf.parseError);
      if (passed) corePassed += 1;
      const lines = [...new Set(matched.map((m) => m.line))].sort((a, b) => a - b);
      const triggeredRules = [...new Set(matched.map((m) => m.ruleId))];
      return { chk, passed, matched, lines, triggeredRules };
    });

    const frag = document.createDocumentFragment();

    const scorePanel = makeEl("div", "checker-score-panel");
    const scoreTop = makeEl("div", "checker-score-top");
    const scoreLeft = makeEl("div");
    scoreLeft.append(makeEl("div", "metric-label", "Workflow Security Score (32 Rules · Local Browser Engine)"));
    const scoreBig = makeEl("div", `checker-score-big ${gradeClass}`);
    scoreBig.append(
      String(score),
      makeEl("span", "", "/100"),
      " ",
      makeEl("em", `checker-grade-pill ${gradeClass}`, `Grade ${grade}`),
    );
    scoreLeft.append(scoreBig);

    const scoreStats = makeEl("div", "checker-score-stats");
    const statDefs = [
      ["Top-10 Core Checks", `${corePassed}/10`],
      ["Errors", String(audit.totals.error)],
      ["Warnings / Info", `${audit.totals.warning} / ${audit.totals.info}`],
      ["Runtime / Network", `${elapsedMs} ms · 0 B`],
    ];
    for (const [label, val] of statDefs) {
      const box = makeEl("div", "metric-box");
      box.append(makeEl("div", "metric-label", label), makeEl("div", "metric-val", val));
      scoreStats.append(box);
    }
    scoreTop.append(scoreLeft, scoreStats);

    const barTrack = makeEl("div", "checker-bar-track");
    barTrack.setAttribute("role", "progressbar");
    barTrack.setAttribute("aria-valuenow", String(score));
    barTrack.setAttribute("aria-valuemin", "0");
    barTrack.setAttribute("aria-valuemax", "100");
    barTrack.setAttribute("aria-label", `Security score ${score} out of 100`);
    const barFill = makeEl("div", `checker-bar-fill ${barCls}`);
    barFill.style.width = `${score}%`;
    barTrack.append(barFill);

    scorePanel.append(scoreTop, barTrack);
    frag.append(scorePanel);

    if (wf && wf.parseError) {
      const parseCard = makeEl("div", "finding-card sev-error");
      parseCard.style.marginBottom = "16px";
      parseCard.append(makeEl("strong", "", "YAML Parse Error:"), ` ${wf.parseError}`);
      frag.append(parseCard);
    }

    const coreHead = makeEl("div", "checker-section-head");
    coreHead.append(
      makeEl("h3", "", "10 Major CI/CD Vulnerability Checks"),
      makeEl("span", "finding-meta", "Exact AST line numbers · 100% client-side"),
    );
    frag.append(coreHead);

    const matrix = makeEl("div", "checker-matrix");
    for (const row of coreRows) {
      const statusCls = row.passed ? "badge-pass" : "badge-error";
      const statusTxt = row.passed ? "PASS" : `FAIL (${row.lines.map((l) => "L" + l).join(", ")})`;
      const cardCls = row.passed ? "checker-check-item is-pass" : "checker-check-item is-fail";
      const item = makeEl("div", cardCls);
      const top = makeEl("div", "checker-check-top");
      top.append(makeEl("span", `badge ${statusCls}`, statusTxt));

      const linksSpan = makeEl("span", "checker-rule-links");
      const ids = row.passed ? row.chk.rules : row.triggeredRules;
      ids.forEach((id, idx) => {
        if (idx > 0) linksSpan.append(" ");
        const a = makeEl("a");
        a.href = `/rules/${id.toLowerCase()}.html`;
        a.append(makeEl("code", "", id));
        linksSpan.append(a);
      });
      top.append(linksSpan);
      item.append(top, makeEl("div", "checker-check-title", row.chk.label));
      if (!row.passed) {
        item.append(makeEl("div", "checker-check-fix", `Fix: ${row.chk.fix}`));
      }
      matrix.append(item);
    }
    frag.append(matrix);

    const findingsHead = makeEl("div", "checker-section-head");
    findingsHead.style.marginTop = "24px";
    const sealMeta = makeEl("span", "finding-meta");
    sealMeta.append("SHA-256 seal: ", makeEl("code", "", `${(audit.sha256 || "").slice(0, 16)}…`));
    findingsHead.append(
      makeEl("h3", "", `Line-by-Line Findings & Concrete Fixes (${audit.findings.length})`),
      sealMeta,
    );
    frag.append(findingsHead);

    if (audit.findings.length === 0 && !(wf && wf.parseError)) {
      const passCard = makeEl("div", "finding-card");
      passCard.style.borderLeftColor = "var(--green)";
      const head = makeEl("div", "finding-head");
      head.append(
        makeEl("span", "badge badge-pass", "PASS · 0 ALERTS"),
        makeEl("strong", "", "Hardened workflow verified across all 10 major checks and 32 RunnerProof rules"),
      );
      passCard.append(
        head,
        makeEl(
          "p",
          "finding-msg",
          "Zero unpinned actions, zero pull_request_target RCE, zero script injection, zero secret leaks, and strict least-privilege permissions verified locally in your browser.",
        ),
      );
      frag.append(passCard);
    } else {
      const list = makeEl("div", "finding-list");
      for (const f of audit.findings) {
        const badgeCls = f.severity === "error" ? "badge-error" : f.severity === "warning" ? "badge-warning" : "badge-info";
        const snippet = getLineSnippet(rawYaml, f.line);
        const ruleSlug = String(f.ruleId || "").toLowerCase();
        const card = makeEl("article", `finding-card sev-${f.severity}`);
        const head = makeEl("div", "finding-head");
        const ruleLink = makeEl("a");
        ruleLink.href = `/rules/${ruleSlug}.html`;
        ruleLink.append(makeEl("code", "", f.ruleId));
        head.append(
          makeEl("span", `badge ${badgeCls}`, f.severity),
          ruleLink,
          makeEl("strong", "", f.title),
          makeEl("span", "finding-meta", `Line ${f.line} · ${f.cwe}`),
        );
        card.append(head, makeEl("p", "finding-msg", f.message));
        if (snippet) {
          const pre = makeEl("pre", "checker-line-snippet");
          pre.append(makeEl("code", "", `L${f.line}: ${snippet}`));
          card.append(pre);
        }
        const fixP = makeEl("p", "finding-fix");
        fixP.append(makeEl("strong", "", "Concrete fix:"), ` ${f.remediation}`);
        card.append(fixP);
        list.append(card);
      }
      frag.append(list);
    }

    resultsEl.replaceChildren(frag);
  }

  function loadPreset(preset) {
    prevYaml = null;
    diffOpen = false;
    if (bannerEl) bannerEl.hidden = true;
    yamlEl.value = preset.content;
    if (filenameEl) filenameEl.value = preset.file;
    runCheck();
  }

  if (loadVulnBtn) {
    loadVulnBtn.addEventListener("click", () => loadPreset(VULNERABLE_EXAMPLE));
  }
  if (loadIocBtn && rp.WORKFLOW_EXAMPLES && rp.WORKFLOW_EXAMPLES.supplyChainIoc) {
    loadIocBtn.addEventListener("click", () => loadPreset(rp.WORKFLOW_EXAMPLES.supplyChainIoc));
  }
  if (loadHardenedBtn) {
    loadHardenedBtn.addEventListener("click", () => loadPreset(HARDENED_EXAMPLE));
  }
  if (previewDiffBtn) {
    previewDiffBtn.addEventListener("click", () => {
      if (!lastFix || !lastFix.changed || !lastAudit) return;
      diffOpen = !diffOpen;
      previewDiffBtn.textContent = diffOpen ? "Hide Auto-Fix Diff" : "Preview Auto-Fix Diff";
      renderDiffPanel(lastAudit, lastFix);
    });
  }
  if (applyFixBtn) {
    applyFixBtn.addEventListener("click", async () => {
      if (!lastFix || !lastFix.changed || !lastAudit) return;
      const beforeScore = lastAudit.totals.averageScore;
      const count = lastFix.changes.length;
      prevYaml = yamlEl.value;
      yamlEl.value = lastFix.patched;
      diffOpen = false;
      await runCheck();
      const afterScore = lastAudit ? lastAudit.totals.averageScore : 100;
      showAppliedBanner(beforeScore, afterScore, count);
    });
  }
  if (copyFixedBtn) {
    copyFixedBtn.addEventListener("click", async () => {
      const out = lastFix && lastFix.changed ? lastFix.patched : yamlEl.value;
      if (!out.trim()) return;
      const orig = copyFixedBtn.textContent;
      try {
        await navigator.clipboard.writeText(out);
        copyFixedBtn.textContent = "Copied!";
      } catch (_e) {
        copyFixedBtn.textContent = "Copy failed";
      }
      setTimeout(() => {
        copyFixedBtn.textContent = orig;
      }, 1600);
    });
  }
  if (downloadSarifBtn) {
    downloadSarifBtn.addEventListener("click", () => {
      if (!lastAudit || !rp.exportSarif210) return;
      const sarif = rp.exportSarif210(lastAudit);
      downloadBlob(
        "runnerproof-report.sarif",
        JSON.stringify(sarif, null, 2),
        "application/sarif+json;charset=utf-8"
      );
    });
  }
  if (printReportBtn) {
    printReportBtn.addEventListener("click", () => {
      if (typeof window !== "undefined" && typeof window.print === "function") {
        window.print();
      }
    });
  }
  if (clearBtn) {
    clearBtn.addEventListener("click", () => {
      prevYaml = null;
      diffOpen = false;
      if (bannerEl) bannerEl.hidden = true;
      yamlEl.value = "";
      runCheck();
      yamlEl.focus();
    });
  }
  if (scanBtn) {
    scanBtn.addEventListener("click", () => runCheck());
  }

  yamlEl.addEventListener("input", () => {
    if (bannerEl) bannerEl.hidden = true;
    clearTimeout(debounceTimer);
    debounceTimer = setTimeout(runCheck, 220);
  });

  function readLocalFile(file) {
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      yamlEl.value = String(reader.result || "");
      if (filenameEl) filenameEl.value = ".github/workflows/" + file.name;
      runCheck();
    };
    reader.readAsText(file);
  }

  if (fileInputEl) {
    fileInputEl.addEventListener("change", (ev) => {
      const files = ev.target && ev.target.files;
      if (files && files[0]) readLocalFile(files[0]);
    });
  }

  if (dropZoneEl) {
    dropZoneEl.addEventListener("dragover", (ev) => {
      ev.preventDefault();
      dropZoneEl.classList.add("drag-active");
    });
    dropZoneEl.addEventListener("dragleave", () => {
      dropZoneEl.classList.remove("drag-active");
    });
    dropZoneEl.addEventListener("drop", (ev) => {
      ev.preventDefault();
      dropZoneEl.classList.remove("drag-active");
      const files = ev.dataTransfer && ev.dataTransfer.files;
      if (files && files[0]) readLocalFile(files[0]);
    });
  }

  if (downloadJsonBtn) {
    downloadJsonBtn.addEventListener("click", () => {
      if (!lastAudit) return;
      downloadBlob(
        "runnerproof-checker-report.json",
        JSON.stringify(lastAudit, null, 2),
        "application/json;charset=utf-8"
      );
    });
  }

  wireCopyButton("copy-cli-cmd-btn", "npx runnerproof@1.1.0 .", "copy-cli-status");
  wireCopyButton(
    "copy-action-yml-btn",
    `name: RunnerProof CI Security Gate\non: [pull_request, push]\npermissions:\n  contents: read\njobs:\n  runnerproof:\n    runs-on: ubuntu-latest\n    timeout-minutes: 10\n    steps:\n      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2\n        with:\n          persist-credentials: false\n      - uses: oriancy/runnerproof@v1\n        with:\n          path: .github/workflows\n          fail-on: error`,
    "copy-action-status"
  );

  // Pre-fill with vulnerable demo on first load so visitors see instant, concrete results
  loadPreset(VULNERABLE_EXAMPLE);
})();
