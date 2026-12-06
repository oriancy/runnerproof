# RunnerProof — Organic Launch & GTM Pack (0 € · Zero AI Slop)

- **Live URL**: `https://runnerproof.oriancy.com/`
- **GitHub (MIT Core)**: `https://github.com/sebastienborne42/runnerproof`
- **32-Rule Catalog**: `https://runnerproof.oriancy.com/github-actions-security-scanner.html`
- **SHA Pinning & IOC Checker**: `https://runnerproof.oriancy.com/github-actions-sha-pinning-checker.html`
- **Solo CLI ($49 one-time)**: `https://buy.polar.sh/polar_cl_R1Dv8vy1a8cYwpaF0p3oyocRHiqEk0jpfm6Cu1Jpv4n`
- **Team & CRA/SOC 2 Pack ($99 one-time)**: `https://buy.polar.sh/polar_cl_0hOgebsvGIL4pPcvVWDS0m5LC7EIFxrVRcalc416Y0j`

---

## 1. Hacker News — Show HN (J+1)

- **Title (75 chars <= 80 chars limit)**:
  `Show HN: RunnerProof – 0-upload browser GitHub Actions supply-chain auditor`
- **URL**: `https://runnerproof.oriancy.com/`
- **Author Comment**:

> Hi HN,
>
> After `tj-actions/changed-files` (CVE-2025-30066), `reviewdog/action-setup` (CVE-2025-30154), GhostAction, and Shai-Hulud, we kept running into the same friction when auditing private `.github/workflows/*.yml` files for SMB SaaS teams:
>
> - `zizmor` (Rust) and `pinact` (Go) are great open-source CLIs, and we happily recommend them if you want to install and wire multiple binaries locally.
> - On the other hand, commercial private-repo CI/CD scanners require GitHub App OAuth access to your org and jump straight to $3,780–$30,000+/year.
>
> So we built **RunnerProof** (`https://runnerproof.oriancy.com/`): a 100% client-side browser auditor (zero uploads, zero GitHub App OAuth, verifiable `0` network requests during scans in DevTools) covering 32 deterministic YAML AST rules (`GHA001–GHA032`):
>
> 1. Full 40-char SHA pinning (`GHA001–GHA006`), including truncated hashes, reusable workflows, and Docker image digests.
> 2. 2025–2026 supply-chain IOC retro-scanner (`GHA007–GHA010`): `tj-actions/changed-files`, `reviewdog/action-setup`, GhostAction `curl`/base64 exfil patterns, and Shai-Hulud unattended runner / C2 sink indicators.
> 3. Pwn Requests & injection (`GHA011–GHA016`): `pull_request_target` + PR head checkout RCE, `workflow_run` artifact execution, `${{ github.event.* }}` shell injection, `$GITHUB_ENV` / `$GITHUB_PATH` poisoning, and cache poisoning.
> 4. `GITHUB_TOKEN` least privilege, OIDC vs static cloud keys, self-hosted PR runners, and SOC 2 CC8.1 / SLSA v1.0 / EU CRA Art. 14 mappings (`GHA017–GHA032`).
>
> The MIT core engine & CLI are open source on GitHub (`https://github.com/sebastienborne42/runnerproof` — dogfooded in our own CI with `0` findings), and the browser auditor, offline hardened YAML diff, and SHA-256 JSON summary are free with no login or email gate. To keep it sustainable without subscriptions or SaaS telemetry, a one-time paid CLI (`$49` Solo / `$99` Team) adds local `git ls-remote` SHA auto-pinning across private/public repos, SARIF 2.1.0 for GitHub Code Scanning, and sealed SOC 2 CC8.1 / EU CRA Art. 14 auditor binders (`MANIFEST.sha256`).
>
> Happy to hear feedback on false positives, edge-case YAML expressions, or rules you'd add next.

---

## 2. `r/devops` (J+2)

- **Title**: `I built a 0-upload browser auditor for .github/workflows/*.yml (32 rules: tj-actions/GhostAction IOCs, pull_request_target RCE, 40-char SHA diff)`
- **Body**:

> Most CI/CD security scanners either ask for GitHub App OAuth permissions on private repos or require setting up multiple Rust/Go binaries just to triage a workflow file.
>
> I put together **RunnerProof** (`https://runnerproof.oriancy.com/`) to run a deterministic 32-rule YAML AST audit (`GHA001–GHA032`) completely inside your browser (`0` bytes uploaded, `0` outbound network calls during scans—check DevTools Network tab).
>
> What it checks immediately on paste or drag-and-drop:
> - Unpinned tags (`@v4`, `@main`), truncated SHAs, reusable workflows, and mutable `docker://` tags
> - Known 2025–2026 supply-chain IOCs (`tj-actions/changed-files` CVE-2025-30066, `reviewdog/action-setup` CVE-2025-30154, GhostAction secret exfil, Shai-Hulud runner persistence)
> - `pull_request_target` + PR head checkout RCE, `${{ github.event.* }}` script injection, `$GITHUB_ENV`/`$GITHUB_PATH` poisoning
> - `permissions: write-all`, missing `persist-credentials: false`, `secrets: inherit`, static AWS/GCP keys, self-hosted runners on PRs, and missing `timeout-minutes`
>
> It also outputs an offline unified YAML diff to pin common official actions + downgrade `write-all` + add `persist-credentials: false`.
>
> Full 32-rule breakdown: `https://runnerproof.oriancy.com/github-actions-security-scanner.html`. Feedback on any false positives in complex matrix/reusable workflows is very welcome.

---

## 3. `r/github` (J+4)

- **Title**: `Free zero-upload GitHub Actions SHA pinning & CVE-2025-30066 (tj-actions) workflow checker`
- **Body**:

> If you're auditing repositories before turning on GitHub's *"Require actions to be pinned to a full-length commit SHA"* org policy, I built a free client-side checker that runs entirely in the browser with zero GitHub OAuth:
>
> `https://runnerproof.oriancy.com/github-actions-sha-pinning-checker.html`
>
> Drop one or more `.github/workflows/*.yml` files in to flag:
> - Mutable `@v*` / `@main` action tags and truncated commit hashes
> - Pinned 40-char SHAs missing inline `# vX.Y.Z` comments (so Renovate/Dependabot updates stay readable)
> - Vulnerable `tj-actions/changed-files` (`< v46.0.1` or compromised SHA) and `reviewdog/action-setup` references
> - Missing `permissions:` blocks and `actions/checkout` without `persist-credentials: false`
>
> Generates a copy-paste unified YAML diff offline (zero requests sent). For full org-wide private repo pinning via local `git ls-remote` + SARIF 2.1.0, there's an optional zero-dep Node CLI (`$49`/`$99` one-time), while the browser auditor itself is free with no signup.

---

## 4. `r/netsec` (J+6)

- **Title**: `RunnerProof: deterministic 32-rule client-side YAML AST analyzer for GitHub Actions Pwn Requests, script injection & 2025-2026 CI IOCs`
- **Body**:

> Sharing a technical utility we built for rapid triage of private GitHub Actions workflows without sending YAML to a third-party backend or installing a GitHub App: `https://runnerproof.oriancy.com/`
>
> Key detection coverage (`GHA001–GHA032`, full rule catalog at `https://runnerproof.oriancy.com/github-actions-security-scanner.html`):
> - **Pwn Requests & Injection (`GHA011–GHA016`)**: `pull_request_target` + `actions/checkout` on `pull_request.head.*`, `workflow_run` artifact execution, untrusted context interpolation in `run:` and `actions/github-script`, unvalidated `$GITHUB_ENV` / `$GITHUB_PATH` writes, and privileged cache poisoning.
> - **2025–2026 Supply-Chain IOCs (`GHA007–GHA010`)**: `tj-actions/changed-files` (CVE-2025-30066, compromised SHA `0e58ed86...`), `reviewdog/action-setup` (CVE-2025-30154, compromised SHA `63925225...`), GhostAction exfil signatures (`curl`/`printenv`/double-base64), and Shai-Hulud runner registration / sink domains.
> - **Token Blast Radius (`GHA017–GHA022`)**: missing `permissions:`, `write-all`, write scopes on untrusted PR events, `secrets: inherit`, top-level `id-token: write`, and `persist-credentials` default leakage.
>
> Everything in the web app executes locally via a bundled TypeScript YAML AST engine (`runnerproof-bundle.js`, 0 outbound scan requests). Interested in edge cases around multi-line heredocs, `actions/github-script`, or subtle `workflow_run` bypasses.

---

## 5. `r/cybersecurity` (J+8)

- **Title**: `Auditing private GitHub Actions workflows for SOC 2 CC8.1 & EU CRA Art. 14 without third-party GitHub App OAuth (free 0-upload checker)`
- **Body**:

> With EU CRA Article 14 active (24h/72h active-exploitation notification window) and SOC 2 CC8.1 auditors now explicitly asking for proof of GitHub Actions SHA pinning after `tj-actions` and `GhostAction`, small SaaS teams face an awkward gap: `StepSecurity` / `Aikido` / `Cycode` start at thousands per year for private repos and require org-level OAuth.
>
> We built **RunnerProof** (`https://runnerproof.oriancy.com/`) so teams can audit `.github/workflows/*.yml` locally in the browser with **0 uploads** and map all 32 rules (`GHA001–GHA032`) directly to **EU CRA Art. 14**, **SOC 2 CC8.1 / CC6.8**, **SLSA v1.0**, and **ISO 27001 A.8.25–A.8.32**.
>
> - Free web tool: all 32 rules, blast-radius breakdown, offline hardened YAML diff, SHA-256 JSON summary (no signup).
> - Optional one-time CLI/Team Pack (`$49` / `$99`, no subscription): local `git ls-remote` SHA auto-pinner, SARIF 2.1.0, Markdown/CSV/MANIFEST.sha256 auditor evidence binder, Renovate/Dependabot 7-day cooldown configs, and pre-drafted Enterprise RFP answers.

---

## 6. Kill / Park / Scale Decision Thresholds (Locked Before Launch)

| Gate / Qualified Traffic | **KILL (Archive / 0h further work)** | **PARK (0 €/mo Passive SEO Asset)** | **SCALE (Invest in GitLab CI + Action Gate)** |
|---|---|---|---|
| **Gate 1: `N = 300` qualified visitors** *(or Day 30)* | `< 15%` scanner execution rate **AND** `0` Polar checkout clicks after Show HN + 4 Reddit posts | `>= 25%` scanner usage + `>= 10` checkout clicks, but `0–1` sale (`< $50` gross) -> 1 price/copy test, then passive SEO | **`>= 3` sales** (`>= $147` gross, `>= 1.0%` conv.) **OR** `>= 2` Team `$99` sales (`>= $198` gross) |
| **Gate 2: `N = 600` qualified visitors** *(or Day 60)* | `0` cumulative sales across `>= 600` qualified visitors despite 1 copy/offer iteration -> **KILL** (keep static site at `0 €`, remove from active backlog) | `$49–$299` cumulative (`1–5` sales) with rising organic/GEO impressions -> **PARK** (`0 €` infra, 15 min/quarter IOC refresh) | **`>= $400/mo`** (e.g., 4 Solo + 2 Team or 5 Team) -> **SCALE**: add `.gitlab-ci.yml` engine + recurring GitHub Compliance Gate + Oriancy DevSecOps Bundle |
