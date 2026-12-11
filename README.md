# RunnerProof

[![CI](https://github.com/oriancy/runnerproof/actions/workflows/ci.yml/badge.svg)](https://github.com/oriancy/runnerproof/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/runnerproof.svg)](https://www.npmjs.com/package/runnerproof)
[![License: MIT](https://img.shields.io/badge/License-MIT-1e3a5f.svg)](LICENSE)
[![Release: v1.1.0](https://img.shields.io/badge/Release-v1.1.0-1e3a5f.svg)](https://github.com/oriancy/runnerproof/releases/tag/v1.1.0)
[![Rules: 32 GHA](https://img.shields.io/badge/Rules-32%20GHA%20%2B%20IOCs-0f172a.svg)](https://runnerproof.oriancy.com/rules.html)
[![Zero Telemetry](https://img.shields.io/badge/Egress-0%20bytes-brightgreen.svg)](https://runnerproof.oriancy.com/#scanner)
[![Node.js >= 20](https://img.shields.io/badge/node-%3E%3D20-1f6f50.svg)](package.json)

**0-upload local GitHub Actions supply-chain security auditor, 2025–2026 IOC retro-scanner & 40-char SHA auto-pinner (`32` deterministic rules · EU CRA Art. 14 / SOC 2 CC8.1 / SLSA v1.0).**

> **[Try Free 0-Upload Browser Scanner (All 32 Rules, 0 OAuth)](https://runnerproof.oriancy.com/#scanner)** · **[Browse All 32 Rules (`/rules.html`)](https://runnerproof.oriancy.com/rules.html)** · **[RunnerProof vs zizmor & actionlint](https://runnerproof.oriancy.com/runnerproof-vs-zizmor-actionlint.html)** · **[Compare Free vs. Pro Pack](https://runnerproof.oriancy.com/#pricing)**

*(0 bytes uploaded · 0 GitHub App OAuth · verifiable `0` network requests during scan in DevTools)*

---

## Free (MIT Open Source) vs. Pro / Team Pack (One-Time License, Zero Subscription)

All 32 deterministic workflow rules, 2025–2026 IOC checks, the browser auditor, and the core CLI are MIT-licensed and free to run locally. Optional Pro and Team packs add live remote SHA pinning, SARIF 2.1.0, and SOC 2 / SLSA / EU CRA auditor evidence under a one-time license.

| Capability | Free (MIT Open Source · `$0`) | Pro Solo (`$49` one-time) | Team & CRA/SOC 2 (`$99` one-time) |
|---|:---:|:---:|:---:|
| All `32` rules (`GHA001–GHA032`) & 2025–2026 IOC scanner | Included | Included | Included |
| 0-upload browser scanner + offline hardened YAML diff + JSON summary | Included | Included | Included |
| Local MIT CLI (`runnerproof .`, `--dry-run`) & GitHub Action | Included | Included | Included |
| Live `git ls-remote` SHA auto-pinner (`--fix --resolve-remote`) | — | Included | Included |
| SARIF 2.1.0 export for GitHub Code Scanning | — | Included | Included |
| SOC 2 CC8.1 / SLSA / EU CRA Art. 14 Dossier + Safe CSV + `MANIFEST.sha256` | — | Included | Included |
| Multi-repo `--repos-dir`, org SHA policy, Renovate/Dependabot cooldowns & 15 RFP answers | — | — | Included |
| Activations (workstations + CI runners, 14-day offline grace) | Unlimited (MIT) | 3 seats | 15 seats |

- **Free browser scanner:** [runnerproof.oriancy.com/#scanner](https://runnerproof.oriancy.com/#scanner)
- **Full tier details & Pro / Team licensing (`$49` Solo / `$99` Team):** [runnerproof.oriancy.com/#pricing](https://runnerproof.oriancy.com/#pricing)
- **Oriancy DevSecOps Quartet Bundle** ([StackGuard](https://github.com/oriancy/stackguard) + [ComplyProof](https://github.com/oriancy/complyproof) + RunnerProof + [LeastProof](https://github.com/oriancy/leastproof) — all 4 CLIs & auditor packs, one-time): `$139` Solo (3 seats) / `$249` Team (15 seats) — details at [runnerproof.oriancy.com/#pricing](https://runnerproof.oriancy.com/#pricing).
- **Billing terms:** One-time license via Polar.sh (Merchant of Record, VAT/Sales Tax invoice, 14-day refund policy, zero recurring fees).

---

## Why RunnerProof

- **Instant zero-upload triage**: Paste or drop `.github/workflows/*.yml` in your browser or run a single zero-runtime-dependency Node.js CLI locally.
- **Built for 2025–2026 CI/CD attacks**: Flags `tj-actions/changed-files` (CVE-2025-30066), `reviewdog/action-setup` (CVE-2025-30154), GhostAction secret exfiltration, and Shai-Hulud runner persistence alongside Pwn Requests (`pull_request_target`), script injection, and `write-all` token exposure.
- **Dogfooded CI**: This repository's own [`.github/workflows/ci.yml`](.github/workflows/ci.yml) runs RunnerProof on itself and passes with **`0` findings** (full 40-char SHA pins, `permissions: { contents: read }`, `persist-credentials: false`, explicit `timeout-minutes`).

---

## 10-Second CLI Quickstart (Node.js >= 20 · Zero Runtime Deps)

```bash
# Audit all .github/workflows/*.yml locally (0 bytes uploaded)
npx runnerproof@1.1.1 .

# Preview offline hardened YAML diff (SHA pins + least-privilege permissions)
npx runnerproof@1.1.1 . --dry-run

# Or install globally via Homebrew (macOS / Linux)
brew install oriancy/tap/runnerproof
```

### GitHub Action & `pre-commit`

Use the built-in `action.yml` in any workflow (Node 20 native, 0 external action dependencies):

```yaml
- name: RunnerProof GitHub Actions Security Audit
  uses: oriancy/runnerproof@v1 # pin to full 40-char commit SHA in production
  with:
    path: "."
    fail-on: "error"
    # Optional Pro inputs for SARIF upload:
    # sarif-file: "runnerproof.sarif"
    # license-key: ${{ secrets.RUNNERPROOF_LICENSE_KEY }}
```

Or enable shift-left scanning via `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/oriancy/runnerproof
    rev: v1.1.0
    hooks:
      - id: runnerproof
```

### Pro / Team License Commands (`RNPR-*` / `ORIQ-*`)

```bash
# Activate license key locally (14-day offline grace cache)
npx runnerproof@1.1.1 activate RNPR-XXXX-XXXX-XXXX

# Auto-pin public & private third-party actions via local git ls-remote
npx runnerproof@1.1.1 . --fix --resolve-remote

# Export SARIF 2.1.0 for GitHub Code Scanning
npx runnerproof@1.1.1 . --format sarif --out runnerproof.sarif --fail-on error

# Export tamper-evident Auditor Evidence Pack (Markdown + CSV + SARIF + JSON + MANIFEST.sha256)
npx runnerproof@1.1.1 . --format pack --out ./auditor-evidence
```

---

## Engineering Guides & Live Documentation

- [RunnerProof Live 0-Upload Auditor & Docs](https://runnerproof.oriancy.com/)
- [GitHub Actions OIDC Hardening Guide: Stop Token & Cloud Key Leaks (2026)](https://runnerproof.oriancy.com/guides/github-actions-oidc-hardening.html)
- [Prevent `pull_request_target` Pwn Requests & Script Injection (2026)](https://runnerproof.oriancy.com/guides/prevent-pull-request-target-pwn-requests.html)
- [Complete 32-Rule Catalog (`GHA001–GHA032`)](https://runnerproof.oriancy.com/rules.html)

---

## 32 Deterministic Rules (`GHA001–GHA032`)

| Group | Rule IDs | Coverage |
|---|---|---|
| **SHA Pinning & Mutable Refs** | `GHA001–GHA006` | Unpinned `@v*` / `@main` tags, truncated SHAs, missing `# vX.Y.Z` pin comments, unpinned reusable workflows, mutable `docker://` image tags, unverified `uses:` refs |
| **2025–2026 Supply-Chain IOCs** | `GHA007–GHA010` | `tj-actions/changed-files` (CVE-2025-30066, compromised SHA `0e58ed86...`), `reviewdog/action-setup` (CVE-2025-30154), GhostAction `curl`/base64 exfil patterns, Shai-Hulud unattended runner / C2 sinks |
| **Pwn Requests & Injection** | `GHA011–GHA016` | `pull_request_target` + PR head checkout RCE, `workflow_run` artifact execution, `${{ github.event.* }}` shell injection, `actions/github-script` injection, `$GITHUB_ENV` / `$GITHUB_PATH` poisoning, privileged cache poisoning |
| **Token Blast Radius & OIDC** | `GHA017–GHA024` | Missing `permissions:`, `permissions: write-all`, write scopes on untrusted PR triggers, `secrets: inherit`, top-level `id-token: write`, missing `persist-credentials: false`, static AWS/GCP/Azure keys instead of OIDC |
| **Runners, Hardening & Compliance** | `GHA025–GHA032` | Self-hosted runners on public/PR events, missing `timeout-minutes`, `continue-on-error` masking security steps, `curl \| bash` remote scripts, missing concurrency, environment approval gates (`SOC 2 CC8.1`), SLSA provenance (`SLSA v1.0`), EU CRA Art. 14 traceability |

Full rule catalog & remediation guides: [runnerproof.oriancy.com/rules.html](https://runnerproof.oriancy.com/rules.html) · [GitHub Actions Security Scanner](https://runnerproof.oriancy.com/github-actions-security-scanner.html)

---

## License & Publisher

Core engine & CLI are released under the [MIT License](LICENSE).

Published by [Oriancy](https://oriancy.com/) · [Legal notice](https://oriancy.com/legal.html) · `support@oriancy.com`
