# 04 — Enterprise Security Questionnaire (RFP) Pre-Drafted CI/CD Answers

1. **How do you prevent third-party GitHub Actions supply-chain attacks (e.g., CVE-2025-30066 / tj-actions)?**
   All third-party GitHub Actions and reusable workflows are pinned to immutable 40-character Git commit SHAs with inline semver comments, enforced via PR CI gates (`RunnerProof`) and automated 7-day release cooldowns (`Renovate` / `Dependabot`).
2. **Are CI workflows scanned for script injection and `pull_request_target` RCE?**
   Yes. Every pull request modifying `.github/workflows/*.yml` is deterministically audited locally against 32 static security rules (`GHA001`–`GHA032`), blocking `pull_request_target` head checkouts, unescaped `${{ github.event.* }}` shell interpolation, and `$GITHUB_ENV`/`$GITHUB_PATH` poisoning.
3. **How are `GITHUB_TOKEN` and cloud deployment credentials scoped?**
   Workflows declare least-privilege top-level `permissions: { contents: read }` and disable `.git/config` credential persistence (`persist-credentials: false`). Cloud deployments use short-lived OIDC federation scoped strictly to protected `environment: production` jobs rather than static long-lived IAM keys.
4. **Do third-party SaaS scanners have OAuth access to your private repositories?**
   No. Our CI security audit engine (`RunnerProof`) runs 100% locally inside our own CI runners and developer workstations with zero source-code egress and zero third-party GitHub App OAuth tokens.
5. **Can you provide tamper-evident audit artifacts for SOC 2 CC8.1 / EU CRA Art. 14?**
   Yes. We generate SARIF 2.1.0, Markdown compliance dossiers, anti-injection CSV matrices, and cryptographic `MANIFEST.sha256` seals on demand for every repository.
