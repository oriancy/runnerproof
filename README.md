# RunnerProof

100% local, zero-telemetry GitHub Actions CI/CD supply-chain security auditor, 40-char commit SHA auto-pinner, 2025–2026 IOC retro-scanner (`tj-actions` CVE-2025-30066, `reviewdog` CVE-2025-30154, `GhostAction`, `Shai-Hulud`), SARIF 2.1.0 exporter, and tamper-evident **EU CRA Art. 14 / SOC 2 CC8.1 / SLSA v1.0 / ISO 27001** evidence kit.

- **Live Zero-Upload Browser Scanner**: https://runnerproof.oriancy.com/
- **32-Rule Reference (`GHA001–GHA032`)**: https://runnerproof.oriancy.com/github-actions-security-scanner.html
- **SHA Pinning & IOC Checker**: https://runnerproof.oriancy.com/github-actions-sha-pinning-checker.html

## Local Development & Verification

```bash
npm install
npm run typecheck
npm test
npm audit --omit=dev
```

## CLI Quickstart (Node.js >= 20, Zero Runtime Dependencies)

```bash
# Audit current repo (.github/workflows/*.yml)
node dist/cli.js .

# Preview unified YAML diff without modifying files
node dist/cli.js . --dry-run

# Activate Polar.sh Pro license key (RNPR-*)
node dist/cli.js activate RNPR-XXXX-XXXX-XXXX

# Auto-pin actions locally via git ls-remote & harden permissions
node dist/cli.js . --fix --resolve-remote

# Export SARIF 2.1.0 for GitHub Code Scanning
node dist/cli.js . --format sarif --out runnerproof.sarif --fail-on error

# Export full Auditor Evidence Pack (Markdown + CSV + SARIF + JSON + MANIFEST.sha256)
node dist/cli.js . --format pack --out ./auditor-evidence
```

## Publisher

Sébastien Borne — EI (d/b/a Oriancy) · SIREN 889 882 015 · Saint-Symphorien-d'Ozon, 69360, France · `support@oriancy.com`
