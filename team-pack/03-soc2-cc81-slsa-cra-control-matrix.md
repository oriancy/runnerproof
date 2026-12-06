# 03 — SOC 2 CC8.1 · SLSA v1.0 · EU CRA Art. 14 · ISO 27001 Control Crosswalk

| Framework Control | Requirement Summary | Enforced RunnerProof Rules | Automated Evidence Artifact |
|---|---|---|---|
| **EU CRA Art. 14** *(effective Sept 11, 2026)* | Detect and report actively exploited supply-chain vulnerabilities (24h/72h/14d ENISA window) and prevent unverified third-party CI tampering | `GHA001`, `GHA003`, `GHA006`–`GHA011`, `GHA013`, `GHA024`–`GHA026`, `GHA031` | `audit-report.md`, `findings.csv`, `MANIFEST.sha256` |
| **SOC 2 CC8.1** | Change management controls over build/deploy pipelines, approvals, and immutable dependencies | `GHA001`–`GHA005`, `GHA007`–`GHA008`, `GHA011`–`GHA019`, `GHA026`–`GHA028`, `GHA030`–`GHA032` | `audit-report.md`, `runnerproof.sarif`, `01-github-org-sha-policy-checklist.md` |
| **SOC 2 CC6.8** | Prevention of unauthorized software, malware, and credential exfiltration in CI/CD | `GHA006`–`GHA010`, `GHA017`–`GHA024`, `GHA027`, `GHA029` | `runnerproof.sarif`, `findings.csv` |
| **SLSA v1.0** | Immutable pinned build dependencies, isolated build environment, provenance attestation | `GHA001`–`GHA004`, `GHA006`, `GHA011`–`GHA012`, `GHA016`–`GHA018`, `GHA020`, `GHA022`, `GHA025`–`GHA026`, `GHA031` | `runnerproof.sarif`, `MANIFEST.sha256` |
| **ISO 27001 A.8.25 / A.8.32** | Secure development lifecycle and change control governance | `GHA001`–`GHA032` | Complete sealed evidence pack (`--format pack`) |
