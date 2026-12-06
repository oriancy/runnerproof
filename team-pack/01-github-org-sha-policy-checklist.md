# 01 — GitHub Organization Full-Length SHA Pinning Policy Checklist (SOC 2 CC8.1 / EU CRA Art. 14)

## 1. Organization-Level Enforcement (GitHub Settings)
1. Navigate to **GitHub Organization -> Settings -> Actions -> General**.
2. Under **Actions permissions**, select **Allow enterprise, and select non-enterprise, actions and reusable workflows**.
3. Enable **Require actions to be pinned to a full-length commit SHA**.
4. Under **Workflow permissions**, set default `GITHUB_TOKEN` permissions to **Read repository contents and packages permissions** (never Read and write).
5. Uncheck **Allow GitHub Actions to create and approve pull requests**.
6. Under **Fork pull request workflows from outside collaborators**, require approval for **all outside collaborators**.

## 2. Automated Evidence Capture for SOC 2 Type II & EU CRA Auditors
Run the following locally (requires GitHub CLI `gh` with `read:org` scope):

```bash
gh api /orgs/<YOUR_ORG>/actions/permissions > org-actions-permissions.json
gh api /orgs/<YOUR_ORG>/actions/permissions/workflow > org-workflow-token-defaults.json
node runnerproof-cli.js --repos-dir ./org-repos --format pack --out ./auditor-evidence
```

Archive `org-actions-permissions.json`, `org-workflow-token-defaults.json`, and `./auditor-evidence/MANIFEST.sha256` into your compliance binder.
