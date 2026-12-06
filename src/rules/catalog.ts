import { RuleDefinition } from "../engine/types";

export const RULE_CATALOG: readonly RuleDefinition[] = [
  // Pillar 1: Supply-Chain & SHA Pinning (GHA001–GHA006)
  {
    id: "GHA001",
    title: "Third-party action not pinned to a full 40-char commit SHA",
    severity: "error",
    pillar: "supply-chain-pinning",
    cwe: "CWE-829",
    compliance: ["EU CRA Art. 14", "SOC 2 CC8.1", "SLSA v1.0", "ISO 27001 A.8.25"],
    summary:
      "Mutable Git tags (@v4) or branches (@main, @master) can be force-pushed by an attacker after repository compromise, silently executing malicious code on every CI run (as exploited in CVE-2025-30066).",
    remediation:
      "Pin every third-party action to an immutable 40-character hexadecimal commit SHA with a version comment (e.g., uses: actions/checkout@<40-hex-sha> # v4.2.2).",
  },
  {
    id: "GHA002",
    title: "Action pinned to a truncated commit SHA (< 40 hex chars)",
    severity: "error",
    pillar: "supply-chain-pinning",
    cwe: "CWE-829",
    compliance: ["SLSA v1.0", "SOC 2 CC8.1", "ISO 27001 A.8.25"],
    summary:
      "Short commit hashes (7–39 hex characters) are not treated as immutable full-length SHAs by GitHub org SHA-pinning policies and are susceptible to prefix ambiguity.",
    remediation:
      "Replace the short hash with the full 40-character hexadecimal Git commit SHA.",
  },
  {
    id: "GHA003",
    title: "Reusable workflow not pinned to a full 40-char commit SHA",
    severity: "error",
    pillar: "supply-chain-pinning",
    cwe: "CWE-829",
    compliance: ["EU CRA Art. 14", "SOC 2 CC8.1", "SLSA v1.0", "ISO 27001 A.8.32"],
    summary:
      "Calling an external reusable workflow via a mutable ref (@main or @v1) delegates execution control and potentially secrets to mutable upstream YAML.",
    remediation:
      "Pin external reusable workflows (`owner/repo/.github/workflows/file.yml@<40-hex-sha>`) to a full 40-character commit SHA.",
  },
  {
    id: "GHA004",
    title: "Docker action or job container uses mutable image tag",
    severity: "error",
    pillar: "supply-chain-pinning",
    cwe: "CWE-829",
    compliance: ["SLSA v1.0", "SOC 2 CC8.1", "ISO 27001 A.8.25"],
    summary:
      "Referencing `uses: docker://...` or job `container:`/`services:` without an immutable `@sha256:` digest (or with `:latest`) allows silent upstream image replacement.",
    remediation:
      "Pin container images by immutable SHA-256 digest (e.g., `image: node:22-alpine@sha256:<64-hex>`).",
  },
  {
    id: "GHA005",
    title: "Pinned commit SHA missing human-readable version tag comment",
    severity: "warning",
    pillar: "supply-chain-pinning",
    cwe: "CWE-829",
    compliance: ["SOC 2 CC8.1", "ISO 27001 A.8.32"],
    summary:
      "A bare 40-char SHA without an inline `# vX.Y.Z` comment obscures the pinned release during security audits and breaks Dependabot/Renovate version-aware updates.",
    remediation:
      "Append an inline version comment next to the SHA (e.g., `uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2`).",
  },
  {
    id: "GHA006",
    title: "Unverified third-party action runs in job with write permissions or secrets",
    severity: "warning",
    pillar: "supply-chain-pinning",
    cwe: "CWE-829",
    compliance: ["EU CRA Art. 14", "SOC 2 CC6.8", "SLSA v1.0"],
    summary:
      "Third-party actions outside verified namespaces (`actions/`, `github/`, local `./`) running inside jobs that hold write permissions or access repository secrets enlarge supply-chain blast radius.",
    remediation:
      "Isolate third-party actions into a separate read-only job with zero secrets, or replace them with minimal audited shell steps.",
  },

  // Pillar 2: Supply-Chain IOC Retro-Scanner 2025–2026 (GHA007–GHA010)
  {
    id: "GHA007",
    title: "Known compromised tj-actions/changed-files IOC (CVE-2025-30066)",
    severity: "error",
    pillar: "ioc-2025-2026",
    cwe: "CWE-506",
    compliance: ["EU CRA Art. 14", "SOC 2 CC6.8", "SOC 2 CC8.1", "ISO 27001 A.8.25"],
    summary:
      "Detects vulnerable or compromised references to `tj-actions/changed-files` (CVE-2025-30066, CISA KEV) and `tj-actions/eslint-changed-files`, where mutable tags were retroactively repointed to dump CI runner memory and secrets.",
    remediation:
      "Remove `tj-actions/changed-files` (replace with native `git diff --name-only`) or pin strictly to a verified post-incident commit SHA >= v46.0.1, and rotate all CI secrets exposed during the compromise window.",
    iocRef: "CVE-2025-30066 / GHSA-mrrh-fwg8-r2c3",
  },
  {
    id: "GHA008",
    title: "Known compromised reviewdog/action-setup IOC (CVE-2025-30154)",
    severity: "error",
    pillar: "ioc-2025-2026",
    cwe: "CWE-506",
    compliance: ["EU CRA Art. 14", "SOC 2 CC6.8", "SOC 2 CC8.1", "ISO 27001 A.8.25"],
    summary:
      "Detects unpinned or known-compromised references to `reviewdog/action-setup` (CVE-2025-30154) and related `reviewdog/action-*` tags chained in the March 2025 supply-chain attack.",
    remediation:
      "Pin `reviewdog/action-setup` to an audited clean 40-char commit SHA (not `@v1` or compromised SHA `639252259a29368088446c50563930381228666a`) and rotate any tokens present in affected workflows.",
    iocRef: "CVE-2025-30154",
  },
  {
    id: "GHA009",
    title: "GhostAction / CI secret exfiltration pattern detected",
    severity: "error",
    pillar: "ioc-2025-2026",
    cwe: "CWE-506",
    compliance: ["EU CRA Art. 14", "SOC 2 CC6.8", "ISO 27001 A.8.25"],
    summary:
      "Detects GhostAction-style secret exfiltration commands: outbound `curl`/`wget`/`nc` POSTing `secrets`, `env`, `printenv`, `GITHUB_TOKEN`, or double-base64 (`base64 | base64`) runner dumps to external endpoints.",
    remediation:
      "Immediately remove the suspicious exfiltration step, audit Git history and PATs for unauthorized workflow commits, and rotate all repository/organization secrets.",
    iocRef: "GhostAction Campaign (2025–2026)",
  },
  {
    id: "GHA010",
    title: "Shai-Hulud / malicious persistent runner or webhook C2 IOC",
    severity: "error",
    pillar: "ioc-2025-2026",
    cwe: "CWE-506",
    compliance: ["EU CRA Art. 14", "SOC 2 CC6.8", "ISO 27001 A.8.25"],
    summary:
      "Detects Shai-Hulud worm indicators: unattended self-hosted runner registration (`actions-runner`, `config.sh --unattended`, `svc.sh install`), known exfiltration sink domains (`webhook.site`, `oastify.com`, `interact.sh`, `pipedream.net`), or `shai-hulud` markers.",
    remediation:
      "Quarantine the workflow immediately, revoke all GitHub PATs and runner registration tokens, inspect npm/PyPI dependencies for worm infection, and trigger EU CRA Art. 14 incident triage if active exploitation occurred.",
    iocRef: "Shai-Hulud 1.0/2.0 Campaign (2025–2026)",
  },

  // Pillar 3: Pwn Requests, Script Injection & Runner Tampering (GHA011–GHA016)
  {
    id: "GHA011",
    title: "pull_request_target combined with untrusted PR head checkout (Pwn Request RCE)",
    severity: "error",
    pillar: "pwn-request-injection",
    cwe: "CWE-94",
    compliance: ["EU CRA Art. 14", "SOC 2 CC8.1", "SLSA v1.0", "ISO 27001 A.8.25"],
    summary:
      "Checking out `github.event.pull_request.head.*` inside a `pull_request_target` workflow executes attacker-controlled PR code with full repository write permissions and access to secrets.",
    remediation:
      "Switch to `pull_request` (unprivileged) or split into a read-only build workflow and a separate privileged `workflow_run` workflow that never executes untrusted PR code.",
  },
  {
    id: "GHA012",
    title: "Privileged workflow_run downloads or executes untrusted workflow artifacts",
    severity: "error",
    pillar: "pwn-request-injection",
    cwe: "CWE-94",
    compliance: ["SOC 2 CC8.1", "SLSA v1.0", "ISO 27001 A.8.25"],
    summary:
      "`workflow_run` executes in the context of the default branch with secrets and write tokens; downloading artifacts produced by fork PRs and passing them to shell commands or eval enables RCE.",
    remediation:
      "Treat all artifacts downloaded in `workflow_run` as untrusted data: never execute scripts or binaries from them, strictly validate JSON/numeric outputs, and minimize token permissions.",
  },
  {
    id: "GHA013",
    title: "Script injection via untrusted GitHub context expression in run step",
    severity: "error",
    pillar: "pwn-request-injection",
    cwe: "CWE-78",
    compliance: ["EU CRA Art. 14", "SOC 2 CC8.1", "ISO 27001 A.8.25"],
    summary:
      "Interpolating attacker-controlled fields (`github.event.issue.title`, `pull_request.title`, `pull_request.body`, `comment.body`, `head_ref`, `commits.*.message`, `review.body`) directly inside `run:` allows arbitrary shell command injection.",
    remediation:
      "Pass the expression through an intermediate step `env:` variable (e.g., `PR_TITLE: ${{ github.event.pull_request.title }}`) and reference it double-quoted as `\"$PR_TITLE\"` in the shell.",
  },
  {
    id: "GHA014",
    title: "Unvalidated write to $GITHUB_ENV (environment variable poisoning)",
    severity: "error",
    pillar: "pwn-request-injection",
    cwe: "CWE-74",
    compliance: ["SOC 2 CC8.1", "ISO 27001 A.8.25"],
    summary:
      "Writing untrusted or multiline input to `$GITHUB_ENV` (e.g. without a randomized heredoc delimiter) lets an attacker inject `NODE_OPTIONS`, `LD_PRELOAD`, or `BASH_ENV` into subsequent steps.",
    remediation:
      "Never write untrusted PR/issue data to `$GITHUB_ENV`; when writing dynamic values, use a unique random delimiter (`EOF=$(dd if=/dev/urandom bs=15 count=1 status=none | base64)`) and allowlist variable names.",
  },
  {
    id: "GHA015",
    title: "Unvalidated write to $GITHUB_PATH (PATH hijacking)",
    severity: "error",
    pillar: "pwn-request-injection",
    cwe: "CWE-426",
    compliance: ["SOC 2 CC8.1", "ISO 27001 A.8.25"],
    summary:
      "Appending unverified or workspace-relative paths to `$GITHUB_PATH` enables binary shadowing of `git`, `node`, `curl`, or `npm` in subsequent steps.",
    remediation:
      "Only prepend verified absolute directories owned by root/runner to `$GITHUB_PATH`, never untrusted expressions or PR workspace paths.",
  },
  {
    id: "GHA016",
    title: "GitHub Actions cache poisoning risk on privileged or untrusted trigger",
    severity: "warning",
    pillar: "pwn-request-injection",
    cwe: "CWE-494",
    compliance: ["SLSA v1.0", "SOC 2 CC8.1", "ISO 27001 A.8.25"],
    summary:
      "Using `actions/cache` (or `cache: true`) on `pull_request_target` / `workflow_run` or with overly permissive `restore-keys` allows untrusted code to poison dependency caches used by default-branch builds.",
    remediation:
      "Disable cache writes on untrusted PR contexts (`actions/cache/restore` read-only) and key caches strictly on lockfile hashes (`hashFiles('**/package-lock.json')`).",
  },

  // Pillar 4: GITHUB_TOKEN Permissions & Blast Radius (GHA017–GHA022)
  {
    id: "GHA017",
    title: "Missing explicit permissions block (default GITHUB_TOKEN blast radius)",
    severity: "error",
    pillar: "permissions-blast-radius",
    cwe: "CWE-250",
    compliance: ["SOC 2 CC6.8", "SOC 2 CC8.1", "SLSA v1.0", "ISO 27001 A.8.25"],
    summary:
      "Without a top-level or job-level `permissions:` declaration, the workflow inherits repository/org defaults which may grant broad `write` scopes to `GITHUB_TOKEN`.",
    remediation:
      "Declare `permissions: {}` or `permissions: { contents: read }` at workflow top-level and grant narrower write scopes only on the specific job that requires them.",
  },
  {
    id: "GHA018",
    title: "Overly broad permissions: write-all granted to workflow or job",
    severity: "error",
    pillar: "permissions-blast-radius",
    cwe: "CWE-250",
    compliance: ["SOC 2 CC6.8", "SOC 2 CC8.1", "SLSA v1.0", "ISO 27001 A.8.25"],
    summary:
      "`permissions: write-all` gives every step and third-party action write access to repository contents, packages, workflows, deployments, and OIDC tokens.",
    remediation:
      "Replace `permissions: write-all` with least-privilege explicit scopes (e.g., `contents: read`).",
  },
  {
    id: "GHA019",
    title: "High-risk write permission granted on untrusted pull request trigger",
    severity: "error",
    pillar: "permissions-blast-radius",
    cwe: "CWE-269",
    compliance: ["SOC 2 CC6.8", "SOC 2 CC8.1", "ISO 27001 A.8.25"],
    summary:
      "Granting `contents: write`, `packages: write`, `actions: write`, `deployments: write`, or `security-events: write` on `pull_request` / `pull_request_target` / `issue_comment` amplifies any PR compromise.",
    remediation:
      "Restrict PR workflows to `contents: read` (and `pull-requests: write` only in an isolated comment job that does not execute PR code).",
  },
  {
    id: "GHA020",
    title: "actions/checkout does not set persist-credentials: false",
    severity: "warning",
    pillar: "permissions-blast-radius",
    cwe: "CWE-522",
    compliance: ["SOC 2 CC6.8", "SLSA v1.0", "ISO 27001 A.8.25"],
    summary:
      "By default, `actions/checkout` persists `GITHUB_TOKEN` in `.git/config`, allowing any subsequent build script, npm postinstall hook, or third-party action to read and abuse it.",
    remediation:
      "Add `with: { persist-credentials: false }` to every `actions/checkout` step that does not explicitly push back to Git.",
  },
  {
    id: "GHA021",
    title: "secrets: inherit passed to reusable workflow",
    severity: "error",
    pillar: "permissions-blast-radius",
    cwe: "CWE-200",
    compliance: ["SOC 2 CC6.8", "ISO 27001 A.8.25", "ISO 27001 A.8.32"],
    summary:
      "`secrets: inherit` forwards every repository and organization secret to the called reusable workflow, violating least privilege and increasing lateral exfiltration impact.",
    remediation:
      "Replace `secrets: inherit` with explicit key-by-key secret mapping (`secrets: { DEPLOY_TOKEN: ${{ secrets.DEPLOY_TOKEN }} }`).",
  },
  {
    id: "GHA022",
    title: "id-token: write granted globally at workflow top-level",
    severity: "warning",
    pillar: "permissions-blast-radius",
    cwe: "CWE-269",
    compliance: ["SOC 2 CC6.8", "SLSA v1.0", "ISO 27001 A.8.25"],
    summary:
      "Setting `id-token: write` at top-level allows every job (including lint/test jobs running third-party actions) to mint cloud OIDC JWTs and assume cloud IAM roles.",
    remediation:
      "Remove `id-token: write` from top-level `permissions:` and grant it exclusively inside the isolated production deploy or provenance attestation job.",
  },

  // Pillar 5: Secrets, OIDC & Runner Hygiene (GHA023–GHA028)
  {
    id: "GHA023",
    title: "Static long-lived cloud credentials used instead of OIDC",
    severity: "warning",
    pillar: "secrets-oidc-runners",
    cwe: "CWE-798",
    compliance: ["SOC 2 CC6.8", "ISO 27001 A.8.25"],
    summary:
      "Long-lived static keys (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `GCP_SA_KEY`, `GOOGLE_CREDENTIALS`, `AZURE_CREDENTIALS`) persist after CI runs and are high-value targets for supply-chain worms.",
    remediation:
      "Migrate to short-lived GitHub OIDC federation (`id-token: write` scoped to the deploy job + `role-to-assume` / Workload Identity Federation).",
  },
  {
    id: "GHA024",
    title: "Secret interpolated directly in shell run command or logged output",
    severity: "error",
    pillar: "secrets-oidc-runners",
    cwe: "CWE-532",
    compliance: ["SOC 2 CC6.8", "EU CRA Art. 14", "ISO 27001 A.8.25"],
    summary:
      "Using `${{ secrets.* }}` directly inside a `run:` block exposes secrets to process argument tables (`ps`), shell trace (`set -x`), and accidental stdout/stderr leakage.",
    remediation:
      "Bind the secret via a step-level `env:` variable (`API_KEY: ${{ secrets.API_KEY }}`) and pass it via environment or stdin rather than inline CLI flags or `echo`.",
  },
  {
    id: "GHA025",
    title: "Unverified remote script piped directly to shell (curl/wget | sh)",
    severity: "error",
    pillar: "secrets-oidc-runners",
    cwe: "CWE-829",
    compliance: ["EU CRA Art. 14", "SLSA v1.0", "ISO 27001 A.8.25"],
    summary:
      "Piping a remote URL directly into `sh`, `bash`, or `iex` executes unverified upstream code with no cryptographic checksum validation.",
    remediation:
      "Download the artifact to a file, verify its expected SHA-256 checksum (`sha256sum -c`), and only then execute it.",
  },
  {
    id: "GHA026",
    title: "Unpinned package manager execution in CI step",
    severity: "warning",
    pillar: "secrets-oidc-runners",
    cwe: "CWE-829",
    compliance: ["EU CRA Art. 14", "SLSA v1.0", "SOC 2 CC8.1"],
    summary:
      "Running unpinned `npx <pkg>`, `npm install -g <pkg>`, `pip install <pkg>` (without `==` or `-r` lockfile), or `go install ...@latest` in CI pulls fresh upstream packages vulnerable to Shai-Hulud-style registry worms.",
    remediation:
      "Pin exact versions (`pkg@1.2.3`, `pkg==1.2.3`), use `npm ci --ignore-scripts` / lockfiles, and enforce a package cooldown (`minimumReleaseAge`).",
  },
  {
    id: "GHA027",
    title: "Self-hosted runner exposed to untrusted pull request trigger",
    severity: "error",
    pillar: "secrets-oidc-runners",
    cwe: "CWE-250",
    compliance: ["SOC 2 CC6.8", "SOC 2 CC8.1", "ISO 27001 A.8.25"],
    summary:
      "Self-hosted runners often retain filesystem state, internal VPC network access, and cloud metadata endpoints; running untrusted PR code on them enables persistent infrastructure compromise.",
    remediation:
      "Use ephemeral GitHub-hosted runners (`ubuntu-latest`) for PR workflows, or isolate self-hosted runners behind strict ephemeral VMs only on protected default-branch builds.",
  },
  {
    id: "GHA028",
    title: "Job missing explicit timeout-minutes limit",
    severity: "warning",
    pillar: "secrets-oidc-runners",
    cwe: "CWE-400",
    compliance: ["SOC 2 CC8.1", "ISO 27001 A.8.32"],
    summary:
      "Jobs without `timeout-minutes` default to 360 minutes (6 hours), creating CI billing Denial-of-Wallet exposure and stalled runner queues.",
    remediation:
      "Set a tight `timeout-minutes:` (e.g., `timeout-minutes: 15`) on every job.",
  },

  // Pillar 6: Artifact Integrity, Governance & Compliance Controls (GHA029–GHA032)
  {
    id: "GHA029",
    title: "Overly broad or sensitive artifact upload path / excessive retention",
    severity: "warning",
    pillar: "governance-compliance",
    cwe: "CWE-200",
    compliance: ["SOC 2 CC6.8", "ISO 27001 A.8.25"],
    summary:
      "Uploading `.`, `**/*`, `.git`, or `.env` with `actions/upload-artifact` (or retaining build artifacts for > 30 days) risks leaking credentials, `.git/config` tokens, and build secrets.",
    remediation:
      "Restrict `path:` to an explicit build output directory (e.g., `dist/`), set `include-hidden-files: false`, and cap `retention-days: 7`.",
  },
  {
    id: "GHA030",
    title: "Deployment or release job missing GitHub environment protection gate",
    severity: "warning",
    pillar: "governance-compliance",
    cwe: "CWE-269",
    compliance: ["SOC 2 CC8.1", "ISO 27001 A.8.32"],
    summary:
      "Production/deploy/release jobs without an `environment:` declaration bypass GitHub required reviewers, wait timers, and environment-scoped secrets required for SOC 2 CC8.1 change-control evidence.",
    remediation:
      "Attach `environment: production` (configured with required reviewers and protected branch deployment rules) to deployment and release jobs.",
  },
  {
    id: "GHA031",
    title: "Release/publish workflow missing SLSA build provenance attestation",
    severity: "warning",
    pillar: "governance-compliance",
    cwe: "CWE-345",
    compliance: ["SLSA v1.0", "EU CRA Art. 14", "SOC 2 CC8.1"],
    summary:
      "Workflows publishing releases, npm packages, or container images without `actions/attest-build-provenance` or Cosign/SLSA attestation lack verifiable supply-chain provenance for EU CRA & SLSA v1.0.",
    remediation:
      "Add `actions/attest-build-provenance` (pinned to a 40-char SHA) with `attestations: write` and `id-token: write` scoped to the release job.",
  },
  {
    id: "GHA032",
    title: "Workflow missing concurrency group guard",
    severity: "info",
    pillar: "governance-compliance",
    cwe: "CWE-693",
    compliance: ["SOC 2 CC8.1", "ISO 27001 A.8.32"],
    summary:
      "Without a `concurrency:` block, rapid commits or concurrent deployments can race against each other, corrupting deployment state and wasting runner minutes.",
    remediation:
      "Add a `concurrency:` group (e.g., `group: ${{ github.workflow }}-${{ github.ref }}` with `cancel-in-progress: true` for PR/CI jobs and `false` for production deploys).",
  },
] as const;

export const RULE_MAP: ReadonlyMap<string, RuleDefinition> = new Map(
  RULE_CATALOG.map((r) => [r.id, r]),
);

export const KNOWN_COMPROMISED_SHAS: Record<string, { action: string; ref: string }> = {
  "0e58ed8671d6b60d0890c21b07f8835ace038e67": {
    action: "tj-actions/changed-files",
    ref: "CVE-2025-30066 (malicious payload commit)",
  },
  "639252259a29368088446c50563930381228666a": {
    action: "reviewdog/action-setup",
    ref: "CVE-2025-30154 (compromised v1 tag commit)",
  },
};
