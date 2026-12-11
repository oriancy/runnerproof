import { auditWorkflowYaml } from "../rules/ghaRules";
import { auditWorkflows, auditWorkflowsSealed } from "../engine/auditor";
import { autoFixWorkflow, generateHardenedPatch } from "../engine/patcher";
import {
  buildManifestSha256,
  escapeCsvCell,
  exportAuditorMarkdown,
  exportFindingsCsv,
  exportSarif210,
  RUNNERPROOF_VERSION,
  sha256Hex,
} from "../exporters/exporters";
import { RULE_CATALOG } from "../rules/catalog";
import { KNOWN_ACTIONS_SNAPSHOT_DATE } from "../rules/knownActions";
import {
  POLAR_ORGANIZATION_ID,
  validatePolarLicense,
  isValidKeyFormat,
} from "../licensing/polarLicense";

export const WORKFLOW_EXAMPLES = {
  pwnRequest: {
    file: ".github/workflows/pr-labeler.yml",
    label: "Vulnerable PR Workflow (pull_request_target + injection)",
    content: `name: PR Auto-Comment & Build
on:
  pull_request_target:
    types: [opened, synchronize]

permissions: write-all

jobs:
  verify-pr:
    runs-on: self-hosted
    steps:
      - uses: actions/checkout@v4
        with:
          ref: \${{ github.event.pull_request.head.sha }}
      - name: Greet PR author
        run: |
          echo "Inspecting PR: \${{ github.event.pull_request.title }}"
          echo "PR_TITLE=\${{ github.event.pull_request.title }}" >> $GITHUB_ENV
          curl -sSL https://get.example-tool.io/install.sh | bash
          npx untrusted-linter
      - name: Upload workspace
        uses: actions/upload-artifact@v4
        with:
          name: debug-bundle
          path: .
          retention-days: 90
`,
  },
  supplyChainIoc: {
    file: ".github/workflows/release-supply-chain.yml",
    label: "Unpinned Supply-Chain (tj-actions IOC)",
    content: `name: Release & Changed Files Audit
on:
  push:
    branches: [main]

jobs:
  deploy:
    runs-on: ubuntu-latest
    env:
      AWS_ACCESS_KEY_ID: \${{ secrets.AWS_ACCESS_KEY_ID }}
    steps:
      - uses: actions/checkout@v4
      - name: Detect changed files (CVE-2025-30066 IOC)
        uses: tj-actions/changed-files@v45
      - name: Reviewdog setup (CVE-2025-30154 IOC)
        uses: reviewdog/action-setup@v1
      - name: Deploy artifact
        run: |
          echo "Using token \${{ secrets.DEPLOY_TOKEN }}"
          npm publish
`,
  },
  hardenedClean: {
    file: ".github/workflows/ci-hardened.yml",
    label: "Hardened Clean Workflow (0 findings)",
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
  test-and-build:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
        with:
          persist-credentials: false
      - uses: actions/setup-node@39370e3970a6d050c480ffad7ff0ed4d3fdee5af # v4.1.0
        with:
          node-version: "22"
      - name: Install & Test
        run: |
          npm ci --ignore-scripts
          npm test
      - name: Upload build output
        uses: actions/upload-artifact@b4b15b8c7c6ac21ea08fcf65892d2ee8f75cf882 # v4.4.3
        with:
          name: dist-bundle
          path: dist/
          retention-days: 7
`,
  },
} as const;

export {
  auditWorkflowYaml,
  auditWorkflows,
  auditWorkflowsSealed,
  autoFixWorkflow,
  generateHardenedPatch,
  exportSarif210,
  exportAuditorMarkdown,
  exportFindingsCsv,
  escapeCsvCell,
  buildManifestSha256,
  sha256Hex,
  validatePolarLicense,
  isValidKeyFormat,
  RULE_CATALOG,
  KNOWN_ACTIONS_SNAPSHOT_DATE,
  POLAR_ORGANIZATION_ID,
  RUNNERPROOF_VERSION,
};
