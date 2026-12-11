/**
 * Offline curated snapshot of widely-used official GitHub Actions pinned to 40-char commit SHAs.
 * Used for 0-network offline browser diff previews; for live resolution of arbitrary private/public
 * third-party actions, use `runnerproof-cli pin --write` locally via `git ls-remote`.
 */
export const KNOWN_ACTIONS_SNAPSHOT_DATE = "2026-12-06";

export interface KnownActionPin {
  sha: string;
  tag: string;
}

export const KNOWN_ACTION_PINS: Readonly<Record<string, KnownActionPin>> = {
  // Core actions/*
  "actions/checkout@v4": { sha: "11bd71901bbe5b1630ceea73d27597364c9af683", tag: "v4.2.2" },
  "actions/checkout@v3": { sha: "f43a0e5ff2bd294095638e18286ca9a3d1956744", tag: "v3.6.0" },
  "actions/setup-node@v4": { sha: "39370e3970a6d050c480ffad4ff0ed4d3fdee5af", tag: "v4.1.0" },
  "actions/setup-node@v3": { sha: "1a4442cacd436585916779262731d5b162bc6ec7", tag: "v3.8.2" },
  "actions/setup-python@v5": { sha: "0b93645e9fea7318ecaed2b359559ac225c90a2b", tag: "v5.3.0" },
  "actions/setup-go@v5": { sha: "3041bf56c941b39c61721a86cd11f3bb1338122a", tag: "v5.2.0" },
  "actions/setup-java@v4": { sha: "8df1039502a15bceb9433410b1a100fbe190c53b", tag: "v4.5.0" },
  "actions/setup-dotnet@v4": { sha: "3e891b0cb619bf60e2c25674b222b8940e2c1c25", tag: "v4.1.0" },
  "actions/cache@v4": { sha: "6849a6489940f00c2f30c0fb92c6274307ccb58a", tag: "v4.1.2" },
  "actions/cache/restore@v4": { sha: "6849a6489940f00c2f30c0fb92c6274307ccb58a", tag: "v4.1.2" },
  "actions/cache/save@v4": { sha: "6849a6489940f00c2f30c0fb92c6274307ccb58a", tag: "v4.1.2" },
  "actions/upload-artifact@v4": { sha: "b4b15b8c7c6ac21ea08fcf65892d2ee8f75cf882", tag: "v4.4.3" },
  "actions/download-artifact@v4": { sha: "fa0a91b85d4f404e444e00e005971372dc801d16", tag: "v4.1.8" },
  "actions/github-script@v7": { sha: "60a0d83039c74a4aee543508d2ffcb1c3799cdea", tag: "v7.0.1" },
  "actions/attest-build-provenance@v2": { sha: "c074443f1aee8d4aeeae555aebba3282517141b2", tag: "v2.2.3" },
  "actions/attest-build-provenance@v1": { sha: "1c608d11d69870c2092266b3f9a6f3abbf17002c", tag: "v1.4.3" },
  "actions/dependency-review-action@v4": { sha: "3b139cfc5fae8b618d3eae3675e383bb1769c019", tag: "v4.5.0" },
  "actions/deploy-pages@v4": { sha: "d6db90164ac5ed86f2b6aed7e0febac5b3c0c03e", tag: "v4.0.5" },
  "actions/upload-pages-artifact@v3": { sha: "56afc609e74202658d3ffba0e8f6dda462b719fa", tag: "v3.0.1" },
  "actions/configure-pages@v5": { sha: "983d7736d9b0ae728b81ab479565c72886d7745b", tag: "v5.0.0" },
  "actions/stale@v9": { sha: "28ca1036281a5e5922ead5184a1bbf96e5fc984e", tag: "v9.0.0" },
  "actions/labeler@v5": { sha: "8558fd74291d67161a8a78ce36a881fa63b766a9", tag: "v5.0.0" },
  "actions/create-github-app-token@v1": { sha: "5d869da34e18e7287c1daad50e0b8ea0f506ce69", tag: "v1.11.0" },

  // GitHub official
  "github/codeql-action/init@v3": { sha: "f09c1c0a94de965c15400f5634aa42fac8fb8f88", tag: "v3.27.5" },
  "github/codeql-action/analyze@v3": { sha: "f09c1c0a94de965c15400f5634aa42fac8fb8f88", tag: "v3.27.5" },
  "github/codeql-action/upload-sarif@v3": { sha: "f09c1c0a94de965c15400f5634aa42fac8fb8f88", tag: "v3.27.5" },

  // Docker official
  "docker/setup-buildx-action@v3": { sha: "c47758b77c9736f4b2ef4073d4d51994fabfe349", tag: "v3.7.1" },
  "docker/setup-qemu-action@v3": { sha: "49b3bc8e6bdd4a60e6116a5414239cba5943d3cf", tag: "v3.2.0" },
  "docker/login-action@v3": { sha: "9780b0c442fbb1117ed29e0efdff1e18412f7567", tag: "v3.3.0" },
  "docker/metadata-action@v5": { sha: "8e5442c4ef9f78752691e2d8f8d19755c6f78e81", tag: "v5.5.1" },
  "docker/build-push-action@v6": { sha: "48aba3b46d1b1fec4febb7c5d0c644b249a11355", tag: "v6.10.0" },

  // Cloud OIDC official
  "aws-actions/configure-aws-credentials@v4": { sha: "e3dd6a429d7300a6a4c196c26e071d42e0343502", tag: "v4.0.2" },
  "aws-actions/amazon-ecr-login@v2": { sha: "062b18b96a7aff071d4dc91bc00c4c1a7945b076", tag: "v2.0.1" },
  "google-github-actions/auth@v2": { sha: "6fc4af4b145ae7821d527454aa9bd537d1f2dc5f", tag: "v2.1.7" },
  "google-github-actions/setup-gcloud@v2": { sha: "6189d56e4096ee891640bb02ac264be376592d6a", tag: "v2.1.2" },
  "azure/login@v2": { sha: "a65d910e8af852a8061c627c456678983e180302", tag: "v2.2.0" },

  // Toolchains & DevSecOps
  "pnpm/action-setup@v4": { sha: "fe02b34f77f8bc703788d5817da081398fad5dd2", tag: "v4.0.0" },
  "oven-sh/setup-bun@v2": { sha: "735343b667d3e6f658f44d0eca948eb6282f2b76", tag: "v2.0.2" },
  "astral-sh/setup-uv@v4": { sha: "d8db0a86d3d88f3017a4e6b8a1e2b234e7a0a1b5", tag: "v4.0.0" },
  "hashicorp/setup-terraform@v3": { sha: "b9cd54a3c349d3f38e8881555d616ced269862dd", tag: "v3.1.2" },
  "aquasecurity/trivy-action@master": { sha: "ed142fd0673e97e23eac54620cfb913e5ce36c25", tag: "v0.36.0" },
  "sigstore/cosign-installer@v3": { sha: "dc72c7d5c4d10cd6bcb8cf6e3fd625a9e5e537da", tag: "v3.7.0" },
  "softprops/action-gh-release@v2": { sha: "c062e08bd532815e2082a85e87e3ef29c3e6d191", tag: "v2.0.8" },
  "cloudflare/wrangler-action@v3": { sha: "b2a0191ce60d21388e1a8dcc968b4e9966f938e1", tag: "v3.11.0" },
  "codecov/codecov-action@v4": { sha: "b9fd7d16f6d7d1b5d2bec1a2887e65ceed900238", tag: "v4.6.0" },
  "dorny/paths-filter@v3": { sha: "de90cc6fb38fc0963ad72b210f1f284cd68cea36", tag: "v3.0.2" },
};

export function lookupKnownPin(usesRef: string): KnownActionPin | undefined {
  const cleaned = usesRef.trim().replace(/^['"]|['"]$/g, "");
  if (KNOWN_ACTION_PINS[cleaned]) return KNOWN_ACTION_PINS[cleaned];
  // Fallback match major version e.g. actions/checkout@v4.2.0 -> actions/checkout@v4
  const m = cleaned.match(/^([^@]+)@(v\d+)\.\d+(?:\.\d+)?$/);
  if (m) {
    const majorKey = `${m[1]}@${m[2]}`;
    if (KNOWN_ACTION_PINS[majorKey]) return KNOWN_ACTION_PINS[majorKey];
  }
  return undefined;
}
