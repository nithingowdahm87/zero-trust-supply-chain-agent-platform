---
trigger: glob
globs: ".github/workflows/*.yml, .github/workflows/*.yaml"
---

# GitHub Actions Supply Chain Rules

Apply these mandatory controls whenever creating or editing GitHub Actions workflows:

- **40-Char Commit SHA Pinning**: Every `uses:` reference (including reusable workflows) MUST be pinned to a full 40-character hexadecimal commit SHA with an inline tag comment (e.g., `uses: actions/checkout@<40-char-sha> # v4.2.2`). Floating tags (`@v4`, `@main`, `@latest`) are forbidden.
- **Minimal Permissions**: Declare `permissions: {}` at the workflow top level and grant only the exact minimum permissions required at the individual job level (e.g., `contents: read`, `id-token: write`, `attestations: write`).
- **Credential Hygiene**: Set `persist-credentials: false` on every `actions/checkout` step. Never pass long-lived cloud secrets; use OIDC federation (`aws-actions/configure-aws-credentials` with `role-to-assume`).
- **Artifact Attestations**: NEVER use `slsa-framework/slsa-github-generator` (archived Dec 2, 2026). Always use `actions/attest-build-provenance` or `actions/attest` for provenance and SBOM/artifact attestations.
- **Static & Security Linting**: Workflows must pass `actionlint` and `zizmor` with zero warnings or findings. Avoid script injection from untrusted `${{ github.event.* }}` inputs by passing them through environment variables.
