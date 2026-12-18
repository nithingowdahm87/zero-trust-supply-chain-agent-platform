---
name: supply-chain-verifier
description: >-
  Runs the repository's repeatable static, policy, and IaC verification suite
  (actionlint, zizmor, trivy config, kyverno test, and terraform validate) and
  reports exact commands, exit codes, and a pass/fail summary table. Do not use
  for runtime cluster penetration testing or deploying live infrastructure.
---

# Supply Chain & Platform Verification Workflow

Execute this verification runbook after editing workflows, Kubernetes/Kyverno policies, or Terraform modules, or before declaring any phase complete.

## Verification Steps

1. **Verify Available Tooling**:
   - Check that required CLIs exist in `PATH` (`actionlint`, `zizmor`, `trivy`, `kyverno`, `terraform`). If any are missing, report them clearly as `SKIPPED (missing binary)` rather than fabricating results.
2. **Run Each Applicable Check** (from the repository root):
   - **GitHub Actions syntax**: `actionlint` (run if `.github/workflows/*.y*ml` exists).
   - **GitHub Actions security**: `zizmor .github/workflows` (run if `.github/workflows/*.y*ml` exists).
   - **IaC & manifest misconfigurations**: `trivy config --exit-code 1 --severity HIGH,CRITICAL .`
   - **Kyverno policy tests**: `kyverno test platform/kyverno` (run if Kyverno test fixtures exist under `platform/kyverno`).
   - **Terraform validation**: for each root module under `infra/terraform/`, run `terraform -chdir=<dir> fmt -check` and `terraform -chdir=<dir> validate` (run `terraform init -backend=false` first if `.terraform/` is absent).
3. **Collect Evidence**:
   - Capture the exact command, exit code, and concise finding summary for every check. Do not suppress non-zero exit codes.

## Required Output Format

Return a markdown table followed by any failing output excerpts:

| Check | Exact Command | Exit Code | Status | Notes |
| :--- | :--- | :--- | :--- | :--- |
| `actionlint` | `actionlint` | `0` / `N/A` | PASS / FAIL / SKIPPED | ... |
| `zizmor` | `zizmor .github/workflows` | `0` / `N/A` | PASS / FAIL / SKIPPED | ... |
| `trivy config` | `trivy config --exit-code 1 --severity HIGH,CRITICAL .` | `0` / `N/A` | PASS / FAIL / SKIPPED | ... |
| `kyverno test` | `kyverno test platform/kyverno` | `0` / `N/A` | PASS / FAIL / SKIPPED | ... |
| `terraform validate` | `terraform -chdir=... validate` | `0` / `N/A` | PASS / FAIL / SKIPPED | ... |
