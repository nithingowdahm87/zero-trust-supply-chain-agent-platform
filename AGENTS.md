# Project 3: Zero-Trust Software Supply Chain & Sandboxed AI-Agent Execution Platform

## Overview

This repository implements a defense-in-depth, zero-trust platform for building, attesting, and executing untrusted AI-agent workloads on a local Kind (Kubernetes v1.35) cluster using Docker Hub (`docker.io/YOUR_DOCKERHUB_USER/zero-trust-agent`). Every artifact is cryptographically verified from CI commit to runtime kernel boundary.

## Target 4-Layer Architecture

1. **CI Hardening**: 40-char commit SHA pinning for all GitHub Actions, `zizmor`, `actionlint`, Gitleaks, Semgrep, Trivy, and automated dependency updates (Dependabot/Renovate).
2. **Supply Chain Integrity**: Syft SBOM generation, keyless Cosign signing, GitHub Artifact Attestations (`actions/attest-build-provenance` / `actions/attest`), and admission enforcement via Kyverno CEL `ImageValidatingPolicy`.
3. **Sandboxed AI-Agent Execution**: `kubernetes-sigs/agent-sandbox` with `SandboxWarmPool`, gVisor (`runsc`) `RuntimeClass`, and default-deny + explicit Cilium FQDN egress policies.
4. **Runtime Enforcement & Cryptographic Identity**: Cilium Tetragon `TracingPolicy` blocking `sys_setns` container escapes, Falco detections with automated kill-switch runbooks, and SPIFFE/SPIRE + Kubernetes v1.35 `PodCertificateRequest` mTLS.

## Hard Invariants

- **Attestations**: NEVER use `slsa-framework/slsa-github-generator` (archived Dec 2, 2026); ALWAYS use `actions/attest-build-provenance` or `actions/attest`.
- **Action Pinning**: NEVER use floating tags (`@v4`, `@main`); pin every GitHub Action to a full 40-character commit SHA with an inline version comment (e.g., `# v4.2.2`).
- **Immutability & Identity**: NEVER use `:latest` container tags or static cloud keys; use `@sha256:...` digest pinning and GitHub OIDC keyless signing.
- **GitHub Auth & Secrets**: Use the already-authenticated `gh` CLI for GitHub operations; NEVER write secrets, credentials, or tokens to disk or git.
- **Schema Grounding**: Before authoring CRDs or API versions for Kyverno, Cilium, Tetragon, gVisor, or `agent-sandbox`, verify current upstream schemas via the `context7` MCP server.

## Standard Repository Layout

```text
docs/adr/                 # Architecture Decision Records
.github/workflows/        # Hardened CI/CD and attestation pipelines
app/                      # Sample AI-agent workload and container build
infra/terraform/          # Legacy EKS/VPC Terraform blueprint (retained, inactive for local Kind)
platform/
  local-kind/             # Local Kind v1.35 cluster config & Cilium Helm values
  kyverno/                # ImageValidatingPolicy & admission guardrails
  agent-sandbox/          # Sandbox, SandboxTemplate, SandboxWarmPool
  cilium/                 # Default-deny & FQDN CiliumNetworkPolicy
  tetragon/               # TracingPolicy runtime syscall enforcement
  falco/                  # Runtime detection rules & kill-switch runbooks
  spire/                  # SPIFFE/SPIRE + PodCertificateRequest mTLS
scripts/                  # Tooling installers and verification helpers
evidence/                 # Captured audit outputs, SBOMs, and test logs
```
