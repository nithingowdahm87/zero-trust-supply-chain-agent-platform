# ADR-0002: Adopt GitHub Artifact Attestations, Keyless Cosign, and Kyverno v1.20 CEL `ImageValidatingPolicy`

- **Date:** 2026-12-18
- **Owners:** Supply Chain Engineer, Platform Security Lead

## Status

Accepted

## Context

On **December 2, 2026**, upstream **`slsa-framework/slsa-github-generator`** was officially **archived** and transitioned to read-only status. Continuing to depend on it creates unmaintained supply-chain risk for build provenance generation and contradicts upstream SLSA guidance.

Simultaneously, **Kyverno `v1.20.0`** removed the legacy `kyverno.io` `ClusterPolicy` execution engine in favor of Kubernetes-aligned **CEL-based policy types** (`policies.kyverno.io/v1` `ValidatingPolicy` and `ImageValidatingPolicy`).

The platform requires a maintained, zero-static-secret build-to-admission chain of custody ensuring that every container image deployed into `agent-sandboxes` (and platform control-plane namespaces) is:
1. Built exclusively by this repository's SHA-pinned `main` CI workflow.
2. Free of fixable HIGH/CRITICAL vulnerabilities and accompanied by a machine-readable SBOM.
3. Cryptographically signed and attested without long-lived private signing keys or cloud secrets.
4. Verified strictly by immutable `@sha256:...` digest at Kubernetes admission time.

## Threat Model

- **Trust Boundary:** The GitHub Actions CI build environment, OCI container registry (GHCR / optionally mirrored to ECR), and Kubernetes admission webhook boundary (`kyverno`). Any artifact crossing from CI to cluster admission is presumed potentially tampered or spoofed unless cryptographically verified.
- **Attacker Capabilities:** Compromise of an upstream floating action tag, registry push credentials theft attempting to overwrite `:latest` or push unsigned images, substitution of an un-attested image digest, or injection of malformed/unverified SBOM payloads.
- **Abuse Vectors:**
  - Unmaintained/archived provenance generator vulnerabilities going unpatched.
  - TOCTOU tag mutation between Trivy scan, signing, and Kubernetes image pull.
  - Forged provenance generated from an unreviewed fork branch or arbitrary workflow file.
  - Stripped OCI 1.1 referrer bundles during `docker pull && docker push` registry mirroring.
  - Admission webhook deadlock if `failurePolicy: Fail` blocks Kyverno or `kube-system` restarts.
- **Blast-Radius Assumption:** Even if a registry token is stolen or a cluster operator manually applies a raw Pod manifest referencing `:latest` or an external image, Kubernetes admission MUST reject it deterministically before scheduling.

## Decision

We standardize Layer 2 on **GitHub Artifact Attestations (`v4`) + Keyless Cosign (`v3.1.7`) + Syft SBOM + Kyverno `v1.20.0` CEL policies**:

1. **Ban `slsa-framework/slsa-github-generator`**: Forbidden across all workflows and documentation (except historical references to its Dec 2, 2026 archival).
2. **CI Build, Scan, Sign & Attest Pipeline (`.github/workflows/build-sign-attest.yml`)**:
   - Pin every GitHub Action to a 40-char commit SHA with an inline `# vX.Y.Z` tag; declare top-level `permissions: {}` and grant job-level minimums only (`contents: read`, `packages: write`, `id-token: write`, `attestations: write`, `artifact-metadata: write`).
   - Push image with an immutable short-SHA tag (never `:latest`) and capture its `@sha256:...` digest; run **Syft** (SPDX JSON + CycloneDX JSON) and **Trivy** (`--exit-code 1 --severity HIGH,CRITICAL --ignore-unfixed`) against the **pushed immutable digest** before signing.
   - Sign keyless via **`cosign v3.1.7`** (`cosign sign --yes`), emitting a Sigstore protobuf bundle as an **OCI 1.1 referrer** (bound to GitHub OIDC identity).
   - Generate SLSA build provenance via **`actions/attest-build-provenance@v4`** (built on `actions/attest@v4`) and canonical SPDX SBOM attestation via **`actions/attest@v4`** (`sbom-path`, max 16 MB), both with `push-to-registry: true`, **tagless** `subject-name`, and `subject-digest`. (Retain CycloneDX JSON as a workflow artifact unless additionally asserted by policy.)
   - Promote strictly by immutable `@sha256:...` digest (`.github/workflows/promote-digest.yml` re-verifies with `cosign verify` and `gh attestation verify oci://... --repo <owner>/<repo> --signer-workflow <owner>/<repo>/.github/workflows/build-sign-attest.yml --source-ref refs/heads/main`, and guards `workflow_dispatch` to `main` + Environment approval). Mirroring between GHCR and ECR MUST use `crane`/`oras copy --recursive` to preserve OCI 1.1 referrers.
3. **Kyverno `v1.20.0` CEL Admission Policies (`platform/kyverno/policies/`, `policies.kyverno.io/v1`)**:
   - **`require-digest-and-registry.yaml` (`ValidatingPolicy`)**: Deterministic, registry-free CEL check rejecting `:latest`, non-digest image references, and **any registry outside `ghcr.io/<owner>/<repo>/*`** (plus an explicit pinned allowlist for system add-ons) across `containers`, `initContainers`, `ephemeralContainers`, and `CREATE`+`UPDATE` on `Pod`, `Deployment`, `StatefulSet`, `DaemonSet`, `Job`, `CronJob`, `ReplicaSet`, `pods/ephemeralcontainers`, `Sandbox` (`agents.x-k8s.io/v1beta1`), and `SandboxTemplate` (`extensions.agents.x-k8s.io/v1beta1`). Runs 100% offline in `kyverno test`.
   - **`enforce-sandbox-hardening.yaml` (`ValidatingPolicy`)**: Enforces invariants PSS `restricted` misses — `runtimeClassName: gvisor`, `readOnlyRootFilesystem: true`, `automountServiceAccountToken: false`, blocks `SandboxClaim` `spec.env` / `volumeClaimTemplates` warm-pool bypasses, and guards removal of `security.platform.io/quarantine=true` on `UPDATE`.
   - **`verify-agent-signature.yaml` (`ImageValidatingPolicy`)**: Verifies Cosign v3 keyless OIDC signatures (`issuer: https://token.actions.githubusercontent.com`, exact `subject` pinned to `build-sign-attest.yml@refs/heads/main`) with `mutateDigest: true`, `verifyDigest: true`, `required: true`, and `failurePolicy: Fail` across `containers`, `initContainers`, and `ephemeralContainers` (`CREATE`+`UPDATE`). Uses **explicit `spec.images` CEL extractors** for `SandboxTemplate`/`Sandbox` so custom CRDs never pass vacuously.
   - **`verify-agent-attestations.yaml` (`ImageValidatingPolicy`)**: Uses `verifyAttestationSignatures(image, attestations.x, [attestors.github_actions]) > 0` gating `extractPayload(...)` to verify SLSA provenance (`https://slsa.dev/provenance/v1`) and SPDX SBOM (`https://spdx.dev/Document`) attestations bound to the same OIDC workflow identity, with explicit `spec.images` CEL extractors for `SandboxTemplate`/`Sandbox`.
   - Because `require-digest-and-registry.yaml` blocks unapproved registries explicitly, `ImageValidatingPolicy` scoping `matchImageReferences` to `ghcr.io/<owner>/<repo>/*` cannot be bypassed by `docker.io/*` images. Exclude only `kube-system` and `kyverno` namespaces from `failurePolicy: Fail` (strictly RBAC-restricted + audited to prevent bypass).

## Alternatives Considered

1. **Retain `slsa-framework/slsa-github-generator` (Pinned to Final Pre-Archival SHA)**
   - *Pros:* Familiar reusable-workflow architecture for teams with pre-2026 SLSA pipelines.
   - *Cons:* Officially archived December 2, 2026 — zero security patches, breaking changes as GitHub Actions runners/OIDC evolve, and more complex reusable-workflow wiring than native Artifact Attestations.
   - *Why Rejected:* Violates repository hard invariants and introduces immediate technical debt and unpatched supply-chain exposure.
2. **Legacy Kyverno `ClusterPolicy` (`kyverno.io/v1` `verifyImages`)**
   - *Pros:* Abundant pre-2026 blog tutorials and older offline `kyverno test` examples.
   - *Cons:* Execution engine **completely removed in Kyverno `v1.20.0`**; incompatible with current installed `kyverno` CLI (`v1.20.0`) and lacks native Kubernetes CEL composability (`extractPayload`, standard `matchConstraints`).
   - *Why Rejected:* Hard-deprecated/removed in the target version (`v1.20.0`).
3. **Static Cosign Keypair Stored in GitHub Secrets + Public Key ConfigMap**
   - *Pros:* Avoids runtime dependency on Fulcio/Rekor transparency log.
   - *Cons:* Introduces long-lived private key management, rotation toil, and catastrophic blast radius if leaked — violating zero-static-secret zero-trust principles.
   - *Why Rejected:* Keyless OIDC + bundled Rekor inclusion proofs eliminate static signing keys while preserving offline admission verification against cached TUF/trusted roots.

## Consequences

- **Positive:**
  - Zero static signing keys; cryptographic provenance is tied directly to GitHub OIDC identity (`build-sign-attest.yml@refs/heads/main`).
  - Maintained, native GitHub ecosystem integration (`actions/attest@v4` + `gh attestation verify`).
  - Full alignment with Kyverno `v1.20.0` CEL engine and faster, composable admission checks.
  - Clean separation between deterministic offline `ValidatingPolicy` CI tests and live cryptographic `ImageValidatingPolicy` verification.
- **Negative / Operational Overhead:**
  - **Offline `kyverno test` limitation:** `ImageValidatingPolicy` expressions calling `verifyImageSignatures`, `verifyAttestationSignatures`, and `extractPayload` require live OCI registry pulls and cannot verify real cryptographic bundles offline. Mitigation: keep `ValidatingPolicy` tests in `kyverno test platform/kyverno` and run real registry verification in `scripts/verify-supply-chain.sh` / live cluster admission tests after GHCR publish.
  - **Cosign v3 bundle format check:** Cosign v3.1.7 emits Sigstore protobuf bundles (`application/vnd.dev.sigstore.bundle.v0.3+json`) as OCI 1.1 referrers by default (not legacy `.sig` tags); verify exact Kyverno v1.20 `cosign` attestor parsing + `trustedRoot` settings against live GHCR in Phase 3.
  - **GHCR vs. AWS ECR referrers:** Confirm ECR region OCI 1.1 referrer support before mirroring images; standard `docker pull/push` strips referrers and breaks admission.
  - **Public Sigstore dependency:** Signing requires Fulcio/Rekor reachability in CI; admission avoids per-pod Rekor calls by verifying bundled inclusion proofs against a cached trusted root.
  - **SBOM size cap:** `actions/attest@v4` `sbom-path` enforces a 16 MB limit (easily satisfied by the static Go agent, but monitored if larger images are added).
- **Follow-Up Work Required:**
  - Resolve exact 40-char commit SHAs for every Action and `@sha256:...` base image digests live in Phase 3.
  - Author `.github/workflows/*.yml`, `.github/dependabot.yml`, `app/`, and `platform/kyverno/` (Track 1/2).
  - Verify exact `verifyAttestationSignatures` OCI referrer `artifactType` matching between `actions/attest@v4` and Kyverno `v1.20.0` against a live GHCR push and record proofs in `evidence/supply-chain/`.

## Verification Gate

- `actionlint` -> exit `0`
- `zizmor --persona=pedantic .github/workflows` -> exit `0`
- `trivy config --exit-code 1 --severity HIGH,CRITICAL .` -> exit `0`
- `kyverno test platform/kyverno` -> exit `0` (all `ValidatingPolicy` digest, registry-allowlist, and sandbox-hardening fixtures pass/fail as declared)
- `! grep -rnE --exclude-dir=tests 'slsa-framework/slsa-github-generator|:latest\b' .github/workflows platform/kyverno/policies` -> exit `0` (zero matches outside intentional negative test fixtures)
- Online post-build checks (Phase 3+, recorded under `evidence/supply-chain/`):
  - `trivy image --exit-code 1 --severity HIGH,CRITICAL --ignore-unfixed <image>@sha256:<digest>` -> exit `0`
  - `syft <image>@sha256:<digest> -o spdx-json=evidence/supply-chain/sbom.spdx.json` -> exit `0`
  - `cosign verify --certificate-identity <wf-id> --certificate-oidc-issuer https://token.actions.githubusercontent.com <image>@sha256:<digest>` -> exit `0`
  - `gh attestation verify oci://<image>@sha256:<digest> --repo <owner>/<repo> --signer-workflow <owner>/<repo>/.github/workflows/build-sign-attest.yml --source-ref refs/heads/main` -> exit `0`
  - Live cluster admission rejects an unsigned, external-registry, or `:latest` Pod / `SandboxTemplate` (and `SandboxClaim` with `spec.env`) and admits the signed, attested `@sha256:...` digest.
