# Platform Architecture — Zero-Trust Software Supply Chain & Sandboxed AI-Agent Execution Platform

> **Phase:** Phase 2 (Design & Governance Only)  
> **Last Grounded:** December 18, 2026  
> **Scope:** Design contract for Layers 1–4 across CI/CD, supply-chain admission, EKS/gVisor sandboxing, and runtime enforcement + cryptographic identity. No application code, workflows, Terraform, or Kubernetes manifests are authored in this phase.

---

## 1. End-to-End Defense-in-Depth Architecture

```mermaid
flowchart TB
    subgraph L1["Layer 1: CI Hardening (GitHub Actions)"]
        DEV["Developer Commit / PR"] --> GHA["SHA-Pinned Workflows\n(permissions: {}, persist-credentials: false)"]
        GHA --> LINT["actionlint 1.7.12 + zizmor 1.33.1\nGitleaks + Semgrep + go test"]
        LINT --> BUILD["Multi-stage Static Go Agent\n(Distroless/Chainguard nonroot)"]
        BUILD --> SCAN["Trivy 0.77.0 (FS, config, image)\nSyft 1.57.2 (SPDX + CycloneDX SBOM)"]
    end

    subgraph L2["Layer 2: Supply Chain Integrity & Admission"]
        SCAN --> SIGN["Cosign v3.1.7 Keyless Sign\n(Sigstore Bundle, OCI 1.1 Referrer)"]
        SCAN --> ATTEST["actions/attest-build-provenance@v4\n+ actions/attest@v4 (SLSA + SPDX SBOM)"]
        SIGN --> REG[("GHCR (OCI 1.1 Referrers)\nImmutable @sha256: Digest")]
        ATTEST --> REG
        REG --> KYV["Kyverno v1.20.0 (policies.kyverno.io/v1)\nValidatingPolicy + ImageValidatingPolicy\n(Digest + Registry Allowlist + gVisor + Sig/Attest)"]
    end

    subgraph L3["Layer 3: Sandboxed AI-Agent Execution (EKS v1.35)"]
        KYV -->|Admitted Digest Only| POOL["agent-sandbox v1beta1 (ns: agent-sandboxes)\nSandboxWarmPool -> SandboxClaim"]
        POOL --> GVISOR["gVisor (runsc, systrap) RuntimeClass\nIsolated Node Pool, PSS restricted"]
        GVISOR --> CILIUM["Cilium (cilium.io/v2, native ENI)\nDefault-Deny + DNS Proxy + toFQDNs"]
        CILIUM -->|TCP/443 api.github.com| EXT["Allowlisted External FQDN"]
        CILIUM -.->|DROP| IMDS["IMDS 169.254.169.254 & RFC1918"]
    end

    subgraph L4["Layer 4: Runtime Enforcement & Cryptographic Identity"]
        SPIRE["SPIFFE/SPIRE (k8s_psat)\n+ PodCertificateRequest v1beta1\n(ED25519, >=3600s TTL, credentialBundlePath)"] -->|mTLS TLS 1.3| GVISOR
        ORCH["Orchestrator / Tool Gateway\n(runc, SPIFFE SAN Allowlist)"] <-->|mTLS| GVISOR
        TET["Cilium Tetragon (cilium.io/v1alpha1)\nTracingPolicyNamespaced: sys_setns/unshare Sigkill"] -.->|Host Kernel Boundary| GVISOR
        FALCO["Falco (driver.kind=modern_ebpf) + agentic-covenants\nHTTP JSON -> Falcosidekick -> Kill-Switch"] -.->|Quarantine Label (egressDeny/ingressDeny)| CILIUM
        FALCO -.->|Revoke SVID Denylist + Delete Claim| POOL
        GVISOR -.->|Inner-Sandbox Seccheck Logs| SIEM["WORM / Forensic Audit Store"]
    end
```

### Trust Boundaries
1. **Source -> CI Runner (`L1`)**: Untrusted PR inputs, third-party GitHub Actions, and dependencies must not inject scripts, exfiltrate OIDC tokens, or leak secrets.
2. **CI -> Registry -> Kubernetes API (`L2`)**: Only immutable `@sha256:...` digests signed by this repository's `main` workflow identity with valid SLSA provenance and SPDX SBOM attestations may be admitted.
3. **Kubernetes Control Plane / Host Kernel -> AI-Agent Sandbox (`L3`)**: Untrusted prompts and model-driven tool calls execute inside ephemeral, single-session `gVisor` (`runsc`) sandboxes with read-only root filesystems, zero AWS Pod Identity bindings, and default-deny Cilium egress.
4. **Sandbox / Workload -> Host & Peer Services (`L4`)**: Peer-to-peer calls require TLS 1.3 mTLS authenticated by short-TTL SPIFFE X.509 credentials; host kernel escapes (`sys_setns`, `ptrace`, `bpf`, module loads) are terminated by Tetragon (`Sigkill`) and anomalous runtime behaviors trigger Falco-driven quarantine and revocation.

---

## 2. Four-Layer Defense-in-Depth Summary

| Layer | Purpose | Core Components | Key Hard Invariants |
| :--- | :--- | :--- | :--- |
| **Layer 1: CI Hardening** | Prevent workflow poisoning, credential leaks, and vulnerable builds | GitHub Actions, Dependabot, `actionlint`, `zizmor`, Gitleaks, Semgrep, Trivy, `go test` | 40-char commit SHA pinning (`# vX.Y.Z`); top-level `permissions: {}`; `persist-credentials: false`; `env:` indirection for `github.event.*`; zero static AWS/LLM keys |
| **Layer 2: Supply Chain Integrity** | Bind running container digests cryptographically to audited CI builds | Syft 1.57.2 (SPDX + CycloneDX), Cosign v3.1.7 keyless (OCI 1.1 referrer bundle), `actions/attest-build-provenance@v4`, `actions/attest@v4`, Kyverno v1.20.0 CEL | No `slsa-framework/slsa-github-generator` (archived Dec 2, 2026); tagless `subject-name` + `subject-digest`; digest-only promotion (`@sha256:...`); explicit registry allowlist; `policies.kyverno.io/v1` with custom `spec.images` extractors for CRDs |
| **Layer 3: Sandboxed Execution** | Contain prompt-injection RCE, SSRF, and data exfiltration on hardened EKS | Terraform EKS v1.35 blueprint (`awslabs/ai-on-eks`), `kubernetes-sigs/agent-sandbox` (`agent-sandboxes` ns), gVisor (`runsc`, `systrap`), Cilium `cilium.io/v2` native ENI | Private EKS API, CMK KMS, IMDSv2 + `hop_limit=1`, Pod Identity only for system add-ons; PSS `restricted` + Kyverno `ValidatingPolicy` enforcing `runtimeClassName: gvisor`, RO rootfs, `automountServiceAccountToken: false`; one-session-one-sandbox; default-deny + `egressDeny`/`ingressDeny` quarantine |
| **Layer 4: Runtime & Identity** | Block host escapes, detect anomalous agent behavior, eliminate bearer tokens | Tetragon `TracingPolicyNamespaced`, Falco `driver.kind: modern_ebpf` (`peopleforrester/agentic-covenants`), SPIFFE/SPIRE (`k8s_psat`), K8s v1.35 `PodCertificateRequest` | `sys_setns`/`sys_unshare` -> `Sigkill` (primary enforcement on `runc` control plane; `runsc` baselined before `Sigkill`); Falco 0.44+ HTTP JSON -> Falcosidekick (no gRPC, no `gvisor` engine) + gVisor `seccheck` stream; deterministic quarantine kill-switch; ED25519 atomic `credentialBundlePath` (`>= 3600s` TTL) + `spiffe-helper` sidecar in CSI fallback |

---

## 3. Verified Late-2026 API, CRD, and Action Version Matrix

All API groups, versions, and key fields below were grounded via the `context7` MCP server and official upstream release documentation on **December 18, 2026**.

| Component | API Group / Action | Verified Version / Status | Key Verified Fields / Constraints |
| :--- | :--- | :--- | :--- |
| **GitHub Provenance Attestation** | `actions/attest-build-provenance` *(built on `actions/attest`)* | `v4` (pin to 40-char SHA in Phase 3) | Permissions: `id-token: write`, `attestations: write`, `packages: write`, `artifact-metadata: write`, `contents: read`. Replaces archived `slsa-framework/slsa-github-generator` (Dec 2, 2026). |
| **GitHub SBOM / Custom Attestation** | `actions/attest` | `v4` (pin to 40-char SHA in Phase 3) | Modes: provenance (default), SBOM (`sbom-path`, max 16 MB), custom (`predicate-type` + `predicate`/`predicate-path`). With `push-to-registry: true`, `subject-name` MUST be fully qualified **without tag** and paired with `subject-digest`. |
| **Kyverno Image Policy** | `policies.kyverno.io/v1` (`ImageValidatingPolicy`) | Kyverno `v1.20.0` (legacy `ClusterPolicy` / `kyverno.io` engine removed) | CEL helpers: `images.containers` / `initContainers` / `ephemeralContainers` (auto-extracted only for built-in Pod/controller kinds — **custom `spec.images` extractors REQUIRED for `SandboxTemplate`/`Sandbox`**), `verifyImageSignatures(image, [attestors.x])`, `verifyAttestationSignatures(image, attestations.y, [attestors.x])`, `extractPayload(image, attestations.y)` (must gate on `verifyAttestationSignatures(...) > 0`). |
| **Kyverno Validation Policy** | `policies.kyverno.io/v1` (`ValidatingPolicy`) | Kyverno `v1.20.0` | Offline deterministic CEL checks (`@sha256:...` digest-only, registry allowlist, `runtimeClassName: gvisor`, `readOnlyRootFilesystem: true`, `automountServiceAccountToken: false`, `SandboxClaim` bypass guard) run natively via `kyverno test`. |
| **Agent Sandbox (Core)** | `agents.x-k8s.io/v1beta1` (`Sandbox`) | OSS controller `v1beta1` *(GKE add-on serves `v1alpha1`)* | Pin exact OSS release manifest (`sandbox-with-extensions.yaml`); do not mix `v1alpha1` and `v1beta1`. Deployed in dedicated namespace `agent-sandboxes`. |
| **Agent Sandbox (Extensions)** | `extensions.agents.x-k8s.io/v1beta1` (`SandboxTemplate`, `SandboxWarmPool`, `SandboxClaim`) | OSS controller `v1beta1` *(GKE add-on serves `v1alpha1`)* | In `v1beta1`, `SandboxClaim` references `spec.warmPoolRef.name` (in `v1alpha1` it referenced `spec.sandboxTemplateRef.name`). Restrict `SandboxClaim` `spec.env` / `volumeClaimTemplates` (which implicitly bypass warm pool). |
| **gVisor RuntimeClass** | `node.k8s.io/v1` (`RuntimeClass`) | GA (`v1`) | `metadata.name: gvisor`, `handler: runsc`, `scheduling.nodeSelector` + `tolerations` targeting isolated gVisor node pool (`platform = "systrap"` on non-metal EC2). |
| **Cilium Network Policy** | `cilium.io/v2` (`CiliumNetworkPolicy`, `CiliumClusterwideNetworkPolicy`) | Stable (`v2`) | `toFQDNs` requires `l7Proxy: true` (`--enable-l7-proxy=true`) and an explicit port `53` `toEndpoints` (`kube-dns`) rule with `rules.dns` (`matchName`/`matchPattern`). Cannot mix `toFQDNs` with other L3 selectors in the same egress stanza. Quarantine MUST use **`egressDeny` / `ingressDeny`** (`toEntities: ["all"]` / `fromEntities: ["all"]`) because empty `egress: []` is additive with allow rules. |
| **Tetragon Tracing Policy** | `cilium.io/v1alpha1` (`TracingPolicy`, `TracingPolicyNamespaced`) | Stable CRD (`v1alpha1`) | `spec.kprobes` hooking `sys_setns` and `sys_unshare` (`syscall: true`). Primary `Sigkill` enforcement targets `runc` control-plane/orchestrator pods; do **not** assume `matchPIDs: NotIn [0, 1]` catches single-process PID 1 `syscall(SYS_SETNS)` calls. Baseline `runsc` host syscalls before flipping `agent-sandboxes` policy from `Post` to `Sigkill`. |
| **K8s PodCertificateRequest** | `certificates.k8s.io/v1beta1` (`PodCertificateRequest`, `ClusterTrustBundle`) | **Beta in K8s v1.35** *(GA `v1` in K8s v1.37)* | Requires API server feature gate `PodCertificateRequest=true` on v1.35. Projected `podCertificate` volume uses `keyType: ED25519`, `maxExpirationSeconds` **>= `3600` (1 hour API minimum; signer-issued lifetimes cannot be shorter than `3600s`)**, `defaultMode: 0440` (with `fsGroup: 65532`), and atomic `credentialBundlePath`. Keep `spiffe-csi-driver` + `spiffe-helper` sidecar overlay as EKS managed control-plane fallback. |
| **SPIRE Controller Manager** | `spire.spiffe.io/v1alpha1` (`ClusterSPIFFEID`) | `v1alpha1` | Automates unique per-sandbox SPIRE registration entries (`spiffeIDTemplate` including `.PodMeta.Name`), declaratively excluding `security.platform.io/quarantine=true` via `podSelector.matchExpressions`; paired with `k8s_psat` node attestation. |
| **Falco Runtime Engine** | Falco Helm `driver.kind: modern_ebpf` (`falco.yaml`: `engine.kind: modern_ebpf`) | Falco `0.44+` *(native `gvisor` engine AND gRPC output removed in 0.44.0)* | Covers `runc` control-plane pods and host-side `runsc` syscalls. Forward alerts via **HTTP JSON** webhook to Falcosidekick (no gRPC). Pair with gVisor `seccheck` audit stream for inside-sandbox visibility. |

### Verified Local Security Tooling (Host Environment)

| CLI | Resolved Path | Installed Version |
| :--- | :--- | :--- |
| `actionlint` | `/home/nithi/.local/bin/actionlint` | `1.7.12` (Go `1.26.1`) |
| `zizmor` | `/home/nithi/.local/bin/zizmor` | `1.33.1` |
| `trivy` | `/home/nithi/.local/bin/trivy` | `0.77.0` |
| `syft` | `/home/nithi/.local/bin/syft` | `1.57.2` |
| `cosign` | `/home/nithi/.local/bin/cosign` | `v3.1.7` |
| `kyverno` | `/home/nithi/.local/bin/kyverno` | `v1.20.0` (built `2026-11-11`) |
| `kubectl` | `/home/nithi/.local/bin/kubectl` | Client `v1.35.0` |
| `helm` | `/home/nithi/.local/bin/helm` | `v4.3.3+gcd79a89` |
| `terraform` | `/home/nithi/.local/bin/terraform` | `v1.17.3` |

> **Not currently installed on host `PATH`:** `go`, `crane`, `oras`, `gitleaks`, and `semgrep` (run inside CI containers/pinned actions in Phase 3, or install locally via `scripts/install-tools.sh` if executing offline host checks).

---

## 4. Target Demo AI-Agent Workload Contract (`app/`)

To keep the platform self-contained with zero LLM billing secrets while exercising every security control end to end, Phase 3 builds a minimal **Go stdlib-only HTTP server** (`CGO_ENABLED=0`, static binary, Chainguard/Distroless `nonroot` `65532:65532` base pinned by `@sha256:...`):

- **Mock LLM & Tool Dispatcher (`mockllm`, `tools`)**: Deterministic replay of benign and indirect prompt-injection scenarios with zero external API keys.
- **Egress Probe**: Attempts outbound HTTPS to allowlisted `api.github.com:443` (PASS) and blocked `evil.example:443` / `169.254.169.254` (DROP via Cilium).
- **Opt-In Security Self-Test (`ENABLE_SECURITY_SELF_TEST=true`, default `false`)**: Reproducibly invokes disallowed primitives (`setns`/`unshare`, sensitive path reads) to generate verifiable gVisor, Tetragon, and Falco evidence.
- **mTLS Readiness**: Reads projected identity bundle mounted read-only at `/var/run/identity/` (`defaultMode: 0440`, `fsGroup: 65532`) via `TLS_CREDENTIAL_BUNDLE_FILE` (`/var/run/identity/credential-bundle.pem`, atomic single-file PEM key+chain) + `TLS_CLIENT_CA_FILE` (`/var/run/identity/trust-bundle.pem`), or split `TLS_CERT_FILE`/`TLS_KEY_FILE` (used when `spiffe-helper` sidecar renders files from the CSI socket fallback), with polling/reload for zero-downtime SPIRE rotation.

---

## 5. Planned Phase 3 Repository File Tree

```text
.
├── AGENTS.md
├── Makefile                                # Shared root entrypoint (Parent/Integrator)
├── docs/                                   # Phase 2 deliverables (this directory)
│   ├── architecture.md
│   ├── threat-model.md
│   ├── implementation-plan.md
│   └── adr/
│       ├── ADR-0001-adopt-agent-sandbox-model.md
│       └── ADR-0002-github-attestations-and-kyverno-cel.md
├── .github/
│   ├── dependabot.yml                      # Track 1/2: Supply Chain
│   └── workflows/
│       ├── ci-hardening.yml                # Track 1/2: Supply Chain
│       ├── build-sign-attest.yml           # Track 1/2: Supply Chain
│       └── promote-digest.yml              # Track 1/2: Supply Chain
├── app/                                    # Track 1/2: Supply Chain
│   ├── cmd/agent/main.go
│   ├── internal/mockllm/mockllm.go
│   ├── internal/tools/tools.go
│   ├── agent_test.go
│   ├── go.mod
│   ├── Dockerfile
│   └── .dockerignore
├── infra/terraform/                        # Track 3: Sandbox Platform
│   ├── versions.tf
│   ├── variables.tf
│   ├── outputs.tf
│   ├── kms.tf
│   ├── vpc.tf
│   ├── eks.tf
│   ├── iam_oidc.tf
│   ├── node_pools.tf
│   ├── templates/nodeadm-gvisor.yaml.tftpl
│   ├── terraform.tfvars.example
│   └── .terraform.lock.hcl
├── platform/
│   ├── kyverno/                            # Track 1/2: Supply Chain
│   │   ├── policies/
│   │   │   ├── require-digest-and-registry.yaml   # ValidatingPolicy: @sha256 + registry allowlist
│   │   │   ├── enforce-sandbox-hardening.yaml     # ValidatingPolicy: gVisor, RO rootfs, no SA token, claim guard
│   │   │   ├── verify-agent-signature.yaml        # ImageValidatingPolicy (+ spec.images for CRDs)
│   │   │   └── verify-agent-attestations.yaml     # ImageValidatingPolicy (+ spec.images for CRDs)
│   │   └── tests/
│   │       ├── kyverno-test.yaml
│   │       └── resources/
│   │           ├── pod-valid-digest.yaml
│   │           ├── pod-bad-latest.yaml
│   │           ├── pod-bad-floating-tag.yaml
│   │           ├── pod-bad-registry.yaml
│   │           ├── sandboxtemplate-valid.yaml
│   │           └── sandboxtemplate-bad-tag.yaml
│   ├── agent-sandbox/                      # Track 3: Sandbox Platform
│   │   ├── kustomization.yaml
│   │   ├── namespace.yaml
│   │   ├── runtimeclass-gvisor.yaml
│   │   ├── resourcequota.yaml
│   │   ├── sandbox-template.yaml
│   │   ├── sandbox-warmpool.yaml
│   │   └── sandbox-claim-example.yaml
│   ├── cilium/                             # Track 3: Sandbox Platform
│   │   ├── kustomization.yaml
│   │   ├── cilium-values.yaml
│   │   ├── default-deny-all.yaml
│   │   ├── agent-egress-allowlist.yaml
│   │   └── quarantine-network-policy.yaml  # egressDeny/ingressDeny on security.platform.io/quarantine=true
│   ├── tetragon/                           # Track 4: Runtime Security
│   │   ├── kustomization.yaml
│   │   ├── values.yaml
│   │   ├── block-sys-setns-escape.yaml
│   │   ├── deny-sensitive-cred-reads.yaml
│   │   └── detect-escape-syscalls.yaml
│   ├── falco/                              # Track 4: Runtime Security
│   │   ├── kustomization.yaml
│   │   ├── values.yaml                     # driver.kind: modern_ebpf; HTTP JSON -> Falcosidekick
│   │   ├── rules/agentic-covenants-rules.yaml
│   │   ├── seccheck/pod-init-config.json   # Inner-gVisor audit stream config
│   │   └── runbooks/kill-switch-runbook.md
│   └── spire/                              # Track 4: Runtime Security
│       ├── kustomization.yaml
│       ├── values.yaml
│       ├── cluster-spiffe-ids.yaml
│       ├── cluster-trust-bundle.yaml
│       ├── pod-certificate-template.yaml
│       ├── mtls-verification-config.yaml
│       └── fallback-csi-overlay/
│           ├── kustomization.yaml
│           └── spiffe-helper-sidecar-patch.yaml  # Converts CSI gRPC socket -> PEM files for Go stdlib agent
├── scripts/
│   ├── install-tools.sh                    # Existing bootstrap (Parent/Integrator)
│   ├── verify-supply-chain.sh              # Track 1/2: Supply Chain
│   ├── verify-sandbox.sh                   # Track 3: Sandbox Platform
│   └── verify-runtime.sh                   # Track 4: Runtime Security
└── evidence/                               # Captured audit logs, SBOMs, proofs
    ├── supply-chain/                       # Track 1/2
    ├── sandbox/                            # Track 3
    └── runtime/                            # Track 4
```

---

## 6. Known Architectural Caveats

1. **gVisor inner-syscall blind spot**: Tetragon kprobes and Falco `modern_ebpf` observe the **host** kernel — i.e., `runsc` Sentry/Gofer syscalls and `runc` control-plane pods, **not** guest syscalls handled inside gVisor's userspace Sentry. Inner-sandbox telemetry requires enabling gVisor's native `seccheck` audit stream.
2. **Falco 0.44+ native `gvisor` engine & gRPC removal**: Do not deploy `driver.kind: gvisor` or gRPC output; use `driver.kind: modern_ebpf` with HTTP JSON forwarding to Falcosidekick + gVisor `seccheck` (`pod-init-config.json`).
3. **EKS v1.35 `PodCertificateRequest` beta feature gate & 3600s min TTL**: Managed EKS v1.35 control planes may not enable `certificates.k8s.io/v1beta1`, and Kubernetes enforces a minimum issued lifetime of **`3600s` (1 hour)**. Verify via `kubectl api-resources` and fall back cleanly to `platform/spire/fallback-csi-overlay/` (`spiffe-csi-driver` + hardened `spiffe-helper` sidecar so the stdlib-only Go agent still reads PEM files).
4. **Cosign v3 & OCI 1.1 Referrers portability**: Cosign v3.1.7 pushes Sigstore protobuf bundles (`application/vnd.dev.sigstore.bundle.v0.3+json`) as OCI 1.1 referrers. Standard `docker pull`/`docker push` strips referrers; always mirror between GHCR and ECR using `crane`/`oras copy --recursive` after confirming target ECR region referrer support.
5. **AL2023 containerd 2.x & private-node `runsc` bootstrap**: Confirm whether EKS v1.35 AL2023 uses `io.containerd.cri.v1.runtime` vs legacy `io.containerd.grpc.v1.cri`, and bake `runsc` into a golden AMI (or mirror via internal S3 VPC endpoint with SHA-512 verification) because private workers have no direct internet egress.
6. **Out-of-scope demo stubs (Control Plane & Webhook Runtime)**: The Orchestrator/Tool Gateway workload and the Incident Automation webhook runtime invoked by Falcosidekick are specified strictly as **interface contracts** (mTLS SANs, HTTP JSON payload, quarantine label patch) in Phase 3; production implementations are follow-up work outside the core 4-layer platform manifests.
