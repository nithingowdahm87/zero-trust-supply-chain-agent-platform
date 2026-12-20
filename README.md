# Zero-Trust Software Supply Chain & Sandboxed AI-Agent Execution Platform

A defense-in-depth, zero-trust Kubernetes (`v1.35.8` on local Kind) platform for building, cryptographically attesting, admitting, isolating, and monitoring untrusted AI-agent workloads from CI commit to runtime kernel boundary. Every container image promoted into `agent-sandboxes` is verified by immutable `@sha256` digest, keyless Sigstore Cosign signature, SLSA v1 build provenance, and SPDX-2.3 SBOM attestation before running inside gVisor (`runsc`) under default-deny Cilium FQDN egress and eBPF syscall enforcement.

---

## 4-Layer Architecture

```mermaid
flowchart LR
    subgraph L1["Layer 1: Hardened CI/CD"]
        GH["GitHub Actions\n(40-char SHA pinned)"]
        SC["actionlint · zizmor (pedantic)\nGitleaks · Semgrep · Trivy"]
    end

    subgraph L2["Layer 2: Supply Chain & Admission"]
        SB["Syft SPDX-2.3 + CycloneDX\nCosign v3.1.7 Keyless OIDC\nactions/attest v4 (OCI 1.1)"]
        DH["Docker Hub\nnithingowdahm87/zero-trust-agent\n@sha256:..."]
        KY["Kyverno v1.20.0 CEL\nValidatingPolicy &\nImageValidatingPolicy"]
    end

    subgraph L3["Layer 3: Sandboxed Execution"]
        AS["kubernetes-sigs/agent-sandbox\nSandboxTemplate · WarmPool · Claim"]
        GV["gVisor (runsc, systrap)\nUID 65532 · RO rootfs · PSS restricted"]
        CL["Cilium v1.20.5\nDefault-Deny · L7 DNS Proxy\ntoFQDNs · egressDeny Quarantine"]
    end

    subgraph L4["Layer 4: Runtime & Identity"]
        TG["Cilium Tetragon v1.8.0\nTracingPolicyNamespaced\nSigkill (sys_setns / sys_unshare)"]
        FL["Falco v0.45.2 (modern_ebpf)\nHTTP JSON -> Falcosidekick\n(gVisor seccheck config)"]
        SP["SPIRE v0.31.1 / 1.16.0\nClusterSPIFFEID · Quarantine Exclusion\nK8s v1.35 PodCertificateRequest"]
    end

    GH --> SC --> SB --> DH --> KY
    KY -->|"Fail-closed admit"| AS --> GV
    CL <--> GV
    TG -.->|"Host eBPF / runc Sigkill"| AS
    FL -.->|"HTTP JSON alerts"| AS
    SP -.->|"Unique per-pod SPIFFE ID"| GV
```

### Layer Summary

| Layer | Controls & Tooling | Key Repo Paths |
| :--- | :--- | :--- |
| **1. CI Hardening** | 40-char commit SHA pinning on all GitHub Actions, top-level `permissions: {}`, `actionlint`, `zizmor --persona=pedantic`, Gitleaks, Semgrep, Trivy, `go test -race`, and zero static cloud keys. | [.github/workflows/](.github/workflows/), [scripts/verify-supply-chain.sh](scripts/verify-supply-chain.sh) |
| **2. Supply Chain Integrity** | Syft SBOM generation, keyless Cosign `v3.1.7` signing via GitHub OIDC + Rekor, GitHub Artifact Attestations (`actions/attest-build-provenance` / `actions/attest` `v4` pushed as OCI 1.1 referrers), and Kyverno `v1.20.0` CEL policies with namespace-scoped digest allowlists and exact `SPDX-2.3` verification. | [app/](app/), [platform/kyverno/](platform/kyverno/) |
| **3. Sandboxed Execution** | `kubernetes-sigs/agent-sandbox` (`v1beta1` `Sandbox`, `SandboxTemplate`, `SandboxWarmPool`, `SandboxClaim`), gVisor (`runsc`, `platform="systrap"`) `RuntimeClass`, tainted worker isolation, PSS `restricted`, Cilium default-deny + L7 DNS proxy (`api.github.com:443` only), and `egressDeny`/`ingressDeny` quarantine override. | [platform/local-kind/](platform/local-kind/), [platform/agent-sandbox/](platform/agent-sandbox/), [platform/cilium/](platform/cilium/) |
| **4. Runtime & Identity** | Cilium Tetragon `v1.8.0` `TracingPolicyNamespaced` (`Sigkill` on `sys_setns`/`sys_unshare`/`sys_ptrace`/`sys_bpf`/`sys_init_module`/`sys_finit_module`), Falco `0.45.2` (`modern_ebpf`) HTTP JSON alerting with 7 `agentic-covenants` rules and kill-switch runbook, gVisor `seccheck` config, and SPIRE `ClusterSPIFFEID` + K8s `v1.35` `PodCertificateRequest` / `ClusterTrustBundle` contracts (plus `fallback-csi-overlay`). | [platform/tetragon/](platform/tetragon/), [platform/falco/](platform/falco/), [platform/spire/](platform/spire/) |

---

## Late-2026 Engineering Decisions

- **Replaced Archived `slsa-framework/slsa-github-generator` (Archived Dec 2, 2026):** All build provenance and SBOM attestations use maintained `actions/attest-build-provenance` and `actions/attest` `v4` writing tagless OCI 1.1 referrers directly to Docker Hub (`docker.io/nithingowdahm87/zero-trust-agent`). Verified live with both `gh attestation verify` and `cosign verify`.
- **Kyverno `v1.20.0` CEL Policies (No Legacy `ClusterPolicy`):** Uses `policies.kyverno.io/v1` `ValidatingPolicy` and `ImageValidatingPolicy` with explicit `spec.images` extractors for `Sandbox` and `SandboxTemplate` CRDs, `failurePolicy: Fail`, `verifyAttestationSignatures(...) > 0` gating around `extractPayload(...)`, and namespace-scoped `approvedPrefixes` (utility/daemon images such as `falco`, `falcosidekick`, `csi-node-driver-registrar`, and SPIRE control-plane components are rejected in `agent-sandboxes`).
- **Falco `0.45.2` (`modern_ebpf` + HTTP JSON Only):** Removed legacy gVisor engine and gRPC output (both removed in Falco `0.44+`). Alerts flow over HTTP JSON to Falcosidekick, paired with a gVisor `seccheck` config ([pod-init-config.json](platform/falco/seccheck/pod-init-config.json)) to document the host-eBPF vs userspace-Sentry blind spot.
- **Architecture Decision Records & Threat Model:**
  - [ADR-0001: Adopt the `agent-sandbox` Model with gVisor (`runsc`) and Cilium FQDN Egress](docs/adr/ADR-0001-adopt-agent-sandbox-model.md)
  - [ADR-0002: Adopt GitHub Artifact Attestations, Keyless Cosign, and Kyverno v1.20 CEL `ImageValidatingPolicy`](docs/adr/ADR-0002-github-attestations-and-kyverno-cel.md)
  - [Threat Model (T-01 through T-11+)](docs/threat-model.md) · [Architecture](docs/architecture.md) · [Kill-Switch Runbook](platform/falco/runbooks/kill-switch-runbook.md)

---

## Live Verification & Attack Drill Scorecard

### Verified Supply-Chain Artifact (Phase 4A)

Captured in [evidence/supply-chain/live-verification.txt](evidence/supply-chain/live-verification.txt) (commit `b052a7c7480f5d26ddd44afff4f8b031090ea227`, Build/Sign/Attest run `50519842385`, CI run `50519842386`):

- **Image Digest:** `docker.io/nithingowdahm87/zero-trust-agent@sha256:72916ff40241110a6ac8cf71482592d39dd88774518f35cd1fc919454f4f6098`
- **Trivy Image Scan:** `0` HIGH/CRITICAL vulnerabilities across Debian `13.8` base and static Go binary (`agent`).
- **Cosign Keyless Verification:** `EXIT_CODE: 0` (OIDC issuer `https://token.actions.githubusercontent.com`, identity pinned strictly to `build-sign-attest.yml@refs/heads/main`, offline Rekor verification).
- **GitHub Artifact Attestations:** `gh attestation verify` `EXIT_CODE: 0` for `https://slsa.dev/provenance/v1` and `https://spdx.dev/Document` (JSON metadata & `cosign verify-attestation` confirmed the exact OCI referrer predicate type `https://spdx.dev/Document/v2.3`).

### Live Cluster Drills on Kind `v1.35.8` (Phase 4B)

Captured in [evidence/live-cluster-drills.txt](evidence/live-cluster-drills.txt):

| Drill | Result | Verified Outcome |
| :--- | :--- | :--- |
| **1. Kyverno Live Admission Control** | **PASS** | All 4 policies reached `READY=true` (`WebhookConfigured=True`, `RBACPermissionsGranted=True`). Blocked unsigned `:latest` on `zero-trust-agent` (`MANIFEST_UNKNOWN`), floating `:latest` on approved `spiffe-helper` prefix, external registry `docker.io/attacker/evil@sha256:000...`, and `SandboxClaim` `spec.env` injection. Admitted the real signed/attested `zero-trust-agent@sha256:72916ff4...` pod **and** `SandboxTemplate` CREATE (server dry-run) through all 4 policies. |
| **2. gVisor `runsc` Sandbox Execution** | **PARTIAL** | `RuntimeClass/gvisor` (`runsc` `release-20261214.0`, `platform="systrap"`) ran hardened UID `65532`, RO-rootfs, `drop: [ALL]`, `RuntimeDefault` pods on `zero-trust-platform-worker`. `SandboxWarmPool` minted 4 real `Pending` `PodCertificateRequest`s (`req-hbbk7`, `req-kj9nb`, `req-qbc75`, `req-qwl9z`). Full `zero-trust-agent` `/healthz` `200 OK` was blocked by stock SPIRE lacking a PCR signer (and Docker Hub `429` fail-closed denial on the CSI retry). |
| **3. Cilium FQDN Egress + Quarantine** | **PASS** | Pre-quarantine: `api.github.com:443` returned `HTTP 200` (`20.207.73.85`); `example.com:443` failed DNS (`curl RC=6`); `169.254.169.254` timed out (`CURL_RC=28`, Hubble `Policy denied DROPPED`). Post-quarantine (`security.platform.io/quarantine=true`): both DNS and raw IP `20.207.73.85:443` timed out (`CURL_RC=28`, Hubble `Policy denied by denylist DROPPED`). Un-quarantine was denied by both RBAC (`Forbidden`) and Kyverno `enforce-sandbox-hardening` (even with `get/patch/update` pods RBAC). |
| **4. eBPF Enforcement (Tetragon + Falco)** | **PASS** | All 5 Tetragon `TracingPolicy` / `TracingPolicyNamespaced` resources `enabled`; `block-sys-setns-escape` enforced live kernel `SIGKILL` (`NPOST=1`, `NENFORCE=1`, metric `hook="kprobe:sys_setns"` `action="signal"=1`). Falco `0.45.2` (`modern_ebpf`) loaded all 7 custom rules and emitted live JSON alerts (`Agent Unexpected Shell Spawn` Critical, `Agent Privilege Escalation or Namespace Manipulation` Emergency) forwarded to `falco-falcosidekick:2801`. |
| **5. SPIRE Identity & Quarantine Exclusion** | **PARTIAL** | `ClusterSPIFFEID` `agent-sandbox-workloads` reconciled cleanly (`failures=0`), registering unique per-pod SPIFFE IDs (`ttl=3600`) and logging `Creating X509-SVID`. Applying `security.platform.io/quarantine=true` immediately removed `drill3-egress-sandbox` from SPIRE Server entries. In-pod SVID delivery into gVisor hit documented upstream constraints below. |

---

## Real Bugs Caught & Upstream Constraints Discovered

Running adversarial live drills surfaced real defects that offline linting alone missed:

1. **Silent Tetragon `followForks: true` Bypass (Fixed):** `block-sys-setns-escape.yaml` originally combined `matchPIDs: NotIn [0, 1]` with `followForks: true` and `isNamespacePID: true`. Because every container process descends from PID `0`/`1`, Tetragon silently exempted all subprocesses (`NENFORCE=0`). Switching to `followForks: false` immediately restored enforcement (`NENFORCE=1`, `SIGKILL` on `kprobe:sys_setns`). Note: direct in-process PID 1 calls still rely on non-root UID `65532`, `drop: [ALL]`, seccomp `RuntimeDefault`, and PSS `restricted`.
2. **Live SPDX Predicate Mismatch (Fixed & Tightened):** Docker Hub OCI referrers created by `actions/attest` `v4` use predicate type `https://spdx.dev/Document/v2.3` rather than `https://spdx.dev/Document`. Updated [verify-agent-attestations.yaml](platform/kyverno/policies/verify-agent-attestations.yaml) and tightened the version assertion from `ver.startsWith("SPDX-")` to exact `ver == "SPDX-2.3"`.
3. **Tetragon `CAP_SYSLOG` Under `kptr_restrict=1` (Fixed):** Without `SYSLOG` in [platform/tetragon/values.yaml](platform/tetragon/values.yaml), all 5 policies entered `load_error` reading `/proc/kallsyms`. Adding `CAP_SYSLOG` (keeping `drop: [ALL]` and `allowPrivilegeEscalation: false`) moved all 5 policies to `enabled`.
4. **Falco Chart `v9.2.2` Mount Key, DNS, Digest Pinning & Rule 6 Tuning (Fixed):** Chart `9.2.2` ignores `extra.volumes`/`extra.volumeMounts` (must use `mounts:`), Service DNS is `falco-falcosidekick.falco-system.svc.cluster.local:2801`, and `falco`/`falcosidekick` were deployed pinned by immutable `@sha256` digests. Rule 6 now excludes verified root-owned `runc_container_init` (`runc:[0:PARENT]`/`[1:CHILD]`/`[2:INIT]` `init`) transitions on `setns`/`unshare` to prevent false-positive `immediate_kill` alerts on normal pod startup.
5. **Phase 5 Audit Hardening — Namespace-Scoped Allowlist & `runsc` Drift Revert (Fixed):** [require-digest-and-registry.yaml](platform/kyverno/policies/require-digest-and-registry.yaml) now confines `falco@`/`falcosidekick@` strictly to `falco-system` and `csi-node-driver-registrar@`/SPIRE control-plane images strictly to `spire-system` (so `agent-sandboxes` permits only `zero-trust-agent@` and `spiffe-helper@`), backed by 34/34 passing `kyverno test` cases (2 `Sandbox` fixtures `Pass | Excluded` offline due to CLI `v1.20.0` pluralization, verified live). Temporary live `host-uds = "open"` on the Kind worker's `/etc/containerd/runsc.toml` was reverted back to gVisor's default `none`.
6. **Upstream & Live Constraints (Documented Honestly):**
   - **K8s `v1.35` `PodCertificateRequest` signer gap:** Stock `spire-controller-manager v0.8.1` (`spire-0.31.1`) reconciles `ClusterSPIFFEID` entries into SPIRE Server but does not implement a `PodCertificateRequest`/`ClusterTrustBundle` signer yet; worker kubelet also needs `ClusterTrustBundleProjection: true`.
   - **gVisor `runsc` + SPIRE CSI compatibility:** `runsc` blocks host UDS connections by default (`host-uds=none`). Even with `host-uds="open"` tested temporarily, `spire-agent`'s `k8s` WorkloadAttestor failed with `Container id not found` because `runsc grouping=true` reports the pause container ID.
   - **Cilium quarantine propagation latency:** On Kind/WSL2, `egressDeny` blocked all DNS and raw IP egress within `6–16s` after labeling (`HTTP 200` observed at `+1s` and `+6s`), slower than the runbook's `T+<=2s` target. Active pod termination is recommended for `immediate_kill` tiers.
   - **Docker Hub unauthenticated pull rate limit:** Kyverno `verify-agent-attestations` intentionally failed closed (`failurePolicy: Fail`) on HTTP `429` (`100/3600s` per IP); production deployments should use authenticated pull-through caching or OCI-1.1-capable mirroring (`crane`/`oras copy --recursive`).
   - **Falcosidekick → Incident Automation & `:2801` ingress:** `incident-automation.platform-system.svc.cluster.local:8443` is defined as an interface contract (not yet deployed as a live service), and restricting plaintext `falco-system:2801` ingress via a dedicated `CiliumNetworkPolicy` remains a follow-up item.

---

## Reproducible Local Quickstart

> Prerequisites: Linux x86_64 (or WSL2), Docker, and an authenticated `gh` CLI for online attestation verification.

```bash
# 1. Install version-pinned, checksum-verified CLIs to ~/.local/bin (no sudo)
./scripts/install-tools.sh

# 2. Bootstrap local Kind v1.35.8 cluster (gVisor systrap, Cilium, Kyverno, agent-sandbox, Tetragon, Falco, SPIRE)
./scripts/setup-kind-cluster.sh

# 3. Run offline verification gates across all 4 layers
./scripts/verify-supply-chain.sh
./scripts/verify-sandbox.sh
./scripts/verify-runtime.sh

# 4. Run individual static & policy checks
actionlint
zizmor --persona=pedantic .github/workflows
kyverno test platform/kyverno
trivy config --severity HIGH,CRITICAL --exit-code 1 .

# 5. Optional: verify the published Docker Hub artifact online
./scripts/verify-supply-chain.sh --online \
  docker.io/nithingowdahm87/zero-trust-agent@sha256:72916ff40241110a6ac8cf71482592d39dd88774518f35cd1fc919454f4f6098

# 6. Cleanup local cluster
kind delete cluster --name zero-trust-platform
```

---

## Repository Layout

```text
.github/workflows/        # SHA-pinned CI security, build/sign/attest, and digest promotion workflows
app/                      # Minimal zero-dependency Go agent (TLS 1.3 mTLS, dedicated :8081 probe server)
docs/
  adr/                    # ADR-0001 (agent-sandbox + gVisor) and ADR-0002 (attestations + Kyverno CEL)
  architecture.md         # End-to-end architecture documentation
  implementation-plan.md  # Phased implementation roadmap
  threat-model.md         # Threat matrix (T-01..T-11+)
evidence/
  supply-chain/           # Offline & live cryptographic verification logs (generated *.spdx.json gitignored)
  sandbox/                # Sandbox platform offline verification output
  runtime/                # Runtime & identity offline verification output
  live-cluster-drills.txt # Phase 4B live Kind v1.35.8 attack drills & diagnostics
platform/
  local-kind/             # Kind v1.35.8 config (PCR + ClusterTrustBundle) & Cilium Helm values
  kyverno/                # CEL ValidatingPolicy, ImageValidatingPolicy, reports RBAC & 34 offline tests
  agent-sandbox/          # Namespace (PSS restricted), RuntimeClass, Quota, Template, WarmPool, Claim
  cilium/                 # Default-deny, exact FQDN allowlist, mTLS contract, egressDeny quarantine
  tetragon/               # TracingPolicy & TracingPolicyNamespaced syscall enforcement
  falco/                  # Falco 0.45+ modern_ebpf values, 7 custom rules, seccheck & kill-switch runbook
  spire/                  # SPIRE Helm values, RBAC, ClusterSPIFFEID, PCR/CTB contracts & CSI fallback overlay
scripts/                  # Tool installer, Kind bootstrapper, and layer verification scripts
```
