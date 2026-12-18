# Phase 3 Implementation Plan — Parallel Track Ownership & Verification Gates

> **Phase:** Phase 2 Plan for Phase 3 Execution  
> **Strategy:** Three parallel, non-overlapping specialist tracks plus a thin Integrator/Parent coordination role for shared root files (`Makefile`, `scripts/install-tools.sh`, cross-track integration verification).  
> **Zero-Conflict Rule:** No two tracks may edit the same file path. Cross-track dependencies are passed strictly through explicit contracts listed in Section 2.

---

## 1. Non-Overlapping File Ownership Matrix

| Track | Specialist Agent | Owned Paths (Exclusive Write Scope) | Must NOT Touch |
| :--- | :--- | :--- | :--- |
| **Integrator / Bootstrap** | Parent Coordinator | `Makefile`, `scripts/install-tools.sh`, `.agents/agents/**` (pre-Phase 3 frontmatter fix), `docs/**` (phase updates), `AGENTS.md` | Track-owned `app/`, `.github/`, `infra/`, `platform/*` |
| **Track 1 & 2: CI Hardening & Supply Chain** | `supply-chain-engineer` | `.github/workflows/ci-hardening.yml`<br>`.github/workflows/build-sign-attest.yml`<br>`.github/workflows/promote-digest.yml`<br>`.github/dependabot.yml`<br>`app/**` (Go demo agent, `Dockerfile`, `.dockerignore`, tests)<br>`platform/kyverno/**` (`policies/*.yaml`, `tests/**`)<br>`scripts/verify-supply-chain.sh`<br>`evidence/supply-chain/**` | `infra/terraform/**`, `platform/agent-sandbox/**`, `platform/cilium/**`, `platform/tetragon/**`, `platform/falco/**`, `platform/spire/**`, `Makefile` |
| **Track 3: EKS & Sandboxed Execution** | `sandbox-platform-engineer` | `infra/terraform/**` (`versions.tf`, `variables.tf`, `outputs.tf`, `kms.tf`, `vpc.tf`, `eks.tf`, `iam_oidc.tf`, `node_pools.tf`, `templates/nodeadm-gvisor.yaml.tftpl`, `terraform.tfvars.example`, `.terraform.lock.hcl`)<br>`platform/agent-sandbox/**` (`kustomization.yaml`, `namespace.yaml`, `runtimeclass-gvisor.yaml`, `resourcequota.yaml`, `sandbox-template.yaml`, `sandbox-warmpool.yaml`, `sandbox-claim-example.yaml`)<br>`platform/cilium/**` (`kustomization.yaml`, `cilium-values.yaml`, `default-deny-all.yaml`, `agent-egress-allowlist.yaml`, `quarantine-network-policy.yaml`)<br>`scripts/verify-sandbox.sh`<br>`evidence/sandbox/**` | `.github/**`, `app/**`, `platform/kyverno/**`, `platform/tetragon/**`, `platform/falco/**`, `platform/spire/**`, `Makefile` |
| **Track 4: Runtime Security & Identity** | `runtime-security-engineer` | `platform/tetragon/**` (`kustomization.yaml`, `values.yaml`, `block-sys-setns-escape.yaml`, `deny-sensitive-cred-reads.yaml`, `detect-escape-syscalls.yaml`)<br>`platform/falco/**` (`kustomization.yaml`, `values.yaml`, `rules/agentic-covenants-rules.yaml`, `seccheck/pod-init-config.json`, `runbooks/kill-switch-runbook.md`)<br>`platform/spire/**` (`kustomization.yaml`, `values.yaml`, `cluster-spiffe-ids.yaml`, `cluster-trust-bundle.yaml`, `pod-certificate-template.yaml`, `mtls-verification-config.yaml`, `fallback-csi-overlay/kustomization.yaml`, `fallback-csi-overlay/spiffe-helper-sidecar-patch.yaml`)<br>`scripts/verify-runtime.sh`<br>`evidence/runtime/**` | `.github/**`, `app/**`, `infra/terraform/**`, `platform/kyverno/**`, `platform/agent-sandbox/**`, `platform/cilium/**`, `Makefile` |
| **Adversarial Review Gate** | `security-auditor` *(read-only)* | None (audit-only across entire diff after all tracks complete) | All files (read-only) |

> **Pre-Phase 3 Tooling Prerequisite (Note):** `.agents/agents/supply-chain-engineer.md`, `sandbox-platform-engineer.md`, and `runtime-security-engineer.md` currently list `call_mcp_tool` in frontmatter `tools:`, which the runtime executor rejects. Parent Coordinator owns fixing those agent definitions before launching Phase 3 implementation directly.
>
> **Out-of-Scope Demo Stubs:** Orchestrator/Tool Gateway workloads and the Incident Automation webhook runtime invoked by Falcosidekick are governed as interface contracts (mTLS SANs, HTTP JSON payload, RBAC-protected quarantine label patch) rather than full production deployments inside Phase 3.

---

## 2. Cross-Track Integration Contracts (Fixed Before Build)

| Contract | Producer | Consumer(s) | Agreed Value |
| :--- | :--- | :--- | :--- |
| **`agent-sandbox` CRD APIs** | Track 3 | Track 1/2 (`Kyverno`), Track 4 (`kill-switch`) | Core `Sandbox`: `agents.x-k8s.io/v1beta1`; Extensions `SandboxTemplate`, `SandboxWarmPool`, `SandboxClaim`: `extensions.agents.x-k8s.io/v1beta1` (`SandboxClaim` uses `spec.warmPoolRef.name`). |
| **Sandbox Namespace & Labels** | Track 3 | Track 1/2, Track 4 | Namespace: `agent-sandboxes` (PSS `restricted`, `v1.35`). Labels: `app.kubernetes.io/part-of: zero-trust-agent-platform`, `app.kubernetes.io/component: ai-agent-sandbox`. |
| **Allowlisted Egress FQDN** | Track 1/2 (`app/`) | Track 3 (`platform/cilium/`) | Allowlisted: `api.github.com:443`. Blocked probe targets: `evil.example:443`, `169.254.169.254`. Never `matchPattern: "*"`. |
| **Quarantine Kill-Switch Label** | Track 3 (`quarantine-network-policy.yaml`) | Track 4 (`kill-switch-runbook.md`, `ClusterSPIFFEID`), Track 1/2 (`enforce-sandbox-hardening.yaml`) | Label `security.platform.io/quarantine=true` triggers **`egressDeny`/`ingressDeny`** Cilium policy AND declaratively excludes pod from `ClusterSPIFFEID` issuance. Removal restricted to Incident Automation / admin. |
| **Workload mTLS Volume & Env** | Track 4 (`platform/spire/`) | Track 1/2 (`app/`), Track 3 (`SandboxTemplate`) | `podCertificate` (`certificates.k8s.io/v1beta1`, `ED25519`, `maxExpirationSeconds: 3600` min API TTL, `defaultMode: 0440`, `fsGroup: 65532`, `credentialBundlePath: credential-bundle.pem`) + `clusterTrustBundle` (`trust-bundle.pem`) mounted RO at `/var/run/identity/`; env vars `TLS_CREDENTIAL_BUNDLE_FILE`, `TLS_CLIENT_CA_FILE` (plus split `TLS_CERT_FILE`/`TLS_KEY_FILE` for `spiffe-helper` CSI fallback). |
| **Image Reference Format** | Track 1/2 | Track 3 (`SandboxTemplate`) | Immutable `ghcr.io/<owner>/<repo>/agent@sha256:<64-hex>` placeholder replaced after first CI build; zero `:latest`. |
| **SPIFFE Trust Domain** | Track 4 | Track 1/2, Track 3 | `spiffe://zero-trust.agent.internal` (configurable placeholder, signer `spiffe.zero-trust.agent.internal/workload-mtls`). |

---

## 3. Track-by-Track Build Tasks & Exact Pass/Fail CLI Gates

### Track 1 & 2 — `supply-chain-engineer` (CI Hardening, Demo App, Attestations, Kyverno CEL)
- **Deliverables:**
  1. Static zero-dep Go demo agent (`app/`) with mock LLM, egress probe (`api.github.com` vs blocked), opt-in `ENABLE_SECURITY_SELF_TEST`, and mTLS reload support; multi-stage digest-pinned `Dockerfile` (`USER 65532:65532`).
  2. Resolve live 40-char GitHub Action SHAs and base image `@sha256:...` digests via `gh api` / `crane`; author `ci-hardening.yml`, `build-sign-attest.yml`, `promote-digest.yml`, and `dependabot.yml` (zero `slsa-framework/slsa-github-generator`).
  3. Author Kyverno `v1.20.0` `policies.kyverno.io/v1` policies (`require-digest-and-registry.yaml`, `enforce-sandbox-hardening.yaml`, and two `ImageValidatingPolicy` manifests with explicit `spec.images` CRD extractors covering `containers`, `initContainers`, `ephemeralContainers`, `CREATE`+`UPDATE`) and offline test fixtures under `platform/kyverno/tests/`.
  4. Write `scripts/verify-supply-chain.sh` and capture offline results under `evidence/supply-chain/`.
- **Exact Offline Pass/Fail Gates (all MUST exit `0`):**
  - `actionlint`
  - `zizmor --persona=pedantic .github/workflows`
  - `go -C app test -race -count=1 ./...` *(in CI or once `go` is installed locally)*
  - `for d in app .github platform/kyverno; do trivy config --exit-code 1 --severity HIGH,CRITICAL "$d" || exit 1; done`
  - `kyverno test platform/kyverno`
  - `! grep -rnE --exclude-dir=tests 'slsa-framework/slsa-github-generator|:latest\b' .github/workflows app platform/kyverno/policies`
- **Post-Build Online Gates (after GHCR push, recorded under `evidence/supply-chain/`):**
  - `trivy image --exit-code 1 --severity HIGH,CRITICAL --ignore-unfixed <image>@sha256:<digest>` -> exit `0`
  - `syft <image>@sha256:<digest> -o spdx-json=evidence/supply-chain/sbom.spdx.json` -> exit `0`
  - `cosign verify --certificate-identity <wf-identity> --certificate-oidc-issuer https://token.actions.githubusercontent.com <image>@sha256:<digest>` -> exit `0`
  - `gh attestation verify oci://<image>@sha256:<digest> --repo <owner>/<repo> --signer-workflow <owner>/<repo>/.github/workflows/build-sign-attest.yml --source-ref refs/heads/main` -> exit `0`

### Track 3 — `sandbox-platform-engineer` (EKS v1.35 Terraform, `agent-sandbox`, Cilium FQDN)
- **Deliverables:**
  1. Modular EKS `v1.35` Terraform blueprint under `infra/terraform/` (`terraform >= 1.17.0`, `hashicorp/aws ~> 6.0`, `vpc/aws ~> 6.0` with standalone `aws_flow_log`, `eks/aws ~> 21.30` using `name` + `kubernetes_version` + `authentication_mode = "API"`), private endpoint, KMS CMKs, IMDSv2 + `hop_limit = 1`, EKS Pod Identity + GitHub OIDC, isolated `system` + `gvisor-sandbox` node pools (`nodeadm-gvisor.yaml.tftpl` preferring golden AMI or internal S3 VPC-endpoint checksum-verified mirror; verifying AL2023 containerd 2.x plugin table path), `.terraform.lock.hcl`.
  2. `platform/agent-sandbox/` (`namespace.yaml` PSS `restricted`, `runtimeclass-gvisor.yaml` `systrap`, `resourcequota.yaml`, `sandbox-template.yaml`, `sandbox-warmpool.yaml`, `sandbox-claim-example.yaml`, `kustomization.yaml`).
  3. `platform/cilium/` (`cilium-values.yaml` native ENI + `l7Proxy: true` + `kubeProxyReplacement: true`, `default-deny-all.yaml`, `agent-egress-allowlist.yaml`, `quarantine-network-policy.yaml` using **`egressDeny`/`ingressDeny`**, `kustomization.yaml`).
  4. Write `scripts/verify-sandbox.sh` and capture offline results under `evidence/sandbox/`.
- **Exact Offline Pass/Fail Gates (all MUST exit `0`):**
  - `terraform -chdir=infra/terraform fmt -check -recursive`
  - `terraform -chdir=infra/terraform init -backend=false`
  - `terraform -chdir=infra/terraform validate`
  - `for d in infra/terraform platform/agent-sandbox platform/cilium; do trivy config --severity HIGH,CRITICAL --exit-code 1 "$d" || exit 1; done`
  - `kubectl apply --dry-run=client --validate=false -k platform/agent-sandbox`
  - `kubectl apply --dry-run=client --validate=false -k platform/cilium`
  - `helm template cilium cilium/cilium --version <pinned> -n kube-system -f platform/cilium/cilium-values.yaml` (confirm `l7Proxy: true` and `kubeProxyReplacement: true`)
  - `! grep -rnE --exclude='*.md' ':latest\b|aws_iam_access_key|hostPath|privileged: true|allowPrivilegeEscalation: true' infra/terraform platform/agent-sandbox platform/cilium`

### Track 4 — `runtime-security-engineer` (Tetragon, Falco + Kill-Switch, SPIFFE/SPIRE + `PodCertificateRequest`)
- **Deliverables:**
  1. `platform/tetragon/` (`TracingPolicyNamespaced` blocking `sys_setns`/`sys_unshare` via `Sigkill` on `runc` control plane + `Post`-baselined `agent-sandboxes` policy, noting PID 1 coverage gap, `deny-sensitive-cred-reads.yaml`, `detect-escape-syscalls.yaml`, `values.yaml`, `kustomization.yaml`).
  2. `platform/falco/` (`values.yaml` using Helm **`driver.kind: modern_ebpf`** and **HTTP JSON** output to Falcosidekick — NO gRPC and NO removed `gvisor` engine, `rules/agentic-covenants-rules.yaml`, `seccheck/pod-init-config.json` for inner-gVisor audit events, `runbooks/kill-switch-runbook.md` covering T+0s..T+60s `egressDeny`/`ingressDeny` quarantine, unique SPIFFE denylist, forensics, and manual restoration).
  3. `platform/spire/` (`values.yaml` `k8s_psat`, `cluster-spiffe-ids.yaml` generating unique per-sandbox SPIFFE IDs and declaratively excluding `security.platform.io/quarantine=true`, `cluster-trust-bundle.yaml`, `pod-certificate-template.yaml` `certificates.k8s.io/v1beta1` `ED25519` `maxExpirationSeconds: 3600` `defaultMode: 0440` `credentialBundlePath`, `mtls-verification-config.yaml`, `fallback-csi-overlay/` with hardened `spiffe-helper` sidecar patch).
  4. Write `scripts/verify-runtime.sh` and capture offline results under `evidence/runtime/`.
- **Exact Offline Pass/Fail Gates (all MUST exit `0`):**
  - `for d in platform/tetragon platform/falco platform/spire platform/spire/fallback-csi-overlay; do f=$(mktemp --suffix=.yaml); kubectl kustomize "$d" > "$f" && trivy config --severity HIGH,CRITICAL --exit-code 1 "$f"; rc=$?; rm -f "$f"; [ $rc -eq 0 ] || exit 1; done`
  - `kubectl apply --dry-run=client --validate=false -k platform/tetragon` (and `platform/falco`, `platform/spire`, `platform/spire/fallback-csi-overlay`)
  - `! grep -rnE --exclude='*.md' ':latest\b|PRIVATE KEY|aws_access_key_id|slsa-framework/slsa-github-generator' platform/tetragon platform/falco platform/spire`
  - `! grep -rnE -A2 '^(driver|engine):' platform/falco/values.yaml | grep -E 'kind:\s*gvisor'`
- **Live Cluster Gates (Phase 3+/4, recorded under `evidence/runtime/`):**
  - `kubectl api-resources --api-group=certificates.k8s.io | grep -E 'podcertificaterequests|clustertrustbundles'` (if absent on EKS v1.35, activate `fallback-csi-overlay`).
  - Canary `nsenter -t 1 -m -u -i -n -p /bin/sh` -> immediate `SIGKILL` (exit `137`) + Tetragon JSON event.
  - Quarantine label drill -> egress/ingress dropped in `<=2s`, gateway denylist rejects SPIFFE ID, forensic bundle contains zero private keys.

---

## 4. Phase 3 Execution Sequence & Final Gate

1. **Wave 0 (Parent):** Wire real commands into root `Makefile` (`lint-ci`, `lint-k8s`, `lint-tf`, `test-policies`, `verify-all`) calling `scripts/verify-*.sh`; confirm agent frontmatter tool definitions allow specialist execution.
2. **Wave 1 (Parallel):** Launch Track 1/2, Track 3, and Track 4 simultaneously against their exclusive path ownership.
3. **Wave 2 (Integration — Parent):** Reconcile cross-track references (placeholder `@sha256:...` digest, `agent-sandbox` `v1beta1`, `PodCertificateRequest` patch into `SandboxTemplate`, `quarantine-network-policy.yaml` label match) and run `make verify-all` (via `supply-chain-verifier` skill).
4. **Wave 3 (Adversarial Gate):** Invoke read-only `security-auditor` across the full repository diff and scanners; resolve all `CRITICAL`/`HIGH`/`MEDIUM` findings before declaring Phase 3 complete.
5. **Wave 4 (Live Verification — Optional / Environment-Dependent):** Publish demo image via GitHub Actions to GHCR, verify Cosign v3 + `actions/attest@v4` + Kyverno live admission, and run EKS v1.35 / kind canary tests capturing proofs into `evidence/`.
