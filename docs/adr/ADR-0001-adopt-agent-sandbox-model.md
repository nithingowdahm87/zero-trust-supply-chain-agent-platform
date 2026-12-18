# ADR-0001: Adopt the `agent-sandbox` Model with gVisor (`runsc`) and Cilium FQDN Egress

- **Date:** 2026-12-18
- **Owners:** Sandbox Platform Engineer, Runtime Security Engineer, Platform Security Lead

## Status

Accepted

## Context

Project 3 executes autonomous AI-agent workloads that process untrusted prompts and invoke external or diagnostic tools. Unlike traditional stateless web services, an AI agent can be steered by indirect prompt injection into attempting arbitrary code execution, credential discovery, internal service scanning, or data exfiltration.

The platform runs on Amazon EKS (`v1.35`) with Terraform infrastructure modeled on `awslabs/ai-on-eks`. We need a Kubernetes-native workload primitive and isolation boundary that:
1. Enforces strong kernel-level isolation between untrusted agent sessions and the shared host node.
2. Supports **one-session-one-sandbox** ephemeral lifecycles with fast startup latency (`< 200ms` claim acquisition) without keeping long-lived stateful agent pods running.
3. Operates on standard non-metal EC2 instances without forcing costly bare-metal instance families solely for MVP/demo deployment.
4. Integrates cleanly with Layer 2 Kyverno digest/attestation admission and Layer 3 Cilium L7 FQDN egress controls.

## Threat Model

- **Trust Boundary:** Everything executed inside an AI-agent sandbox session (prompt context, tool inputs, workspace files, outbound socket targets) is **untrusted**. The host Linux kernel, EKS control plane, AWS IMDS (`169.254.169.254`), sibling sandboxes, and platform controllers (`kube-system`, `kyverno`, `spire-system`) sit **outside** this boundary and must remain protected even after full in-sandbox RCE.
- **Attacker Capabilities:** Indirect prompt injection leading to arbitrary execution inside the agent container, arbitrary outbound HTTP/DNS requests, attempts to read service-account tokens or node metadata, resource exhaustion (CPU/memory/disk/PIDs), and attempts to exploit container-runtime or Linux kernel syscalls (`setns`, `unshare`, `ptrace`, `bpf`).
- **Escape & Abuse Vectors:**
  - Shared-kernel container escape exploiting Linux kernel vulnerabilities directly from a standard `runc` pod.
  - Cross-session state persistence or data leakage if sandbox containers are reused across untrusted users.
  - SSRF / IMDS credential theft (`169.254.169.254`) and DNS-tunneling exfiltration.
  - Lateral movement to cluster-internal RFC1918 endpoints or sibling sandboxes.
  - Co-location blast radius where an untrusted agent noisy-neighbors or compromises platform controllers.
- **Blast-Radius Assumption:** A compromised session may achieve total control of its own ephemeral sandbox filesystem and process space; it MUST NOT escape to the host node, access AWS credentials, persist across sessions, reach unapproved destinations, or observe sibling sessions.

## Decision

We adopt **`kubernetes-sigs/agent-sandbox`** (`agents.x-k8s.io/v1beta1` `Sandbox`; `extensions.agents.x-k8s.io/v1beta1` `SandboxTemplate`, `SandboxWarmPool`, and `SandboxClaim`) combined with **gVisor (`runsc`)** and **Cilium FQDN egress enforcement**:

1. **Workload Lifecycle Primitive (`platform/agent-sandbox/`)**:
   - Standardize on the OSS `agent-sandbox` controller serving `v1beta1` (pinned release manifest; do not mix with GKE add-on's `v1alpha1`).
   - Pre-boot idle hardened sandboxes via `SandboxWarmPool` referencing `SandboxTemplate`, and assign each session an exclusive sandbox via `SandboxClaim` (`spec.warmPoolRef.name`).
   - Enforce **one-session-one-sandbox**: destroy the claimed `Sandbox` and its `emptyDir` mounts at session end; never recycle a tainted sandbox back to the pool.
2. **Syscall Isolation (`RuntimeClass: gvisor`)**:
   - Define `RuntimeClass` (`node.k8s.io/v1`) named `gvisor` with `handler: runsc`, configured on EC2 AL2023 nodes with `platform = "systrap"` (works on standard non-metal instances). **Bake `runsc` into a golden AMI** (preferred) or fetch checksum-verified pinned binaries from an internal S3 VPC endpoint — never download from the public internet at boot on private worker subnets.
   - Isolate untrusted workloads onto a dedicated tainted node pool (`sandbox.zero-trust.io/runtime=gvisor:NoSchedule`), separated from `system` `runc` nodes.
3. **Pod Hardening & Quotas (`agent-sandboxes` namespace)**:
   - Enforce Pod Security Standards `restricted` (`v1.35`), `runAsNonRoot: true` (`65532:65532`), `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities: { drop: ["ALL"] }`, `seccompProfile: { type: RuntimeDefault }`, `automountServiceAccountToken: false`, zero host namespaces/`hostPath`, size-capped `emptyDir` (`128Mi`), `ResourceQuota` (`persistentvolumeclaims: "0"`), and `LimitRange`.
   - Zero EKS Pod Identity associations on agent pods; enforce EC2 IMDSv2 (`http_tokens = "required"`, `http_put_response_hop_limit = 1`).
4. **Network Containment (`platform/cilium/`)**:
   - Run Cilium in **native EKS ENI mode** (`cni.chainingMode: none`, `l7Proxy: true`, `kubeProxyReplacement: true`) to avoid AWS VPC CNI chaining conflicts with L7 DNS proxy redirection.
   - Pair `agent-sandboxes` with a default-deny ingress/egress `CiliumNetworkPolicy` (`cilium.io/v2`), a tightly scoped DNS proxy egress rule (`matchName` only — never `matchPattern: "*"`, `tofqdns-dns-reject-response-code: refused`), `toFQDNs` limited to `TCP/443`, and a label-triggered `quarantine-network-policy.yaml` using **`egressDeny` and `ingressDeny`** (`toEntities: ["all"]` / `fromEntities: ["all"]` on `security.platform.io/quarantine=true`) — never empty `egress: []` which is additive with allow rules.

## Alternatives Considered

1. **Standard `runc` Pods (Deployments/Jobs with Seccomp + AppArmor)**
   - *Pros:* Lowest startup latency, zero `runsc` overhead, full native host-kernel eBPF visibility (Tetragon and Falco observe every guest syscall directly), simplest AMI/node setup.
   - *Cons:* Shares the host Linux kernel syscall surface directly — a single kernel privilege-escalation CVE gives immediate host escape. Standard Deployments/Jobs also lack declarative warm-pool claiming and clean singleton session lifecycle semantics.
   - *Why Rejected:* Unacceptable kernel blast radius for untrusted prompt-injection/RCE workloads.
2. **Kata Containers + Firecracker MicroVMs (Hardware Virtualization)**
   - *Pros:* Strongest isolation boundary (dedicated guest Linux kernel + KVM hardware virtualization per sandbox), superior mitigation against CPU/kernel shared-state escapes, and native guest-kernel compatibility for advanced CSI/eBPF tooling.
   - *Cons:* Requires nested virtualization or AWS `.metal` EC2 instances (substantially higher cost and slower bin-packing), higher per-sandbox memory overhead, heavier AMI/kernel lifecycle management, and longer cold starts than `runsc` on standard EC2.
   - *Why Rejected (for current phase):* Disproportionate infrastructure cost and operational complexity for the EKS MVP. Remains the documented **upgrade path** if workloads later require hardware-virtualized isolation or full guest-kernel isolation on `.metal` nodes.

## Consequences

- **Positive:**
  - Drastically reduced host-kernel attack surface for untrusted AI-agent sessions via gVisor's userspace Sentry kernel.
  - Sub-200ms warm sandbox acquisition with strict one-session-one-sandbox teardown and zero cross-session bleed.
  - Runs on standard non-metal EC2 instances with native Cilium ENI L7 FQDN enforcement and triple-blocked IMDS.
  - Clear, declarative separation of concerns between `platform/agent-sandbox/`, `platform/cilium/`, and `infra/terraform/`.
- **Negative / Operational Overhead:**
  - **Host eBPF visibility blind spot:** Host Tetragon kprobes and Falco `modern_ebpf` (Falco `0.44+` removed its native `gvisor` engine) cannot inspect syscalls intercepted inside gVisor's Sentry userspace kernel. Compensating control: treat Tetragon/Falco as outer host-boundary enforcement and ingest gVisor's native `seccheck` audit stream for inner-sandbox telemetry.
  - **SPIFFE/CSI compatibility risk:** Host-mounted Unix sockets (`/run/spire/sockets/agent.sock`) and specialized VFS `ioctl`s can behave differently across gVisor's Gofer/Sentry boundary; prefer projected `PodCertificateRequest` file bundles where supported and runtime-test `spiffe-csi-driver` inside `runsc`.
  - **Node bootstrap maintenance:** Must track pinned gVisor release checksums and verify the EKS v1.35 AL2023 containerd 2.x CRI plugin table path (`io.containerd.cri.v1.runtime` vs legacy `io.containerd.grpc.v1.cri`).
  - **Minor compute overhead:** `RuntimeClass` reserves `50m` CPU / `128Mi` memory fixed overhead per sandbox for Sentry/Gofer.
- **Follow-Up Work Required:**
  - Author `infra/terraform/`, `platform/agent-sandbox/`, and `platform/cilium/` in Phase 3 (Track 3).
  - Verify AL2023 containerd 2.x config path and native Cilium ENI `bpf.masquerade` behavior during live EKS v1.35 bring-up.
  - Capture live egress drop, IMDS block, and warm-pool claim evidence under `evidence/sandbox/`.

## Verification Gate

- `terraform -chdir=infra/terraform fmt -check -recursive && terraform -chdir=infra/terraform init -backend=false && terraform -chdir=infra/terraform validate` -> exit `0`
- `trivy config --severity HIGH,CRITICAL --exit-code 1 infra/terraform` (run separately per directory for `platform/agent-sandbox` and `platform/cilium`; Trivy rejects multiple targets) -> exit `0`
- `kubectl apply --dry-run=client --validate=false -k platform/agent-sandbox` and `-k platform/cilium` -> exit `0` (followed by `--dry-run=server` on live cluster with pinned CRDs)
- `helm template cilium cilium/cilium --version <pinned> -n kube-system -f platform/cilium/cilium-values.yaml` confirms `l7Proxy: true` and `kubeProxyReplacement: true` -> exit `0`
- Static grep invariant check confirming zero matches for `:latest`, `aws_iam_access_key`, `hostPath`, `privileged: true`, or `allowPrivilegeEscalation: true`
- Live cluster proof (Phase 3+): confirm `agent-sandbox` pod schedules onto `gvisor-sandbox` node with `runsc`, `api.github.com:443` succeeds, `evil.example:443` and `169.254.169.254` drop, and `SandboxClaim` deletion destroys session state completely.
