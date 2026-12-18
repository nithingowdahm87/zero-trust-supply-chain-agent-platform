---
trigger: glob
globs: "platform/**/*.yaml, platform/**/*.yml"
---

# Kubernetes Zero-Trust Platform Rules

Apply these mandatory controls to all Kubernetes, Kyverno, Cilium, Tetragon, Falco, SPIRE, and `agent-sandbox` manifests under `platform/`:

- **Workload Hardening**: Every Pod and container `securityContext` MUST enforce:
  - `runAsNonRoot: true` (and explicit non-zero `runAsUser` / `runAsGroup`)
  - `readOnlyRootFilesystem: true`
  - `allowPrivilegeEscalation: false`
  - `capabilities: { drop: ["ALL"] }`
  - `seccompProfile: { type: RuntimeDefault }`
- **Sandboxed Agent Execution**: All AI-agent execution pods and `SandboxTemplate` specs MUST set `runtimeClassName: gvisor` (backed by `runsc`) and omit host namespaces (`hostNetwork`, `hostPID`, `hostIPC`) and `hostPath` mounts.
- **Network Egress Controls**: Pair every workload namespace with a default-deny egress `CiliumNetworkPolicy` and explicitly allow only required DNS and FQDN targets (`toFQDNs`). Never use wildcard `0.0.0.0/0` egress.
- **Admission & Image Integrity**: Enforce signed, attested, digest-pinned container images (`@sha256:...`) using Kyverno CEL `ImageValidatingPolicy`. NEVER reference `:latest` or mutable tags.
- **Schema Verification**: Verify exact CRD `apiVersion` and field schemas via the `context7` MCP server before writing or updating manifests.
