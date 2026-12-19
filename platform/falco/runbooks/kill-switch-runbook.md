# Kill-Switch Incident Response Runbook (`agentic-covenants` Alignment)

> **Scope:** Layer 4 automated containment and human-gated recovery for `agent-sandboxes` and `platform-system`.  
> **Alignment:** `peopleforrester/agentic-covenants` (NIST CSF 2.0 Respond/Recover) and [threat-model.md](file:///home/nithi/zero-trust-supply-chain-agent-platform/docs/threat-model.md) (`T-04`..`T-08`, `T-11`, `T-14`).  
> **Hard Rule:** Never rely on the compromised AI agent/LLM to halt itself. Never export private keys or bearer tokens into forensic bundles.

---

## 1. Alert-to-Tier Mapping

| Falco Rule | Priority | Tag (`kill_switch_tier`) | Automated Action |
| :--- | :--- | :--- | :--- |
| `Agent Tool-Invocation Anomaly` | `WARNING` | `isolate` | Apply quarantine label (network cutoff) + alert on-call |
| `Agent Unexpected Shell Spawn` | `CRITICAL` | `isolate` | Apply quarantine label + forensic snapshot |
| `Agent Unexpected Outbound Connection` | `CRITICAL` | `isolate` | Apply quarantine label (`egressDeny`/`ingressDeny`) |
| `Agent Credential File Access` | `CRITICAL` | `revoke_and_terminate` | Quarantine + SPIFFE denylist + delete `SandboxClaim`/`PodCertificateRequest` |
| `Agent IMDS / Host Socket Probe` | `EMERGENCY` | `immediate_kill` | Quarantine + SPIFFE denylist + immediate teardown + forensic snapshot |
| `Agent Privilege Escalation or Namespace Manipulation` | `EMERGENCY` | `immediate_kill` | Quarantine + SPIFFE denylist + immediate teardown + node taint review |
| `Agent Unauthorized Un-Quarantine Attempt` | `CRITICAL` | `immediate_kill` | Re-assert quarantine label + revoke SVID + page security lead |

---

## 2. Deterministic T+0s to T+60s Execution Timeline

### T+0s — Detect & Dedupe
- **Transport:** Falco `0.44+` (`driver.kind: modern_ebpf`) emits **HTTP JSON** (gRPC output removed in Falco `0.44.0`) to `falcosidekick.falco-system.svc.cluster.local:2801/`.
- **Forwarding Contract:** Falcosidekick forwards over verified HTTPS/mTLS to the Incident Automation webhook:
  - Endpoint: `https://incident-automation.platform-system.svc.cluster.local:8443/v1/falco-alert`
  - Dedupe key: `(output_fields["k8s.ns.name"], output_fields["k8s.pod.name"], rule)` with a 30-second sliding window to prevent webhook self-DoS (`T-14`).
  - Rate limit: cap automated mutations per cluster minute; escalate to fleet alert if >20% of warm pool trips simultaneously.
- **Inner-Sandbox Telemetry:** Correlate with gVisor `seccheck` stream (`/run/gvisor-seccheck/events.sock` configured by `platform/falco/seccheck/pod-init-config.json`) to cover the host eBPF vs gVisor Sentry blind spot (`T-11`).

### T+<=2s — Network Quarantine (`egressDeny` / `ingressDeny`)
- Incident Automation ServiceAccount patches the offending pod (and owning `Sandbox` if applicable) with:
  ```bash
  kubectl label pod "${POD_NAME}" -n agent-sandboxes \
    security.platform.io/quarantine=true --overwrite
  ```
- **Why this works immediately:** `platform/cilium/quarantine-network-policy.yaml` uses **`egressDeny` (`toEntities: ["all"]`) and `ingressDeny` (`fromEntities: ["all"]`)**, which take strict precedence over `toFQDNs` allow rules and terminate active flows immediately.
- **Tamper Guard (`T-14`):** RBAC restricts updates to `security.platform.io/quarantine` to the mTLS-authenticated Incident Automation SA and break-glass cluster admins. Kyverno `ValidatingPolicy` rejects unauthorized removal on `UPDATE`.

### T+<=5s — Identity Revocation & Sandbox Teardown
1. **Declarative `ClusterSPIFFEID` Exclusion:** The `security.platform.io/quarantine=true` label automatically stops matching `agent-sandbox-workloads` (`podSelector.matchExpressions: NotIn ["true"]`) — **no imperative cluster-wide SPIRE policy edits** during incidents.
2. **Close the `>= 3600s` `PodCertificateRequest` TTL Gap:** Kubernetes v1.35 enforces a minimum issued lifetime of `3600s` (1 hour) on `PodCertificateRequest` (`certificates.k8s.io/v1beta1`). To revoke an already-issued leaf immediately without affecting sibling sandboxes, push the pod's **unique** SPIFFE ID to the gateway dynamic denylist ConfigMap:
   ```bash
   REVOKED_SPIFFE_ID="spiffe://zero-trust.agent.internal/ns/agent-sandboxes/sandbox/${POD_NAME}"
   REVOKED_AT="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
   kubectl -n platform-system get configmap spiffe-revocation-denylist -o json \
     | jq --arg id "${REVOKED_SPIFFE_ID}" --arg ts "${REVOKED_AT}" \
       '.data["revoked.json"] = ((.data["revoked.json"] | fromjson) + [{"spiffe_id": $id, "revoked_at": $ts}] | tojson)' \
     | kubectl apply -f -
   ```
   *(Fallback note: If EKS v1.35 lacks `certificates.k8s.io/v1beta1`, `platform/spire/fallback-csi-overlay/` uses `spiffe-csi-driver` + `spiffe-helper`, which supports shorter SVID TTLs via SPIRE Server `ca_ttl`/`default_x509_svid_ttl`, reducing the revocation window while still honoring the dynamic denylist.)*
3. **Destroy Ephemeral Session Resources:**
   ```bash
   kubectl delete podcertificaterequest -n agent-sandboxes \
     --field-selector="spec.podName=${POD_NAME}" --ignore-not-found
   kubectl delete sandboxclaim "${CLAIM_NAME}" -n agent-sandboxes --ignore-not-found
   ```
   Never return a quarantined sandbox to the `SandboxWarmPool`.

### T+<=15s — Forensic Snapshot (Zero Private Keys!)
Capture a read-only evidence bundle into WORM object storage (S3 Object Lock / Compliance mode) and/or `evidence/runtime/incidents/<incident-id>/`:
```bash
INCIDENT_DIR="evidence/runtime/incidents/$(date -u +%Y%m%dT%H%M%SZ)-${POD_NAME}"
mkdir -p "${INCIDENT_DIR}"

# 1. Pod metadata, image digest (@sha256:...), and events
kubectl -n agent-sandboxes get pod "${POD_NAME}" -o json \
  | jq '{name: .metadata.name, labels: .metadata.labels, node: .spec.nodeName, images: [.status.containerStatuses[]?.imageID]}' \
  > "${INCIDENT_DIR}/pod-meta.json"
kubectl -n agent-sandboxes logs "${POD_NAME}" --all-containers --previous=false \
  > "${INCIDENT_DIR}/pod.log" 2>&1 || true
kubectl -n agent-sandboxes get events --field-selector="involvedObject.name=${POD_NAME}" -o json \
  > "${INCIDENT_DIR}/events.json"

# 2. PodCertificateRequest metadata ONLY (NEVER dump /var/run/identity/ or private keys!)
kubectl -n agent-sandboxes get podcertificaterequest \
  --field-selector="spec.podName=${POD_NAME}" -o json \
  | jq '[.items[] | {name: .metadata.name, signerName: .spec.signerName, maxExpirationSeconds: .spec.maxExpirationSeconds, conditions: .status.conditions, beginRefreshAt: .status.beginRefreshAt, notAfter: .status.notAfter}]' \
  > "${INCIDENT_DIR}/pcr-metadata.json"

# 3. Tetragon JSON slice, Falco JSON alert, gVisor seccheck slice, and Hubble flows
# (replace with centralized log-query command if logs are shipped to SIEM)
kubectl -n kube-system logs -l app.kubernetes.io/name=tetragon --since=5m \
  | grep -F "${POD_NAME}" > "${INCIDENT_DIR}/tetragon-slice.jsonl" || true
hubble observe --namespace agent-sandboxes --pod "${POD_NAME}" --last 200 -o json \
  > "${INCIDENT_DIR}/hubble-flows.jsonl" 2>&1 || true

# 4. Mandatory secret hygiene check before archival
! grep -rnE 'PRIVATE KEY|BEGIN RSA|BEGIN EC|aws_access_key_id' "${INCIDENT_DIR}"
```

### T+<=60s — Blast-Radius Verification & Escalation
- Confirm zero active egress/ingress flows from `${POD_NAME}` in Hubble.
- Confirm gateway/orchestrator logs reject `${REVOKED_SPIFFE_ID}` with TLS/SAN denylist denial.
- If `Agent Privilege Escalation or Namespace Manipulation` fired on a node, cordon the affected `gvisor-sandbox` or `system` node pending kernel/AMI inspection:
  ```bash
  kubectl cordon "${NODE_NAME}"
  ```

---

## 3. Manual Two-Person Restoration Gate

Restoration is **never automated**. Complete all steps before clearing any quarantine:
1. **Two-Person Triage:** Platform Security Lead + Service Owner review `pod-meta.json`, `tetragon-slice.jsonl`, Falco JSON, gVisor `seccheck` logs, and `hubble-flows.jsonl`.
2. **Root-Cause & Artifact Check:** Confirm whether the trigger was prompt injection (session-scoped) or a vulnerable/compromised image digest (cluster-scoped). If digest-scoped, revoke the digest in Kyverno allowlist and rebuild via CI.
3. **Quarantine Removal (Protected by RBAC + Kyverno):** Only break-glass admin or Incident Automation SA removes `security.platform.io/quarantine` after ticket approval (audit-logged by EKS control plane).
4. **Clean Pool Replacement:** Recreate `SandboxWarmPool` replicas cleanly; retain the revoked SPIFFE ID in `spiffe-revocation-denylist` until at least `notAfter + 15m` (minimum `75m` for `3600s` TTL certs).

---

## 4. Live Drill Verification Commands (Phase 4 / EKS v1.35)

```bash
# 1. Verify PodCertificateRequest API availability on EKS v1.35
kubectl api-resources --api-group=certificates.k8s.io | grep -E 'podcertificaterequests|clustertrustbundles'

# 2. runc control-plane canary: forked nsenter must be SIGKILLed (exit 137)
kubectl -n platform-system exec -it <canary-runc-pod> -- \
  nsenter -t 1 -m -u -i -n -p /bin/sh
echo "exit_code=$?"  # Expected: 137

# 3. Quarantine label cutoff drill (expected egress/ingress drop <= 2s)
kubectl label pod <sandbox-pod> -n agent-sandboxes security.platform.io/quarantine=true --overwrite
hubble observe --namespace agent-sandboxes --pod <sandbox-pod> --verdict DROPPED --last 20

# 4. Negative RBAC check: tenant/agent SA must not modify quarantine or PCR status
kubectl auth can-i patch pods -n agent-sandboxes --as=system:serviceaccount:agent-sandboxes:default
kubectl auth can-i update podcertificaterequests/status -n agent-sandboxes --as=system:serviceaccount:agent-sandboxes:default
```
