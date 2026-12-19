#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${REPO_ROOT}"

EVIDENCE_DIR="${REPO_ROOT}/evidence/sandbox"
EVIDENCE_FILE="${EVIDENCE_DIR}/offline-verification.txt"
mkdir -p "${EVIDENCE_DIR}"

FAILURES=0
SKIPPED=0
declare -a RESULTS=()

record_result() {
  local name="$1"
  local cmd="$2"
  local rc="$3"
  local status="$4"
  local note="$5"
  RESULTS+=("| \`${name}\` | \`${cmd}\` | \`${rc}\` | **${status}** | ${note} |")
}

run_check() {
  local name="$1"
  local cmd="$2"
  echo
  echo "=== [${name}] ${cmd} ==="
  set +e
  bash -c "${cmd}"
  local rc=$?
  set -e
  if [[ ${rc} -eq 0 ]]; then
    echo "--> PASS (exit 0)"
    record_result "${name}" "${cmd}" "${rc}" "PASS" "Passed cleanly"
  else
    echo "--> FAIL (exit ${rc})"
    FAILURES=$((FAILURES + 1))
    record_result "${name}" "${cmd}" "${rc}" "FAIL" "Exited non-zero"
  fi
}

{
  echo "# Track 3 (Sandbox Platform) Offline Verification"
  echo "Timestamp: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "Repo root: ${REPO_ROOT}"
  echo

  # 1. Trivy config misconfiguration scans (one directory per invocation)
  for d in platform/agent-sandbox platform/cilium platform/local-kind; do
    run_check "trivy-${d//\//-}" "trivy config --severity HIGH,CRITICAL --exit-code 1 ${d}"
  done

  # 2. Kustomize offline rendering + kubectl client dry-run (when API discovery is reachable)
  run_check "kustomize-agent-sandbox" "kubectl kustomize platform/agent-sandbox >/dev/null"
  run_check "kustomize-cilium" "kubectl kustomize platform/cilium >/dev/null"

  echo
  echo "=== [kubectl-dry-run] kubectl apply --dry-run=client --validate=false ==="
  if kubectl cluster-info --request-timeout=3s >/dev/null 2>&1; then
    run_check "kubectl-agent-sandbox" "kubectl apply --dry-run=client --validate=false -k platform/agent-sandbox"
    run_check "kubectl-cilium" "kubectl apply --dry-run=client --validate=false -k platform/cilium"
  else
    echo "SKIPPED (no reachable Kubernetes API server for kubectl API discovery; offline kustomize render PASS)"
    SKIPPED=$((SKIPPED + 2))
    record_result "kubectl-agent-sandbox" "kubectl apply --dry-run=client --validate=false -k platform/agent-sandbox" "N/A" "SKIPPED" "No reachable K8s API server; offline kubectl kustomize passed"
    record_result "kubectl-cilium" "kubectl apply --dry-run=client --validate=false -k platform/cilium" "N/A" "SKIPPED" "No reachable K8s API server; offline kubectl kustomize passed"
  fi

  # 3. Helm template check via OCI chart (falls back to SKIPPED if offline)
  echo
  echo "=== [helm-cilium] helm template oci://quay.io/cilium/charts/cilium --version 1.20.5 ==="
  set +e
  RENDERED="$(helm template cilium oci://quay.io/cilium/charts/cilium --version 1.20.5 -n kube-system -f platform/local-kind/cilium-kind-values.yaml 2>&1)"
  HELM_RC=$?
  set -e
  if [[ ${HELM_RC} -eq 0 ]]; then
    if grep -qE 'enable-l7-proxy: "true"' <<< "${RENDERED}" \
      && grep -qE 'kube-proxy-replacement: "true"' <<< "${RENDERED}" \
      && grep -qE 'ipam: "kubernetes"' <<< "${RENDERED}" \
      && grep -qE 'tofqdns-dns-reject-response-code: "refused"' <<< "${RENDERED}"; then
      echo "--> PASS (exit 0; confirmed enable-l7-proxy, kube-proxy-replacement, ipam=kubernetes, tofqdns-dns-reject-response-code=refused)"
      record_result "helm-cilium" "helm template cilium oci://quay.io/cilium/charts/cilium --version 1.20.5 -n kube-system -f platform/local-kind/cilium-kind-values.yaml" "0" "PASS" "Confirmed l7Proxy, kubeProxyReplacement, ipam=kubernetes, refused"
    else
      echo "--> FAIL (exit 1; missing expected Cilium ConfigMap values)"
      FAILURES=$((FAILURES + 1))
      record_result "helm-cilium" "helm template cilium oci://quay.io/cilium/charts/cilium --version 1.20.5 -n kube-system -f platform/local-kind/cilium-kind-values.yaml" "1" "FAIL" "Missing expected rendered Cilium keys"
    fi
  elif echo "${RENDERED}" | grep -qiE 'no such host|network is unreachable|dial tcp|i/o timeout|connection refused'; then
    echo "SKIPPED (offline; cannot reach oci://quay.io/cilium/charts/cilium)"
    SKIPPED=$((SKIPPED + 1))
    record_result "helm-cilium" "helm template cilium oci://quay.io/cilium/charts/cilium --version 1.20.5 -n kube-system -f platform/local-kind/cilium-kind-values.yaml" "N/A" "SKIPPED" "OCI chart registry unreachable offline"
  else
    echo "${RENDERED}" | head -n 40
    echo "--> FAIL (exit ${HELM_RC})"
    FAILURES=$((FAILURES + 1))
    record_result "helm-cilium" "helm template cilium oci://quay.io/cilium/charts/cilium --version 1.20.5 -n kube-system -f platform/local-kind/cilium-kind-values.yaml" "${HELM_RC}" "FAIL" "Helm template failed"
  fi

  # 4. Static guardrail grep checks (zero forbidden patterns)
  run_check "grep-guardrails" "! grep -rnE --exclude='*.md' ':latest\\b|aws_iam_access_key|hostPath|privileged: true|allowPrivilegeEscalation: true' platform/agent-sandbox platform/cilium platform/local-kind"

  # 5. Ensure Cilium policies never use matchPattern: "*" and quarantine uses egressDeny/ingressDeny
  run_check "grep-cilium-fqdn" "! grep -rnE 'matchPattern:[[:space:]]*\"\\*\"' platform/cilium"
  run_check "grep-cilium-quarantine" "grep -q 'egressDeny:' platform/cilium/quarantine-network-policy.yaml && grep -q 'ingressDeny:' platform/cilium/quarantine-network-policy.yaml"

  echo
  echo "## Summary"
  echo
  echo "| Check | Exact Command | Exit Code | Status | Notes |"
  echo "| :--- | :--- | :--- | :--- | :--- |"
  for row in "${RESULTS[@]}"; do
    echo "${row}"
  done
  echo
  echo "Total failures: ${FAILURES}"
  echo "Total skipped: ${SKIPPED}"
} 2>&1 | tee "${EVIDENCE_FILE}"

# Re-evaluate failure count from the evidence file since tee runs in a subshell pipeline.
FAIL_COUNT="$(grep -cE '\*\*FAIL\*\*' "${EVIDENCE_FILE}" || true)"
if [[ "${FAIL_COUNT}" -gt 0 ]]; then
  exit 1
fi
exit 0
