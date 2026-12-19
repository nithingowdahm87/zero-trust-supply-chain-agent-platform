#!/usr/bin/env bash
set -euo pipefail

# Track 4 (Runtime Enforcement & Cryptographic Identity) offline verification gate.
# Verifies platform/tetragon, platform/falco, platform/spire, and
# platform/spire/fallback-csi-overlay without requiring a live Kind cluster.

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${REPO_ROOT}"

KUSTOMIZE_DIRS=(
  "platform/tetragon"
  "platform/falco"
  "platform/spire"
  "platform/spire/fallback-csi-overlay"
)

echo "=== Track 4 Offline Verification ==="
echo "Date (UTC): $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "kubectl: $(kubectl version --client -o json 2>/dev/null | jq -r '.clientVersion.gitVersion' || kubectl version --client --short 2>&1)"
echo "trivy:   $(trivy --version | head -n 1)"
echo "jq:      $(jq --version)"
echo

echo "--- [1/7] Kustomize render + Trivy config scan (HIGH,CRITICAL) ---"
for d in "${KUSTOMIZE_DIRS[@]}"; do
  f="$(mktemp --suffix=.yaml)"
  if ! kubectl kustomize "$d" > "$f"; then
    echo "FAIL: kubectl kustomize $d"
    rm -f "$f"
    exit 1
  fi
  echo "Scanning rendered manifest for $d ($(wc -l < "$f") lines)..."
  if ! trivy config --severity HIGH,CRITICAL --exit-code 1 "$f"; then
    echo "FAIL: trivy config $d"
    rm -f "$f"
    exit 1
  fi
  rm -f "$f"
  echo "PASS: kustomize + trivy config $d"
done
echo

echo "--- [2/7] kubectl apply --dry-run=client --validate=false -k ---"
if kubectl cluster-info --request-timeout=2s >/dev/null 2>&1 || [ "${REQUIRE_CLUSTER:-0}" = "1" ]; then
  for d in "${KUSTOMIZE_DIRS[@]}"; do
    kubectl apply --dry-run=client --validate=false -k "$d"
    echo "PASS: kubectl dry-run $d"
  done
else
  echo "SKIP: No kube-apiserver reachable in offline environment; kubectl v1.35 apply --dry-run=client requires API discovery. Run with live kubeconfig (or REQUIRE_CLUSTER=1) in Phase 4."
fi
echo

echo "--- [3/7] YAML syntax & Falco rule schema validation ---"
python3 - <<'PY'
import glob, sys, yaml

yaml_files = []
for root in ("platform/tetragon", "platform/falco", "platform/spire"):
    yaml_files.extend(sorted(glob.glob(f"{root}/**/*.yaml", recursive=True)))

for path in yaml_files:
    with open(path, "r", encoding="utf-8") as fh:
        list(yaml.safe_load_all(fh))
print(f"PASS: Parsed {len(yaml_files)} YAML files cleanly")

with open("platform/falco/rules/agentic-covenants-rules.yaml", "r", encoding="utf-8") as fh:
    items = yaml.safe_load(fh)

required_rule_keys = {"rule", "desc", "condition", "output", "priority", "tags"}
valid_priorities = {"EMERGENCY", "ALERT", "CRITICAL", "ERROR", "WARNING", "NOTICE", "INFORMATIONAL", "DEBUG"}
rules = [item for item in items if isinstance(item, dict) and "rule" in item]
assert len(rules) >= 7, f"Expected >=7 Falco rules, found {len(rules)}"
for r in rules:
    missing = required_rule_keys - set(r.keys())
    assert not missing, f"Rule '{r.get('rule')}' missing keys: {missing}"
    assert r["priority"] in valid_priorities, f"Rule '{r['rule']}' invalid priority: {r['priority']}"
print(f"PASS: Validated {len(rules)} Falco rules schema (required keys + syslog priorities)")
PY
echo

echo "--- [4/7] Forbidden pattern scan (:latest, PRIVATE KEY, aws_access_key_id, slsa-github-generator) ---"
if grep -rnE --exclude='*.md' ':latest\b|PRIVATE KEY|aws_access_key_id|slsa-framework/slsa-github-generator' \
  platform/tetragon platform/falco platform/spire; then
  echo "FAIL: forbidden pattern detected"
  exit 1
fi
echo "PASS: zero forbidden patterns"
echo

echo "--- [5/7] Falco 0.44+ driver/engine guard (no removed gvisor engine) ---"
if grep -rnE -A2 '^(driver|engine):' platform/falco/values.yaml | grep -E 'kind:\s*gvisor'; then
  echo "FAIL: removed gvisor driver/engine detected in platform/falco/values.yaml"
  exit 1
fi
if ! grep -qE '^\s*kind:\s*modern_ebpf\b' platform/falco/values.yaml; then
  echo "FAIL: driver.kind: modern_ebpf missing in platform/falco/values.yaml"
  exit 1
fi
echo "PASS: Falco uses modern_ebpf (no removed gvisor engine)"
echo

echo "--- [6/7] Falco 0.44+ output guard (HTTP JSON enabled, no gRPC output enabled) ---"
if grep -rnE -A3 '^\s*grpc(_output)?:' platform/falco/values.yaml | grep -E 'enabled:\s*true'; then
  echo "FAIL: removed gRPC output enabled in platform/falco/values.yaml"
  exit 1
fi
if ! grep -qE '^\s*json_output:\s*true\b' platform/falco/values.yaml; then
  echo "FAIL: json_output: true missing in platform/falco/values.yaml"
  exit 1
fi
if ! grep -A2 '^\s*http_output:' platform/falco/values.yaml | grep -qE 'enabled:\s*true\b'; then
  echo "FAIL: http_output.enabled: true missing in platform/falco/values.yaml"
  exit 1
fi
echo "PASS: Falco HTTP JSON output enabled; no gRPC output enabled"
echo

echo "--- [7/7] gVisor seccheck JSON validation ---"
jq empty platform/falco/seccheck/pod-init-config.json
echo "PASS: platform/falco/seccheck/pod-init-config.json is valid JSON"
echo

echo "=== ALL TRACK 4 OFFLINE GATES PASSED (exit 0) ==="
