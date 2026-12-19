#!/usr/bin/env bash
set -euo pipefail

# Layer 1 & Layer 2 Supply Chain Verification Script
# Offline mode (default): runs actionlint, zizmor (pedantic), trivy config,
#   kyverno test, negative supply-chain invariants, SHA-pinning check, and go test (if installed).
# Online mode (--online <image>@sha256:<digest>): runs post-build trivy image,
#   syft SBOM, cosign verify, and gh attestation verify.

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

EXPECTED_REPO="nithingowdahm87/zero-trust-supply-chain-agent-platform"
EXPECTED_WORKFLOW="${EXPECTED_REPO}/.github/workflows/build-sign-attest.yml"
EXPECTED_IDENTITY="https://github.com/${EXPECTED_WORKFLOW}@refs/heads/main"
EXPECTED_ISSUER="https://token.actions.githubusercontent.com"
EXPECTED_IMAGE_REPO="docker.io/YOUR_DOCKERHUB_USER/zero-trust-agent"
EXPECTED_IMAGE_REPO_NORMALIZED="index.docker.io/YOUR_DOCKERHUB_USER/zero-trust-agent"

ONLINE_IMAGE=""
if [[ "${1:-}" == "--online" ]]; then
  ONLINE_IMAGE="${2:-}"
  if [[ ! "$ONLINE_IMAGE" =~ ^(docker\.io|index\.docker\.io)/YOUR_DOCKERHUB_USER/zero-trust-agent@sha256:[0-9a-f]{64}$ ]]; then
    echo "Usage: $0 --online (${EXPECTED_IMAGE_REPO}|${EXPECTED_IMAGE_REPO_NORMALIZED})@sha256:<64-hex-digest>" >&2
    exit 2
  fi
fi

FAILURES=0

run_gate() {
  local name="$1"
  shift
  echo ""
  echo "=== [${name}] ==="
  echo "+ $*"
  if "$@"; then
    echo "STATUS: PASS (${name})"
  else
    local rc=$?
    echo "STATUS: FAIL (${name}, exit=${rc})"
    FAILURES=$((FAILURES + 1))
  fi
}

check_dockerhub_registry_refs() {
  local hits
  hits="$(grep -rnE --exclude-dir=tests 'ghcr\.io/nithingowdahm87/' \
    .github/workflows platform/kyverno/policies platform/agent-sandbox || true)"
  if [[ -n "$hits" ]]; then
    echo "$hits"
    echo "ERROR: Legacy GHCR repository reference found above; expected ${EXPECTED_IMAGE_REPO}."
    return 1
  fi
  if ! grep -q "${EXPECTED_IMAGE_REPO}@" platform/kyverno/policies/require-digest-and-registry.yaml \
    || ! grep -q "${EXPECTED_IMAGE_REPO_NORMALIZED}@" platform/kyverno/policies/require-digest-and-registry.yaml; then
    echo "ERROR: require-digest-and-registry.yaml must allowlist both docker.io and index.docker.io forms."
    return 1
  fi
  for pol in platform/kyverno/policies/verify-agent-signature.yaml platform/kyverno/policies/verify-agent-attestations.yaml; do
    if ! grep -q "docker.io/YOUR_DOCKERHUB_USER/zero-trust-agent" "$pol" \
      || ! grep -q "index.docker.io/YOUR_DOCKERHUB_USER/zero-trust-agent" "$pol"; then
      echo "ERROR: ${pol} must match both docker.io and index.docker.io forms."
      return 1
    fi
  done
  echo "Clean: Docker Hub registry refs (${EXPECTED_IMAGE_REPO} and ${EXPECTED_IMAGE_REPO_NORMALIZED}) enforced consistently."
}

check_action_sha_pinning() {
  local bad=0
  while IFS= read -r line; do
    if [[ ! "$line" =~ uses:[[:space:]]*[^[:space:]@]+@[0-9a-f]{40}[[:space:]]*#[[:space:]]*v ]]; then
      echo "UNPINNED ACTION: $line"
      bad=1
    fi
  done < <(grep -rnE '^[[:space:]]*(-[[:space:]]*)?uses:' .github/workflows)
  if [[ $bad -ne 0 ]]; then
    return 1
  fi
  echo "Clean: every uses: entry is pinned to a 40-char commit SHA with inline version comment."
}

echo "Supply Chain Verification — $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "Repository: ${REPO_ROOT}"

# --- Offline Gates ---
if command -v actionlint >/dev/null 2>&1; then
  run_gate "actionlint" actionlint
else
  echo ""
  echo "=== [actionlint] ==="
  echo "STATUS: SKIPPED (missing binary)"
fi

if command -v zizmor >/dev/null 2>&1; then
  run_gate "zizmor-pedantic" zizmor --persona=pedantic .github/workflows
else
  echo ""
  echo "=== [zizmor-pedantic] ==="
  echo "STATUS: SKIPPED (missing binary)"
fi

if command -v trivy >/dev/null 2>&1; then
  for d in app .github platform/kyverno; do
    run_gate "trivy-config:${d}" trivy config --exit-code 1 --severity HIGH,CRITICAL "$d"
  done
else
  echo ""
  echo "=== [trivy-config] ==="
  echo "STATUS: SKIPPED (missing binary)"
fi

if command -v kyverno >/dev/null 2>&1; then
  run_gate "kyverno-test" kyverno test platform/kyverno
else
  echo ""
  echo "=== [kyverno-test] ==="
  echo "STATUS: SKIPPED (missing binary)"
fi

check_negative_invariants() {
  local hits
  hits="$(grep -rnE --exclude-dir=tests 'slsa-framework/slsa-github-generator|:latest\b' \
    .github/workflows app platform/kyverno/policies \
    | grep -vE '^(platform/kyverno/policies/require-digest-and-registry\.yaml:.*(Rejects :latest|!img\.matches\(":latest|must not use the mutable :latest)|\.github/workflows/ci-security\.yml:.*grep -rnE)' || true)"
  if [[ -n "$hits" ]]; then
    echo "$hits"
    echo "ERROR: Forbidden reference found above."
    return 1
  fi
  echo "Clean: zero forbidden slsa-framework/slsa-github-generator or :latest usages (excluding enforcement rules themselves)."
}

run_gate "negative-invariants" check_negative_invariants
run_gate "dockerhub-registry-refs" check_dockerhub_registry_refs
run_gate "action-sha-pinning" check_action_sha_pinning

if command -v go >/dev/null 2>&1; then
  run_gate "go-vet" go -C app vet ./...
  run_gate "go-test-race" go -C app test -race -count=1 ./...
else
  echo ""
  echo "=== [go-test-race] ==="
  echo "STATUS: SKIPPED (go not installed locally; executed in CI)"
fi

if command -v gitleaks >/dev/null 2>&1; then
  run_gate "gitleaks" gitleaks git --redact --exit-code 1 .
else
  echo ""
  echo "=== [gitleaks] ==="
  echo "STATUS: SKIPPED (gitleaks not installed locally; executed in CI)"
fi

if command -v semgrep >/dev/null 2>&1; then
  run_gate "semgrep" semgrep scan --config p/default --config p/golang --config p/dockerfile --config p/kubernetes --error --metrics off .
else
  echo ""
  echo "=== [semgrep] ==="
  echo "STATUS: SKIPPED (semgrep not installed locally; executed in CI)"
fi

# --- Optional Post-Build Online Gates ---
if [[ -n "$ONLINE_IMAGE" ]]; then
  mkdir -p evidence/supply-chain
  run_gate "trivy-image" trivy image --exit-code 1 --severity HIGH,CRITICAL --ignore-unfixed "$ONLINE_IMAGE"
  run_gate "syft-sbom-spdx" syft "$ONLINE_IMAGE" -o spdx-json=evidence/supply-chain/sbom.spdx.json
  run_gate "cosign-verify" cosign verify \
    --certificate-identity "$EXPECTED_IDENTITY" \
    --certificate-oidc-issuer "$EXPECTED_ISSUER" \
    "$ONLINE_IMAGE"
  run_gate "gh-attestation-verify" gh attestation verify "oci://${ONLINE_IMAGE}" \
    --repo "$EXPECTED_REPO" \
    --signer-workflow "$EXPECTED_WORKFLOW" \
    --source-ref refs/heads/main
fi

echo ""
echo "========================================"
if [[ $FAILURES -ne 0 ]]; then
  echo "RESULT: FAILED (${FAILURES} gate(s) failed)"
  exit 1
fi
echo "RESULT: ALL EXECUTED GATES PASSED"
