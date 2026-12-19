#!/usr/bin/env bash
set -euo pipefail

# Idempotent bootstrap script for the local Kind (Kubernetes v1.35.8) zero-trust
# AI-agent execution platform on WSL2 / Linux Docker.
#
# Installs in dependency order with readiness waits:
#   1. Kind cluster `zero-trust-platform` (1 control-plane + 2 workers)
#   2. gVisor (`runsc` + `containerd-shim-runsc-v1`, platform=systrap) on gvisor worker
#   3. Cilium v1.20.5 (kube-proxy replacement, ipam=kubernetes, l7Proxy, Hubble)
#   4. Kyverno v1.20.0 (Helm chart v3.10.0, CEL policies)
#   5. kubernetes-sigs/agent-sandbox (v1beta1 controller & CRDs)
#   6. Cilium Tetragon v1.8.0 (host eBPF runtime syscall enforcement)
#   7. Falco v0.45.2 / chart v9.2.2 (modern_ebpf)
#   8. SPIRE (SPIFFE workload identity + PodCertificateRequest readiness check)
#
# Required pinned env vars for strict SHA-256 verification of gVisor binaries:
#   GVISOR_RELEASE  (e.g., 20261201.0 or latest)
#   RUNSC_SHA256    (64-hex SHA-256 of runsc)
#   SHIM_SHA256     (64-hex SHA-256 of containerd-shim-runsc-v1)
# If RUNSC_SHA256/SHIM_SHA256 are unset, the script falls back to gVisor's
# published .sha512 files AND prints the computed SHA-256 digests so you can pin them.

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${REPO_ROOT}"

CLUSTER_NAME="${CLUSTER_NAME:-zero-trust-platform}"
KIND_CONFIG="${REPO_ROOT}/platform/local-kind/kind-config.yaml"
CILIUM_VALUES="${REPO_ROOT}/platform/local-kind/cilium-kind-values.yaml"

# Pinned chart & component versions
CILIUM_CHART_VERSION="${CILIUM_CHART_VERSION:-1.20.5}"
KYVERNO_CHART_VERSION="${KYVERNO_CHART_VERSION:-3.10.0}"         # appVersion v1.20.0
AGENT_SANDBOX_VERSION="${AGENT_SANDBOX_VERSION:-v1.0.15}"      # pinned OSS v1beta1 release
TETRAGON_CHART_VERSION="${TETRAGON_CHART_VERSION:-1.8.0}"
FALCO_CHART_VERSION="${FALCO_CHART_VERSION:-9.2.2}"             # appVersion 0.45.2
SPIRE_CRDS_CHART_VERSION="${SPIRE_CRDS_CHART_VERSION:-0.6.1}"
SPIRE_CHART_VERSION="${SPIRE_CHART_VERSION:-0.31.1}"

# Pinned gVisor release tarball (contains runsc, containerd-shim-runsc-v1, and gvisor-bin/).
GVISOR_RELEASE="${GVISOR_RELEASE:-release-20261214.0}"
GVISOR_X86_64_SHA256="${GVISOR_X86_64_SHA256:-b5bd0807826324586e85176de56cecbcd19ef8504fa406f063336c91921c191e}"
GVISOR_AARCH64_SHA256="${GVISOR_AARCH64_SHA256:-2d29d9f370685c7c16409392a293432075e65e76cbf8ac1f2179c6ce12b6118b}"

log() {
  printf '\n[%s] %s\n' "$(date -u +%H:%M:%SZ)" "$*"
}

require_bin() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "ERROR: Required binary '$1' not found in PATH." >&2
    exit 1
  fi
}

for bin in docker kind kubectl helm curl jq sha256sum python3; do
  require_bin "$bin"
done

docker info --format '{{.ServerVersion}}' >/dev/null

# ---------------------------------------------------------------------------
# 1. Create Kind cluster idempotently
# ---------------------------------------------------------------------------
if kind get clusters | grep -qx "${CLUSTER_NAME}"; then
  log "Kind cluster '${CLUSTER_NAME}' already exists; skipping creation."
else
  log "Creating Kind cluster '${CLUSTER_NAME}' from ${KIND_CONFIG}..."
  kind create cluster --name "${CLUSTER_NAME}" --config "${KIND_CONFIG}" --wait 120s
fi

kubectl config use-context "kind-${CLUSTER_NAME}" >/dev/null

# Ensure the gVisor worker carries both runtime labels even on pre-existing clusters.
GVISOR_NODE="$(kubectl get nodes -l 'sandbox.platform.io/runtime=gvisor' -o jsonpath='{.items[0].metadata.name}' 2>/dev/null || true)"
if [[ -z "${GVISOR_NODE}" ]]; then
  GVISOR_NODE="${CLUSTER_NAME}-worker"
  log "Labeling node '${GVISOR_NODE}' with sandbox.platform.io/runtime=gvisor and sandbox.zero-trust.io/runtime=gvisor..."
  kubectl label node "${GVISOR_NODE}" \
    sandbox.platform.io/runtime=gvisor \
    sandbox.zero-trust.io/runtime=gvisor \
    --overwrite
fi
log "Target gVisor worker node: ${GVISOR_NODE}"

# ---------------------------------------------------------------------------
# 2. Install gVisor (runsc + containerd-shim-runsc-v1 + gvisor-bin/, platform=systrap)
# ---------------------------------------------------------------------------
log "Installing gVisor (${GVISOR_RELEASE}, platform=systrap) inside '${GVISOR_NODE}'..."

ARCH="$(uname -m)"
if [[ "${ARCH}" == "x86_64" ]]; then
  GVISOR_EXPECTED_SHA256="${GVISOR_X86_64_SHA256}"
elif [[ "${ARCH}" == "aarch64" ]]; then
  GVISOR_EXPECTED_SHA256="${GVISOR_AARCH64_SHA256}"
else
  echo "ERROR: Unsupported architecture '${ARCH}' for gVisor download." >&2
  exit 1
fi

GVISOR_ASSET="gvisor-${ARCH}.tar.bz2"
GVISOR_URL="https://github.com/gvisor/gvisor/releases/download/${GVISOR_RELEASE}/${GVISOR_ASSET}"

if docker exec "${GVISOR_NODE}" test -x /usr/local/bin/runsc \
  && docker exec "${GVISOR_NODE}" test -x /usr/local/bin/containerd-shim-runsc-v1 \
  && docker exec "${GVISOR_NODE}" test -d /usr/local/bin/gvisor-bin; then
  log "gVisor binaries already installed in '${GVISOR_NODE}'; verifying containerd config."
else
  TMP_DIR="$(mktemp -d)"
  trap 'rm -rf "${TMP_DIR}"' EXIT

  curl -fsSL --retry 3 "${GVISOR_URL}" -o "${TMP_DIR}/${GVISOR_ASSET}"
  echo "${GVISOR_EXPECTED_SHA256}  ${TMP_DIR}/${GVISOR_ASSET}" | sha256sum -c -

  mkdir -p "${TMP_DIR}/extract"
  python3 -c '
import sys, tarfile
archive, dest = sys.argv[1], sys.argv[2]
with tarfile.open(archive, "r:bz2") as tf:
    tf.extractall(dest, filter="tar")
' "${TMP_DIR}/${GVISOR_ASSET}" "${TMP_DIR}/extract"

  chmod 0755 "${TMP_DIR}/extract/runsc" "${TMP_DIR}/extract/containerd-shim-runsc-v1"
  docker cp "${TMP_DIR}/extract/runsc" "${GVISOR_NODE}:/usr/local/bin/runsc"
  docker cp "${TMP_DIR}/extract/containerd-shim-runsc-v1" "${GVISOR_NODE}:/usr/local/bin/containerd-shim-runsc-v1"
  docker cp "${TMP_DIR}/extract/gvisor-bin" "${GVISOR_NODE}:/usr/local/bin/gvisor-bin"
  rm -rf "${TMP_DIR}"
  trap - EXIT
fi

# Configure runsc shim with platform = "systrap" and grouping = true (required for K8s pods).
docker exec -i "${GVISOR_NODE}" sh -eu -c '
RESTART_NEEDED=0
NEW_RUNSC_TOML=$(cat <<EOF
binary_name = "/usr/local/bin/runsc"
grouping = true

[runsc_config]
  platform = "systrap"
EOF
)
if [ ! -f /etc/containerd/runsc.toml ] || [ "$(cat /etc/containerd/runsc.toml)" != "${NEW_RUNSC_TOML}" ]; then
  printf "%s\n" "${NEW_RUNSC_TOML}" >/etc/containerd/runsc.toml
  RESTART_NEEDED=1
fi

if grep -qE "^version = 3$" /etc/containerd/config.toml; then
  CRI_PLUGIN="io.containerd.cri.v1.runtime"
elif grep -qE "^version = 2$" /etc/containerd/config.toml; then
  CRI_PLUGIN="io.containerd.grpc.v1.cri"
else
  echo "ERROR: Unsupported or missing containerd config version in /etc/containerd/config.toml" >&2
  exit 1
fi

# Register runsc runtime using the matching containerd CRI plugin table path.
if ! grep -q "runtimes.runsc" /etc/containerd/config.toml; then
  cat <<EOF >>/etc/containerd/config.toml

[plugins."${CRI_PLUGIN}".containerd.runtimes.runsc]
  runtime_type = "io.containerd.runsc.v1"

[plugins."${CRI_PLUGIN}".containerd.runtimes.runsc.options]
  TypeUrl = "io.containerd.runsc.v1.options"
  ConfigPath = "/etc/containerd/runsc.toml"
EOF
  RESTART_NEEDED=1
fi

if [ "${RESTART_NEEDED}" -eq 1 ]; then
  systemctl restart containerd
  systemctl is-active --quiet containerd
fi

/usr/local/bin/runsc --version
'

# ---------------------------------------------------------------------------
# 3. Install Cilium (kube-proxy replacement, kubernetes IPAM, L7 proxy, Hubble)
# ---------------------------------------------------------------------------
CONTROL_PLANE_IP="$(docker inspect -f '{{.NetworkSettings.Networks.kind.IPAddress}}' "${CLUSTER_NAME}-control-plane")"
if [[ -z "${CONTROL_PLANE_IP}" ]]; then
  echo "ERROR: Could not resolve control-plane IP for '${CLUSTER_NAME}-control-plane'." >&2
  exit 1
fi

log "Installing Cilium v${CILIUM_CHART_VERSION} (k8sServiceHost=${CONTROL_PLANE_IP}:6443)..."
helm upgrade --install cilium oci://quay.io/cilium/charts/cilium \
  --version "${CILIUM_CHART_VERSION}" \
  --namespace kube-system \
  -f "${CILIUM_VALUES}" \
  --set "k8sServiceHost=${CONTROL_PLANE_IP}" \
  --set "k8sServicePort=6443" \
  --wait --timeout 5m

kubectl -n kube-system rollout status daemonset/cilium --timeout=3m
kubectl -n kube-system rollout status deployment/cilium-operator --timeout=3m
kubectl -n kube-system rollout status deployment/hubble-relay --timeout=3m

log "Waiting for all Kind nodes to report Ready..."
kubectl wait --for=condition=Ready nodes --all --timeout=3m

# ---------------------------------------------------------------------------
# 4. Install Kyverno v1.20.0 (Helm chart v3.10.0)
# ---------------------------------------------------------------------------
log "Installing Kyverno (chart v${KYVERNO_CHART_VERSION} / app v1.20.0)..."
helm repo add kyverno https://kyverno.github.io/kyverno/ --force-update
helm repo update kyverno
helm upgrade --install kyverno kyverno/kyverno \
  --version "${KYVERNO_CHART_VERSION}" \
  --namespace kyverno \
  --create-namespace \
  --set admissionController.replicas=1 \
  --set backgroundController.replicas=1 \
  --set cleanupController.replicas=1 \
  --set reportsController.replicas=1 \
  --wait --timeout 5m

kubectl -n kyverno rollout status deployment/kyverno-admission-controller --timeout=3m

# ---------------------------------------------------------------------------
# 5. Install kubernetes-sigs/agent-sandbox (v1beta1 controller & CRDs)
# ---------------------------------------------------------------------------
log "Installing kubernetes-sigs/agent-sandbox (${AGENT_SANDBOX_VERSION})..."
kubectl apply -f "https://github.com/kubernetes-sigs/agent-sandbox/releases/download/${AGENT_SANDBOX_VERSION}/sandbox-with-extensions.yaml"
kubectl wait --for=condition=Established --timeout=2m \
  crd/sandboxes.agents.x-k8s.io \
  crd/sandboxtemplates.extensions.agents.x-k8s.io \
  crd/sandboxclaims.extensions.agents.x-k8s.io \
  crd/sandboxwarmpools.extensions.agents.x-k8s.io

# ---------------------------------------------------------------------------
# 6. Install Cilium Tetragon (runtime syscall enforcement)
# ---------------------------------------------------------------------------
log "Installing Cilium Tetragon v${TETRAGON_CHART_VERSION}..."
helm repo add cilium https://helm.cilium.io/ --force-update
helm repo update cilium
helm upgrade --install tetragon cilium/tetragon \
  --version "${TETRAGON_CHART_VERSION}" \
  --namespace kube-system \
  -f "${REPO_ROOT}/platform/tetragon/values.yaml" \
  --wait --timeout 5m

kubectl -n kube-system rollout status daemonset/tetragon --timeout=3m

# ---------------------------------------------------------------------------
# 7. Install Falco (modern_ebpf)
# ---------------------------------------------------------------------------
log "Installing Falco (chart v${FALCO_CHART_VERSION}, modern_ebpf)..."
kubectl create namespace falco-system --dry-run=client -o yaml | kubectl apply -f -
kubectl apply -k "${REPO_ROOT}/platform/falco"
helm repo add falcosecurity https://falcosecurity.github.io/charts --force-update
helm repo update falcosecurity
helm upgrade --install falco falcosecurity/falco \
  --version "${FALCO_CHART_VERSION}" \
  --namespace falco-system \
  -f "${REPO_ROOT}/platform/falco/values.yaml" \
  --set falcosidekick.replicaCount=1 \
  --wait --timeout 5m

kubectl -n falco-system rollout status daemonset/falco --timeout=3m

# ---------------------------------------------------------------------------
# 8. Install SPIRE + check PodCertificateRequest API availability
# ---------------------------------------------------------------------------
log "Installing SPIRE (spire-crds v${SPIRE_CRDS_CHART_VERSION}, spire v${SPIRE_CHART_VERSION}, trustDomain=zero-trust.agent.internal)..."
helm repo add spiffe https://spiffe.github.io/helm-charts-hardened/ --force-update
helm repo update spiffe
helm upgrade --install spire-crds spiffe/spire-crds \
  --version "${SPIRE_CRDS_CHART_VERSION}" \
  --namespace spire-system \
  --create-namespace \
  --wait --timeout 3m

helm upgrade --install spire spiffe/spire \
  --version "${SPIRE_CHART_VERSION}" \
  --namespace spire-system \
  -f "${REPO_ROOT}/platform/spire/values.yaml" \
  --wait --timeout 5m

kubectl -n spire-system rollout status statefulset/spire-server --timeout=3m
kubectl -n spire-system rollout status daemonset/spire-agent --timeout=3m

if kubectl api-resources --api-group=certificates.k8s.io | grep -q 'podcertificaterequests'; then
  log "CONFIRMED: certificates.k8s.io/v1beta1 PodCertificateRequest is active on this cluster."
else
  log "WARNING: PodCertificateRequest API not found; apply platform/spire/fallback-csi-overlay/."
fi

log "Local Kind cluster '${CLUSTER_NAME}' bootstrap complete!"
kubectl get nodes -L sandbox.platform.io/runtime,sandbox.zero-trust.io/runtime
