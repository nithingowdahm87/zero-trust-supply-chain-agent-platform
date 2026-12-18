#!/usr/bin/env bash
set -euo pipefail

# Idempotent Project 3 CLI installer for Ubuntu x86_64.
# Pins explicit release versions and verifies SHA-256 checksums before
# extracting or installing any binary into "$HOME/.local/bin" (no sudo).

ACTIONLINT_VERSION="1.7.12"
ZIZMOR_VERSION="v1.33.1"
ZIZMOR_SHA256="3e6a301c7a820a2501915f5a9de8c0486da82bdec7965f068477538a98743d43"
TRIVY_VERSION="0.77.0"
SYFT_VERSION="1.57.2"
COSIGN_VERSION="v3.1.7"
KYVERNO_VERSION="v1.20.0"
KUBECTL_VERSION="v1.35.0"
HELM_VERSION="v4.3.3"
TERRAFORM_VERSION="1.17.3"

INSTALL_DIR="${HOME}/.local/bin"
ARCH="$(uname -m)"
OS="$(uname -s)"

if [[ "${OS}" != "Linux" || "${ARCH}" != "x86_64" ]]; then
  echo "Error: Expected Linux x86_64, got ${OS} ${ARCH}." >&2
  exit 1
fi

for req in curl tar unzip sha256sum awk; do
  if ! command -v "${req}" >/dev/null 2>&1; then
    echo "Error: Required utility '${req}' is not installed." >&2
    exit 1
  fi
done

mkdir -p "${INSTALL_DIR}"
export PATH="${INSTALL_DIR}:${PATH}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

verify_sha256_literal() {
  local expected="$1"
  local file="$2"
  (
    cd "${TMP_DIR}"
    printf '%s  %s\n' "${expected}" "$(basename "${file}")" | sha256sum -c -
  )
}

verify_sha256_from_manifest() {
  local manifest="$1"
  local asset="$2"
  local expected_hash
  expected_hash="$(awk -v target="${asset}" '
    {
      gsub(/^\*/, "", $2)
      if ($2 == target || $2 == "./" target) {
        print $1
        exit
      }
    }
  ' "${manifest}")"

  if [[ -z "${expected_hash}" ]]; then
    echo "Error: Checksum entry for '${asset}' not found in ${manifest}." >&2
    return 1
  fi

  verify_sha256_literal "${expected_hash}" "${TMP_DIR}/${asset}"
}

install_actionlint() {
  if command -v actionlint >/dev/null 2>&1; then
    echo "[ok] actionlint already installed"
    return
  fi
  local asset="actionlint_${ACTIONLINT_VERSION}_linux_amd64.tar.gz"
  local sums="actionlint_${ACTIONLINT_VERSION}_checksums.txt"
  local base="https://github.com/rhysd/actionlint/releases/download/v${ACTIONLINT_VERSION}"

  echo "[install] actionlint v${ACTIONLINT_VERSION} -> ${INSTALL_DIR}/actionlint"
  curl -fsSL "${base}/${asset}" -o "${TMP_DIR}/${asset}"
  curl -fsSL "${base}/${sums}" -o "${TMP_DIR}/${sums}"
  verify_sha256_from_manifest "${TMP_DIR}/${sums}" "${asset}"
  tar -xzf "${TMP_DIR}/${asset}" -C "${TMP_DIR}" actionlint
  install -m 0755 "${TMP_DIR}/actionlint" "${INSTALL_DIR}/actionlint"
}

install_zizmor() {
  if command -v zizmor >/dev/null 2>&1; then
    echo "[ok] zizmor already installed"
    return
  fi
  local asset="zizmor-x86_64-unknown-linux-gnu.tar.gz"
  local url="https://github.com/zizmorcore/zizmor/releases/download/${ZIZMOR_VERSION}/${asset}"

  echo "[install] zizmor ${ZIZMOR_VERSION} -> ${INSTALL_DIR}/zizmor"
  curl -fsSL "${url}" -o "${TMP_DIR}/${asset}"
  verify_sha256_literal "${ZIZMOR_SHA256}" "${TMP_DIR}/${asset}"
  mkdir -p "${TMP_DIR}/zizmor-extract"
  tar -xzf "${TMP_DIR}/${asset}" -C "${TMP_DIR}/zizmor-extract"
  local bin
  bin="$(find "${TMP_DIR}/zizmor-extract" -type f -name zizmor | head -n1)"
  install -m 0755 "${bin}" "${INSTALL_DIR}/zizmor"
}

install_trivy() {
  if command -v trivy >/dev/null 2>&1; then
    echo "[ok] trivy already installed"
    return
  fi
  local asset="trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz"
  local sums="trivy_${TRIVY_VERSION}_checksums.txt"
  local base="https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}"

  echo "[install] trivy v${TRIVY_VERSION} -> ${INSTALL_DIR}/trivy"
  curl -fsSL "${base}/${asset}" -o "${TMP_DIR}/${asset}"
  curl -fsSL "${base}/${sums}" -o "${TMP_DIR}/${sums}"
  verify_sha256_from_manifest "${TMP_DIR}/${sums}" "${asset}"
  tar -xzf "${TMP_DIR}/${asset}" -C "${TMP_DIR}" trivy
  install -m 0755 "${TMP_DIR}/trivy" "${INSTALL_DIR}/trivy"
}

install_syft() {
  if command -v syft >/dev/null 2>&1; then
    echo "[ok] syft already installed"
    return
  fi
  local asset="syft_${SYFT_VERSION}_linux_amd64.tar.gz"
  local sums="syft_${SYFT_VERSION}_checksums.txt"
  local base="https://github.com/anchore/syft/releases/download/v${SYFT_VERSION}"

  echo "[install] syft v${SYFT_VERSION} -> ${INSTALL_DIR}/syft"
  curl -fsSL "${base}/${asset}" -o "${TMP_DIR}/${asset}"
  curl -fsSL "${base}/${sums}" -o "${TMP_DIR}/${sums}"
  verify_sha256_from_manifest "${TMP_DIR}/${sums}" "${asset}"
  tar -xzf "${TMP_DIR}/${asset}" -C "${TMP_DIR}" syft
  install -m 0755 "${TMP_DIR}/syft" "${INSTALL_DIR}/syft"
}

install_cosign() {
  if command -v cosign >/dev/null 2>&1; then
    echo "[ok] cosign already installed"
    return
  fi
  local asset="cosign-linux-amd64"
  local sums="cosign_checksums.txt"
  local base="https://github.com/sigstore/cosign/releases/download/${COSIGN_VERSION}"

  echo "[install] cosign ${COSIGN_VERSION} -> ${INSTALL_DIR}/cosign"
  curl -fsSL "${base}/${asset}" -o "${TMP_DIR}/${asset}"
  curl -fsSL "${base}/${sums}" -o "${TMP_DIR}/${sums}"
  verify_sha256_from_manifest "${TMP_DIR}/${sums}" "${asset}"
  install -m 0755 "${TMP_DIR}/${asset}" "${INSTALL_DIR}/cosign"
}

install_kyverno() {
  if command -v kyverno >/dev/null 2>&1; then
    echo "[ok] kyverno already installed"
    return
  fi
  local asset="kyverno-cli_${KYVERNO_VERSION}_linux_x86_64.tar.gz"
  local sums="kyverno-checksums.txt"
  local base="https://github.com/kyverno/kyverno/releases/download/${KYVERNO_VERSION}"

  echo "[install] kyverno ${KYVERNO_VERSION} -> ${INSTALL_DIR}/kyverno"
  curl -fsSL "${base}/${asset}" -o "${TMP_DIR}/${asset}"
  curl -fsSL "${base}/checksums.txt" -o "${TMP_DIR}/${sums}"
  verify_sha256_from_manifest "${TMP_DIR}/${sums}" "${asset}"
  tar -xzf "${TMP_DIR}/${asset}" -C "${TMP_DIR}" kyverno
  install -m 0755 "${TMP_DIR}/kyverno" "${INSTALL_DIR}/kyverno"
}

install_kubectl() {
  if command -v kubectl >/dev/null 2>&1; then
    echo "[ok] kubectl already installed"
    return
  fi
  local base="https://dl.k8s.io/release/${KUBECTL_VERSION}/bin/linux/amd64"

  echo "[install] kubectl ${KUBECTL_VERSION} -> ${INSTALL_DIR}/kubectl"
  curl -fsSL "${base}/kubectl" -o "${TMP_DIR}/kubectl"
  curl -fsSL "${base}/kubectl.sha256" -o "${TMP_DIR}/kubectl.sha256"
  local expected_hash
  expected_hash="$(tr -d '[:space:]' < "${TMP_DIR}/kubectl.sha256")"
  verify_sha256_literal "${expected_hash}" "${TMP_DIR}/kubectl"
  install -m 0755 "${TMP_DIR}/kubectl" "${INSTALL_DIR}/kubectl"
}

install_helm() {
  if command -v helm >/dev/null 2>&1; then
    echo "[ok] helm already installed"
    return
  fi
  local asset="helm-${HELM_VERSION}-linux-amd64.tar.gz"
  local base="https://get.helm.sh"

  echo "[install] helm ${HELM_VERSION} -> ${INSTALL_DIR}/helm"
  curl -fsSL "${base}/${asset}" -o "${TMP_DIR}/${asset}"
  curl -fsSL "${base}/${asset}.sha256sum" -o "${TMP_DIR}/${asset}.sha256sum"
  verify_sha256_from_manifest "${TMP_DIR}/${asset}.sha256sum" "${asset}"
  tar -xzf "${TMP_DIR}/${asset}" -C "${TMP_DIR}" linux-amd64/helm
  install -m 0755 "${TMP_DIR}/linux-amd64/helm" "${INSTALL_DIR}/helm"
}

install_terraform() {
  if command -v terraform >/dev/null 2>&1; then
    echo "[ok] terraform already installed"
    return
  fi
  local asset="terraform_${TERRAFORM_VERSION}_linux_amd64.zip"
  local sums="terraform_${TERRAFORM_VERSION}_SHA256SUMS"
  local base="https://releases.hashicorp.com/terraform/${TERRAFORM_VERSION}"

  echo "[install] terraform v${TERRAFORM_VERSION} -> ${INSTALL_DIR}/terraform"
  curl -fsSL "${base}/${asset}" -o "${TMP_DIR}/${asset}"
  curl -fsSL "${base}/${sums}" -o "${TMP_DIR}/${sums}"
  verify_sha256_from_manifest "${TMP_DIR}/${sums}" "${asset}"
  unzip -oq "${TMP_DIR}/${asset}" -d "${TMP_DIR}"
  install -m 0755 "${TMP_DIR}/terraform" "${INSTALL_DIR}/terraform"
}

check_aws_cli() {
  if command -v aws >/dev/null 2>&1; then
    echo "[ok] aws CLI already installed"
  else
    echo "[warn] aws CLI not found in PATH. Install AWS CLI v2 manually if EKS provisioning is needed."
  fi
}

install_actionlint
install_zizmor
install_trivy
install_syft
install_cosign
install_kyverno
install_kubectl
install_helm
install_terraform
check_aws_cli

echo ""
echo "=== Tool Versions ==="
printf "actionlint : %s\n" "$(actionlint -version 2>/dev/null | head -n1 || echo 'missing')"
printf "zizmor     : %s\n" "$(zizmor --version 2>/dev/null | head -n1 || echo 'missing')"
printf "trivy      : %s\n" "$(trivy --version 2>/dev/null | head -n1 || echo 'missing')"
printf "syft       : %s\n" "$(syft --version 2>/dev/null | head -n1 || echo 'missing')"
printf "cosign     : %s\n" "$(cosign version 2>/dev/null | grep -E 'GitVersion|cosign' | head -n1 || echo 'missing')"
printf "kyverno    : %s\n" "$(kyverno version 2>/dev/null | head -n1 || echo 'missing')"
printf "kubectl    : %s\n" "$(kubectl version --client --short 2>/dev/null || kubectl version --client 2>/dev/null | head -n1 || echo 'missing')"
printf "helm       : %s\n" "$(helm version --short 2>/dev/null || echo 'missing')"
printf "terraform  : %s\n" "$(terraform version 2>/dev/null | head -n1 || echo 'missing')"
printf "aws        : %s\n" "$(aws --version 2>/dev/null || echo 'missing')"

if [[ ":${PATH}:" != *":${INSTALL_DIR}:"* ]]; then
  echo ""
  echo "Note: Add ${INSTALL_DIR} to your PATH (e.g., export PATH=\"\$HOME/.local/bin:\$PATH\")."
fi
