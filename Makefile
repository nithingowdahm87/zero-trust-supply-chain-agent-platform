.PHONY: tools lint-ci lint-k8s test-policies verify-supply-chain verify-sandbox verify-runtime verify-all

SHELL := /usr/bin/env bash
.SHELLFLAGS := -euo pipefail -c

tools:
	./scripts/install-tools.sh

lint-ci:
	actionlint
	zizmor --persona=pedantic .github/workflows
	for d in app .github; do trivy config --exit-code 1 --severity HIGH,CRITICAL "$$d"; done
	python3 -c 'import pathlib, re, sys; pat = re.compile(r"slsa-framework/slsa-github-generator|:latest\b"); allow = {"platform/kyverno/policies/require-digest-and-registry.yaml": ("Rejects :latest tags, non-digest image references, and any image outside", "variables.allImages.all(img, !img.matches(\":latest($$|@)\"))", "must not use the mutable :latest tag"), ".github/workflows/ci-security.yml": ("hits=\"$$(grep -rnE --exclude-dir=tests", "| grep -vE")}; bad = [f"{p}:{i}: {line}" for root in (".github/workflows", "app", "platform/kyverno/policies") for p in sorted(pathlib.Path(root).rglob("*")) if p.is_file() for i, line in enumerate(p.read_text().splitlines(), 1) if pat.search(line) and not any(t in line for t in allow.get(p.as_posix(), ()))]; print("\n".join(bad)) if bad else None; sys.exit(1 if bad else 0)'
	@echo "[lint-ci] PASS"

lint-k8s:
	for d in platform/kyverno platform/agent-sandbox platform/cilium platform/local-kind; do trivy config --exit-code 1 --severity HIGH,CRITICAL "$$d"; done
	for d in platform/agent-sandbox platform/cilium platform/tetragon platform/falco platform/spire platform/spire/fallback-csi-overlay; do \
		f="$$(mktemp --suffix=.yaml)"; \
		trap 'rm -f "$$f"' EXIT; \
		kubectl kustomize "$$d" > "$$f"; \
		trivy config --exit-code 1 --severity HIGH,CRITICAL "$$f"; \
		rm -f "$$f"; \
		trap - EXIT; \
	done
	! grep -rnE --exclude='*.md' ':latest\b|PRIVATE KEY|aws_access_key_id|aws_iam_access_key|hostPath|privileged: true|allowPrivilegeEscalation: true|slsa-framework/slsa-github-generator' platform/agent-sandbox platform/cilium platform/tetragon platform/falco platform/spire platform/local-kind
	! grep -rnE -A2 '^(driver|engine):' platform/falco/values.yaml | grep -E 'kind:\s*gvisor'
	@echo "[lint-k8s] PASS"

test-policies:
	kyverno test platform/kyverno
	@echo "[test-policies] PASS"

verify-supply-chain:
	./scripts/verify-supply-chain.sh

verify-sandbox:
	./scripts/verify-sandbox.sh

verify-runtime:
	./scripts/verify-runtime.sh

verify-all: lint-ci lint-k8s test-policies
	@echo "[verify-all] All offline verification gates PASSED."
