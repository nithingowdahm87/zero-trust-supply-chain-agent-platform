.PHONY: tools lint-ci lint-k8s lint-tf test-policies verify-all

tools:
	./scripts/install-tools.sh

lint-ci:
	@echo "[placeholder] Run actionlint and zizmor on .github/workflows/"

lint-k8s:
	@echo "[placeholder] Run trivy config and schema validation on platform/"

lint-tf:
	@echo "[placeholder] Run terraform fmt -check, terraform validate, and trivy config on infra/terraform/"

test-policies:
	@echo "[placeholder] Run kyverno test on platform/kyverno/"

verify-all: lint-ci lint-k8s lint-tf test-policies
	@echo "[placeholder] All verification checks completed."
