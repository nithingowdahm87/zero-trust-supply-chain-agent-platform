---
trigger: glob
globs: "infra/**/*.tf, infra/**/*.tfvars"
---

# Terraform Infrastructure Guardrails

Apply these mandatory controls to all Terraform configurations under `infra/`:

- **Version Pinning**: Pin `required_version`, every `required_providers` entry, and every remote module `version` constraint explicitly (no unpinned or floating `main` module refs).
- **Zero Static Credentials**: NEVER hardcode or provision static AWS IAM access keys (`aws_iam_access_key`). Use GitHub Actions OIDC for CI/CD and EKS Pod Identity (`aws_eks_pod_identity_association`) or IRSA for cluster workloads.
- **Least-Privilege IAM**: Scope all IAM policies to explicit actions and resource ARNs; forbid `"Action": "*"` or `"Resource": "*"` except where AWS service APIs strictly require resource-level `*` (documented inline).
- **Private Cluster & Data Controls**: Configure EKS with private endpoint access enabled, encrypted EBS/secrets (KMS), IMDSv2 enforced (`http_tokens = "required"`), and restricted security group egress.
- **Validation Gate**: Every change must pass `terraform fmt -check`, `terraform validate`, and `trivy config` with zero HIGH/CRITICAL misconfigurations.
