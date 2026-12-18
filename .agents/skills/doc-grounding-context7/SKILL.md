---
name: doc-grounding-context7
description: >-
  Guides the agent to verify upstream CRD schemas, API versions, CEL syntax, and
  GitHub Attestations syntax via the context7 MCP server before authoring platform
  manifests or CI workflows. Do not use for general local file searches or static
  repository linting.
---

# Upstream Documentation Grounding via Context7

Use this skill whenever writing or modifying Kyverno CEL `ImageValidatingPolicy`, Cilium `CiliumNetworkPolicy`, Tetragon `TracingPolicy`, gVisor `RuntimeClass`, `kubernetes-sigs/agent-sandbox` CRDs, SPIRE/K8s `PodCertificateRequest`, or GitHub Artifact Attestation workflows.

## Mandatory Protocol

1. **Resolve the Upstream Library ID**:
   - Call the `context7` MCP tool `resolve-library-id` with the official project or product name (e.g., `kyverno`, `cilium`, `tetragon`, `agent-sandbox`, `actions/attest-build-provenance`, `kubernetes`).
   - Select the most authoritative, current library ID returned (preferring official docs or high-reputation sources).
2. **Query Current Syntax and Schemas**:
   - Call the `context7` MCP tool `query-docs` using the resolved `libraryId` and a targeted query covering exact `apiVersion`, `kind`, `spec` fields, CEL expressions, or action inputs.
   - If the first query lacks required field-level detail, refine the query (up to 3 lookups per target component).
3. **Fallback & Cross-Check**:
   - If `context7` does not index a nascent upstream spec (e.g., `kubernetes-sigs/agent-sandbox` or Kubernetes v1.35 `PodCertificateRequest`), verify against official upstream release docs via `search_web` or `gh` CLI before writing manifests.
4. **Record Grounding**:
   - Never guess CRD `apiVersion` strings or action input names from memory. Cite the verified API version or action version in a brief comment or commit note.
