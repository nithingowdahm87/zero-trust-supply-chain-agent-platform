---
name: adr-author
description: >-
  Authors senior-level Architecture Decision Records under docs/adr/ using a
  security-first template modeled on ADR-0001: Adopt the agent-sandbox model. Do
  not use for writing runbooks, user guides, or inline code comments.
---

# Architecture Decision Record (ADR) Authoring

Use this skill when documenting significant architectural, security-boundary, or tooling decisions under `docs/adr/`.

## File Naming & Numbering

1. Inspect `docs/adr/` to determine the next zero-padded sequence number (`ADR-0001`, `ADR-0002`, etc.).
2. Name files `docs/adr/ADR-XXXX-kebab-case-title.md` (e.g., `docs/adr/ADR-0001-adopt-agent-sandbox-model.md`).

## Required Sections (Modeled on `ADR-0001: Adopt the agent-sandbox model`)

Every ADR MUST include the following sections in order:

1. **Title & Metadata**: `# ADR-XXXX: <Decision Title>` with Date and Owners.
2. **Status**: `Proposed`, `Accepted`, `Superseded by ADR-XXXX`, or `Deprecated`.
3. **Context**: Technical problem statement, operational constraints, and architectural drivers.
4. **Threat Model**: Specific trust boundaries, attacker capabilities, abuse/escape vectors (e.g., supply chain tampering, kernel/container escape, SSRF/exfiltration, lateral movement), and blast-radius assumptions.
5. **Decision**: Concrete architectural choice, enforced invariants, and key component boundaries.
6. **Alternatives Considered**: At least two realistic alternatives with security, operational, and performance trade-offs explaining why each was rejected.
7. **Consequences**: Positive outcomes, negative trade-offs/operational overhead, and follow-up work required.
8. **Verification Gate**: Objective, repeatable checks (CLI commands, policy tests, or runtime attack simulations) that prove the decision is enforced in code and infrastructure.
