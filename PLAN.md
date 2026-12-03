# Plan — Baysöz Labs <baysozlabs@proton.me>

## Selected project

`baysoz-atrcalibrate` — offline adversarial false-positive and false-negative calibration oracle for AI-agent threat detection rules, with SARIF CI gates.

## Rationale

Live GitHub research showed strong 2026 demand for Agent Threat Rules detection libraries (Guardrails #1991, any-guardrail #262, dioptra #1283, CoSAI taxonomy #100) and repeated scanner false-positive incidents (hermes-agent #92644, assay #6196, mcp-tenant-isolation #12). None of the 72 prior Baysöz repositories measures rule precision/recall under adversarial rewrites with a CI gate.

## Delivery phases

1. **Research** — inspect prior repos; mine live repos/issues with `gh search`; select a non-trivial, non-redundant gap. Complete.
2. **Core engine** — frozen models, strict loaders, normalized matcher, bounded regex, five deterministic mutations, confusion-matrix calibration, SARIF renderer. Complete.
3. **Assets** — 8-rule ATR pack covering indirect prompt injection, exfiltration, tool poisoning, destructive actions, role escalation, sensitive-file access, privilege escalation and memory poisoning; 28-case adversarial corpus (12 benign near-misses, 16 malicious witnesses). Complete.
4. **Docs & CI** — market research, architecture, README with real CLI output, SECURITY, CHANGELOG, MIT LICENSE, GitHub Actions CI. Complete.
5. **Quality gates** — `uv` environment, pytest, ruff, semgrep; iterate to zero findings. In progress at time of authoring.
6. **Tribunal & release** — live CLI execution against adversarial inputs, unanimous pass, public repository creation and factory result publication. Pending at time of authoring.

## Explicit constraints

- Python 3.13+, `uv`, standard library only.
- No services, no local LLMs, no network at runtime.
- No trivial, toy or redundant utilities.
- Every public artifact attributes Baysöz Labs <baysozlabs@proton.me>.

Owner: **Baysöz Labs <baysozlabs@proton.me>**.
