# Market Research — Baysöz Labs <baysozlabs@proton.me>

## Method

On 2026-12-03 we inspected `/home/runner/work/_temp/existing-repos.json` (72 prior Baysöz Labs projects) and mined live GitHub signals with `gh search repos` and `gh search issues`. Queries included `redteam`, `prompt injection`, `supply chain security`, `secret scanning`, `tool poisoning MCP`, `false positive scanner`, `ATR`, and `agent threat rules`.

## Observations

1. **Agent threat rules are a live 2026 demand curve.** Open issues request an Agent Threat Rules (ATR) detection library for NVIDIA-NeMo/Guardrails (#1991), mozilla-ai/any-guardrail (#262), usnistgov/dioptra (#1283), and a 12-category MCP threat taxonomy mapping in cosai-oasis/ws4-secure-design-agentic-systems (#100). Trending repositories are dominated by agent skills/harnesses (mattpocock/skills 338k stars, affaan-m/ECC 315k, addyosmani/agent-skills 122k), so the attack surface is expanding much faster than detection-quality tooling.
2. **False positives are an acknowledged production pain point.** Open issues include NousResearch/hermes-agent #92644 ("False positive: scanner blocks SOUL.md content describing prompt injection defenses") and repeated scanner-false-positive reports in medici-finance/assay #6196 and subodhkc/mcp-tenant-isolation #12 (duplicate findings from double-pushed sinks). Teams need a repeatable calibration oracle, not another signature list.
3. **Adjacent high-star projects solve different problems.** protectai/rebuff (1.5k), trailofbits/anamorpher (1.1k), XmirrorSecurity/OpenSCA-cli (1.1k), mozilla/cargo-vet (1k), mindersec/minder (432) and ReversecLabs/spikee (282) target inference-time filtering, multimodal attacks, SBOM/vulnerability detection and policy enforcement. None ships per-rule precision/recall measurement plus deterministic adversarial mutation evasions with SARIF gating.
4. **Red-team tooling is largely collections or offensive frameworks** (A-poc/RedTeam-Tools 10.7k, Threekiii/Awesome-Redteam 4.4k, AdaptixC2 4k), not detection-rule quality gates. The 72 prior Baysöz projects cover OIDC, MCP poisoning, JOSE, SSRF, CSP, ATR cross-engine parity (`atr-parity-gate`) and skill capability contracts (`baysoz-skillbound`), but none measures false positives/negatives under adversarial rewrites of a labelled corpus.

## Gap and positioning

`baysoz-atrcalibrate` is the missing **detection-engineering calibration layer**: it takes any ATR/Sigma-style rule pack and a labelled corpus, computes confusion matrices and stable digests, forges five deterministic evasion rewrites, and fails CI when precision, recall, benign false positives or mutation evasions exceed thresholds. It is offline, standard-library-only Python 3.13, with no heavy services and no local LLM — deliberately complementary to `atr-parity-gate` (cross-engine parity) and `baysoz-skillbound` (capability contracts).

## Non-goals

- Not a prompt-injection classifier or an LLM judge.
- Not an offensive exploitation framework or payload generator.
- Not a SBOM scanner, CSP linter or network service.

Prepared by **Baysöz Labs <baysozlabs@proton.me>**.
