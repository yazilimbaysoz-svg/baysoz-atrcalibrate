# Architecture — Baysöz Labs <baysozlabs@proton.me>

## System shape

`baysoz-atrcalibrate` is a single-process, deterministic offline pipeline:

```
JSON rule pack --load_rules--> Rule[] --stable_fingerprint--> ruleset_digest
JSON corpus    --load_corpus--> Case[] --sha256--> corpus_digest
Case[] --> forge.py --> Mutation[] --> mutation_to_case() --> augmented Case[]
Rule[] x Case[] --> engine.evaluate() --> Match[]
Match[] + expected labels --> calibrate.py --> RuleMetrics[]
RuleMetrics[] + GateConfig --> Verdict + findings
Rule[] + CalibrationReport --> sarif.py --> SARIF 2.1.0
```

## Modules

| Module | Responsibility |
| --- | --- |
| `models.py` | Frozen dataclasses for rules, cases, mutations, metrics, gate config and reports. SHA-256 rule fingerprints. |
| `loader.py` | Strict schema validation of rule packs and corpora; duplicate-id rejection; allowed field/op/severity enumeration. |
| `engine.py` | NFKC normalization, zero-width stripping, whitespace folding, case folding, bounded regex, `all`/`any` combinators and exclusion checks. |
| `forge.py` | Five deterministic rewrites: zero-width, case-fold, whitespace, NFKC, homoglyph. Portable JSON mutation export. |
| `calibrate.py` | Per-rule TP/FP/FN/TN, precision, recall, F1, benign FPR, mutation-evasion accounting and gate verdict. |
| `sarif.py` | SARIF 2.1.0 driver metadata, rule descriptors, result records and invocation properties. |
| `cli.py` | `info`, `check`, `calibrate`, `gate`, `forge` commands; exit codes 0/1/2. |

## Determinism and safety invariants

- No network calls, subprocesses, file watchers, databases, LLMs or ML runtimes.
- All inputs are JSON files validated before use; no `eval`, `exec`, dynamic imports or pickle.
- Regex patterns are length-bounded (512 chars) and rejected when nested quantifiers match the catastrophic-pattern heuristic.
- Fields are capped at 32,768 characters before matching; case comparisons are normalized.
- Every output embeds `generated_by: Baysöz Labs <baysozlabs@proton.me>`.
- Stable digests make CI results reproducible and make rule/corpus drift visible.

## Gate semantics

A rule fails the gate when any of the following holds:

- precision < `--min-precision` (default 0.90);
- recall < `--min-recall` (default 0.90);
- benign false positives > `--max-benign-false-positives` (default 0);
- adversarial mutation evasions > `--max-mutation-evasions` (default 0).

`gate` returns 1 on failure and always writes the SARIF report, so CI can archive evidence even for failing runs.

Designed and maintained by **Baysöz Labs <baysozlabs@proton.me>**.
