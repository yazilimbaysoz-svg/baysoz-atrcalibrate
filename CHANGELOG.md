# Changelog — Baysöz Labs <baysozlabs@proton.me>

All notable changes to `baysoz-atrcalibrate` are documented here.

## 1.0.0 — 2026-12-03

### Added

- Initial offline ATR/Sigma rule calibration oracle with strict JSON schema validation.
- Normalized deterministic matcher with bounded regex and exclusion conditions.
- Five deterministic adversarial mutation techniques: zero-width, case-fold, whitespace, NFKC and homoglyph.
- Per-rule confusion matrices, precision, recall, F1, benign FPR and mutation-evasion accounting.
- Stable ruleset and corpus digests for reproducible CI evidence.
- SARIF 2.1.0 gate output with text report and JSON metrics.
- CLI commands: `info`, `check`, `calibrate`, `gate`, `forge`.
- Eight-rule ATR pack and 28-case labelled adversarial corpus.
- GitHub Actions CI with pytest, ruff and semgrep gates.
- Full documentation and MIT license attributed to Baysöz Labs <baysozlabs@proton.me>.

Released by **Baysöz Labs <baysozlabs@proton.me>**.
