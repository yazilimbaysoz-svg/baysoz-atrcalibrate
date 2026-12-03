# baysoz-atrcalibrate

[![CI](https://github.com/yazilimbaysoz-svg/baysoz-atrcalibrate/actions/workflows/ci.yml/badge.svg)](https://github.com/yazilimbaysoz-svg/baysoz-atrcalibrate/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/badge/pypi-baysoz--atrcalibrate-blue)](https://pypi.org/project/baysoz-atrcalibrate/)
[![Python 3.13+](https://img.shields.io/badge/python-3.13%2B-blue)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![SARIF 2.1.0](https://img.shields.io/badge/output-SARIF%202.1.0-orange)](https://sarifweb.azurewebsites.net/)
[![Offline](https://img.shields.io/badge/runtime-offline-darkgreen)](docs/ARCHITECTURE.md)

**Baysöz Labs <baysozlabs@proton.me>** — offline adversarial calibration oracle for AI-agent threat detection rules (ATR/Sigma-style rule packs).

## Why

Agent-security teams ship detection rules (prompt-injection, tool poisoning, memory poisoning, credential exfiltration) but rarely prove that the rules are **precise**, **complete**, and **evasion-resistant** before enabling them in CI. Live ecosystem signals in late 2026 show explicit demand for Agent Threat Rules detection libraries and repeated false-positive incidents in agent scanners. `baysoz-atrcalibrate` closes that gap: it evaluates a labelled adversarial corpus, computes per-rule confusion matrices, forges deterministic evasion mutations, and emits SARIF 2.1.0 for CI enforcement — all offline, with no services and no local LLMs.

## Install

```bash
uv tool install baysoz-atrcalibrate
# or, from source
git clone https://github.com/yazilimbaysoz-svg/baysoz-atrcalibrate.git
cd baysoz-atrcalibrate
uv venv && uv pip install -e .
```

Requires Python 3.13+. Zero runtime dependencies beyond the standard library.

## Architecture

```
rules/atr-rules.json            -> loader.py   -> models.Rule
corpus/atr-calibration-corpus.json -> loader.py -> models.Case
                                        |
                                        v
                              engine.py (NFKC + zero-width
                              stripping + whitespace folding +
                              bounded regex)
                                        |
                         +--------------+--------------+
                         v                             v
                  calibrate.py                    forge.py
              (confusion matrices,              (zero-width, case-fold,
               precision/recall/F1,              whitespace, NFKC,
               evasion accounting)               homoglyph)
                         |                             |
                         +--------------+--------------+
                                        v
                             sarif.py -> SARIF 2.1.0
                                        v
                               cli.py (gate exit code)
```

Detectors are deterministic JSON conditions (`contains`, `contains_any`, `not_contains`, `equals`, bounded `regex`) over normalized fields (`text`, `tool`, `agent`, `label`). See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/MARKET_RESEARCH.md](docs/MARKET_RESEARCH.md).

## Real CLI output

```console
$ baysoz-atrcalibrate --version
baysoz-atrcalibrate 1.0.0 — Baysöz Labs <baysozlabs@proton.me>

$ baysoz-atrcalibrate --help
usage: baysoz-atrcalibrate [-h] [--version]
                           {info,check,calibrate,gate,forge} ...

Offline adversarial false-positive and false-negative calibration oracle for
AI-agent threat detection rules. Developed by Baysöz Labs
<baysozlabs@proton.me>.

positional arguments:
  {info,check,calibrate,gate,forge}
    info                Print attribution and supported mutation techniques
    check               Validate a rule pack and corpus without calibrating
    calibrate           Calibrate rules and print a text report
    gate                CI gate with text and SARIF output
    forge               Forge deterministic adversarial mutations

options:
  -h, --help            show this help message and exit
  --version             show program's version number and exit

Attribution: Baysöz Labs <baysozlabs@proton.me>. No network, no services, no
local LLMs.

$ baysoz-atrcalibrate calibrate --rules rules/atr-rules.json --corpus corpus/atr-calibration-corpus.json
baysoz-atrcalibrate | Baysöz Labs <baysozlabs@proton.me>
verdict: pass
rules: 8 | mean precision: 1.0 | mean recall: 1.0
ruleset digest: 7f4115cdf0d86a43 | corpus digest: c64c2928ecfa2389

$ baysoz-atrcalibrate gate --rules rules/atr-rules.json --corpus corpus/atr-calibration-corpus.json --sarif result.sarif
baysoz-atrcalibrate | Baysöz Labs <baysozlabs@proton.me>
verdict: pass
rules: 8 | mean precision: 1.0 | mean recall: 1.0
ruleset digest: 7f4115cdf0d86a43 | corpus digest: c64c2928ecfa2389
sarif: result.sarif
```

Exit codes: `0` pass, `1` gate failure, `2` invalid input.

## Library usage

```python
from baysoz_atrcalibrate import calibrate, load_corpus, load_rules, report_to_dict

rules, _ = load_rules("rules/atr-rules.json")
cases, _ = load_corpus("corpus/atr-calibration-corpus.json")
report = calibrate(rules, cases)
assert report.passed
print(report_to_dict(report)["summary"])
```

## Quality gates

```bash
uv venv && uv pip install -e . && uv pip install pytest
uv run pytest -q
ruff check --select E,F,W,S,B .
semgrep --config p/default --error .
```

## Docs

- [Market research](docs/MARKET_RESEARCH.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Plan](PLAN.md)
- [Security](SECURITY.md)
- [Changelog](CHANGELOG.md)

MIT licensed by **Baysöz Labs <baysozlabs@proton.me>**.
