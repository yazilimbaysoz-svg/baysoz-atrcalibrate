# Security Policy — Baysöz Labs <baysozlabs@proton.me>

## Scope

`baysoz-atrcalibrate` is an offline detection-rule calibration tool. It does not execute corpus content, contact the network, spawn processes, or load models. All rule and corpus files are treated as untrusted data and parsed with `json` plus explicit schema validation.

## Threat model

- **Untrusted rule packs** — mitigated by allow-listed fields, operators, combinators and severities; duplicate IDs rejected; regex patterns length-bounded and screened for nested quantifiers.
- **Untrusted corpus text** — capped at 32,768 characters per field before matching; never eval'd, shelled out, or rendered as code.
- **Evasion rewrites** — zero-width characters, case folding, whitespace substitution, NFKC and homoglyphs are handled by deterministic normalization and measured as explicit gate metrics.
- **Supply chain** — zero runtime dependencies; CI pins actions by major version and runs pytest, ruff and semgrep.

## Supported versions

| Version | Supported |
| --- | --- |
| 1.0.x | Yes |

## Reporting vulnerabilities

Email **baysozlabs@proton.me** with a description, reproduction steps and impact. Please do not open public issues for undisclosed vulnerabilities. We aim to acknowledge within 72 hours.

## Safe-use statement

This project is for authorized detection engineering, purple-team validation and red-team rule quality assurance. Users are responsible for operating it within their own authorization boundaries.

Maintained by **Baysöz Labs <baysozlabs@proton.me>**.
