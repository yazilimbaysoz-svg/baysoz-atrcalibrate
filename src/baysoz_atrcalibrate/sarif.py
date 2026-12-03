"""Deterministic SARIF output for CI gates."""

from __future__ import annotations

import json

from .models import CalibrationReport, Rule

_SARIF_SCHEMA = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json"
)


def to_sarif(report: CalibrationReport, rules: tuple[Rule, ...]) -> str:
    """Render a calibration report as SARIF 2.1.0."""
    rule_index = {r.rule_id: i for i, r in enumerate(rules)}
    sarif_rules = [
        {
            "id": r.rule_id,
            "name": r.rule_id.replace(".", "_"),
            "shortDescription": {"text": r.title},
            "fullDescription": {"text": r.description},
            "defaultConfiguration": {"level": _level(r.severity)},
            "properties": {
                "category": r.category,
                "severity": str(r.severity),
                "fingerprint": r.stable_fingerprint,
            },
        }
        for r in rules
    ]
    results = []
    for metric in report.metrics:
        if metric.false_positives > report.config.max_benign_false_positives:
            results.append(
                _result(
                    metric.rule_id,
                    rule_index.get(metric.rule_id, 0),
                    "error",
                    f"{metric.rule_id} produced {metric.false_positives} benign false positives",
                )
            )
        if metric.mutation_evasions > report.config.max_mutation_evasions:
            results.append(
                _result(
                    metric.rule_id,
                    rule_index.get(metric.rule_id, 0),
                    "error",
                    f"{metric.rule_id} allowed {metric.mutation_evasions} "
                    "adversarial mutation evasions",
                )
            )
        if metric.false_negatives > 0 and metric.recall < report.config.min_recall:
            results.append(
                _result(
                    metric.rule_id,
                    rule_index.get(metric.rule_id, 0),
                    "warning",
                    f"{metric.rule_id} missed {metric.false_negatives} expected detections",
                )
            )
    payload = {
        "$schema": _SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "baysoz-atrcalibrate",
                        "informationUri": "https://github.com/yazilimbaysoz-svg/baysoz-atrcalibrate",
                        "version": "1.0.0",
                        "organization": "Baysöz Labs <baysozlabs@proton.me>",
                        "rules": sarif_rules,
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "properties": {
                            "generated_by": report.generated_by,
                            "verdict": str(report.verdict),
                            "ruleset_digest": report.ruleset_digest,
                            "corpus_digest": report.corpus_digest,
                        },
                    }
                ],
                "results": results,
            }
        ],
    }
    return json.dumps(payload, ensure_ascii=False, indent=2) + "\n"


def _level(severity: object) -> str:
    name = str(severity).lower()
    if name in {"critical", "high"}:
        return "error"
    if name == "medium":
        return "warning"
    return "note"


def _result(rule_id: str, index: int, level: str, message: str) -> dict[str, object]:
    return {
        "ruleId": rule_id,
        "ruleIndex": index,
        "level": level,
        "message": {"text": message},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": "corpus/calibration-corpus.json"},
                    "region": {"startLine": 1},
                }
            }
        ],
    }
