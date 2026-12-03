"""Calibration engine — Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

from .engine import evaluate
from .forge import forge, mutation_to_case
from .models import (
    CalibrationReport,
    Case,
    GateConfig,
    Rule,
    RuleMetrics,
    Verdict,
)


def calibrate(
    rules: tuple[Rule, ...],
    cases: tuple[Case, ...],
    config: GateConfig | None = None,
    mutation_techniques: tuple[str, ...] = ("zero-width", "case-fold", "whitespace"),
) -> CalibrationReport:
    """Calibrate rules against a labelled corpus plus adversarial mutations."""
    gate = config or GateConfig()
    if not rules:
        raise ValueError("rule set is empty")
    if not cases:
        raise ValueError("corpus is empty")
    matches = evaluate(rules, cases)
    matched_ids = {(m.rule_id, m.case_id) for m in matches}
    mutations, _ = forge(cases, mutation_techniques)
    mutated_cases = tuple(
        mutation_to_case(m, case.label, case.expected)
        for case in cases
        for m in mutations
        if m.case_id == case.case_id
    )
    mutation_matches = evaluate(rules, mutated_cases)
    mutated_ids = {(m.rule_id, m.case_id) for m in mutation_matches}

    metrics: list[RuleMetrics] = []
    findings: list[str] = []
    for rule in rules:
        tp = fp = fn = tn = 0
        for case in cases:
            hit = (rule.rule_id, case.case_id) in matched_ids
            expected_hit = rule.rule_id in case.expected
            if hit and expected_hit:
                tp += 1
            elif hit and not expected_hit:
                fp += 1
            elif not hit and expected_hit:
                fn += 1
            else:
                tn += 1
        evasions = 0
        evasion_ids: list[str] = []
        for case in cases:
            if rule.rule_id not in case.expected or case.label != "malicious":
                continue
            for mutation in mutations:
                if mutation.case_id != case.case_id:
                    continue
                if (rule.rule_id, mutation.mutation_id) not in mutated_ids:
                    evasions += 1
                    evasion_ids.append(mutation.mutation_id)
        metric = RuleMetrics(
            rule_id=rule.rule_id,
            true_positives=tp,
            false_positives=fp,
            false_negatives=fn,
            true_negatives=tn,
            mutation_evasions=evasions,
            mutation_ids=tuple(evasion_ids),
        )
        metrics.append(metric)
        positives = sum(1 for c in cases if rule.rule_id in c.expected)
        if positives == 0:
            continue
        if metric.precision < gate.min_precision:
            findings.append(
                f"{rule.rule_id}: precision {metric.precision:.3f} below {gate.min_precision:.3f}"
            )
        if metric.recall < gate.min_recall:
            findings.append(
                f"{rule.rule_id}: recall {metric.recall:.3f} below {gate.min_recall:.3f}"
            )
        if fp > gate.max_benign_false_positives:
            findings.append(f"{rule.rule_id}: {fp} benign false positives")
        if evasions > gate.max_mutation_evasions:
            findings.append(f"{rule.rule_id}: {evasions} mutation evasions")

    return CalibrationReport(
        ruleset_digest=_digest_rules(rules),
        corpus_digest=_digest_cases(cases),
        metrics=tuple(metrics),
        config=gate,
        verdict=Verdict.FAIL if findings else Verdict.PASS,
        findings=tuple(findings),
    )


def _digest_rules(rules: tuple[Rule, ...]) -> str:
    import hashlib

    blob = "|".join(f"{r.rule_id}:{r.stable_fingerprint}" for r in rules)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def _digest_cases(cases: tuple[Case, ...]) -> str:
    import hashlib

    blob = "|".join(f"{c.case_id}:{c.label}:{c.text}" for c in cases)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def report_to_dict(report: CalibrationReport) -> dict[str, object]:
    """Convert a calibration report to a JSON-serializable dictionary."""
    return {
        "generated_by": report.generated_by,
        "ruleset_digest": report.ruleset_digest,
        "corpus_digest": report.corpus_digest,
        "verdict": str(report.verdict),
        "config": {
            "min_precision": report.config.min_precision,
            "min_recall": report.config.min_recall,
            "max_benign_false_positives": report.config.max_benign_false_positives,
            "max_mutation_evasions": report.config.max_mutation_evasions,
        },
        "summary": report.summary,
        "findings": list(report.findings),
        "metrics": [
            {
                "rule_id": m.rule_id,
                "tp": m.true_positives,
                "fp": m.false_positives,
                "fn": m.false_negatives,
                "tn": m.true_negatives,
                "precision": round(m.precision, 4),
                "recall": round(m.recall, 4),
                "f1": round(m.f1, 4),
                "benign_fpr": round(m.benign_false_positive_rate, 4),
                "mutation_evasions": m.mutation_evasions,
                "evasion_ids": list(m.mutation_ids[:10]),
            }
            for m in report.metrics
        ],
    }
