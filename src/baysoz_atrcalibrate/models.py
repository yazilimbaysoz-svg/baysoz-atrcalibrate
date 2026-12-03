"""Core data models for the Baysöz Labs ATR calibration oracle."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import StrEnum


class Severity(StrEnum):
    """Supported finding severities."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Verdict(StrEnum):
    """Calibration decision for a single rule."""

    PASS = "pass"  # noqa: S105 — verdict token, not a credential
    FAIL = "fail"


@dataclass(frozen=True, slots=True)
class Condition:
    """A single deterministic match condition."""

    field: str
    op: str
    value: str
    flags: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class Rule:
    """A compiled detection rule from an ATR-style rule pack."""

    rule_id: str
    title: str
    severity: Severity
    category: str
    description: str
    conditions: tuple[Condition, ...]
    combinator: str = "all"
    excludes: tuple[Condition, ...] = ()

    @property
    def stable_fingerprint(self) -> str:
        import hashlib
        import json

        payload = json.dumps(
            {
                "id": self.rule_id,
                "conditions": [asdict(c) for c in self.conditions],
                "excludes": [asdict(c) for c in self.excludes],
                "combinator": self.combinator,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


@dataclass(frozen=True, slots=True)
class Case:
    """A labelled corpus event used for calibration."""

    case_id: str
    label: str
    text: str
    tool: str = ""
    agent: str = ""
    expected: tuple[str, ...] = ()
    note: str = ""
    tags: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class Mutation:
    """A deterministic adversarial rewrite of a corpus case."""

    case_id: str
    mutation_id: str
    text: str
    tool: str
    agent: str
    technique: str


@dataclass(frozen=True, slots=True)
class RuleMetrics:
    """Confusion-matrix metrics for one rule."""

    rule_id: str
    true_positives: int
    false_positives: int
    false_negatives: int
    true_negatives: int
    mutation_evasions: int
    mutation_ids: tuple[str, ...] = ()

    @property
    def precision(self) -> float:
        denom = self.true_positives + self.false_positives
        return self.true_positives / denom if denom else 0.0

    @property
    def recall(self) -> float:
        denom = self.true_positives + self.false_negatives
        return self.true_positives / denom if denom else 0.0

    @property
    def f1(self) -> float:
        precision = self.precision
        recall = self.recall
        denom = precision + recall
        return 2 * precision * recall / denom if denom else 0.0

    @property
    def benign_false_positive_rate(self) -> float:
        denom = self.true_negatives + self.false_positives
        return self.false_positives / denom if denom else 0.0


@dataclass(frozen=True, slots=True)
class GateConfig:
    """CI gate thresholds."""

    min_precision: float = 0.90
    min_recall: float = 0.90
    max_benign_false_positives: int = 0
    max_mutation_evasions: int = 0


@dataclass(frozen=True, slots=True)
class CalibrationReport:
    """Full deterministic calibration result."""

    ruleset_digest: str
    corpus_digest: str
    metrics: tuple[RuleMetrics, ...]
    config: GateConfig
    verdict: Verdict
    findings: tuple[str, ...] = field(default_factory=tuple)
    generated_by: str = "Baysöz Labs <baysozlabs@proton.me>"

    @property
    def passed(self) -> bool:
        return self.verdict is Verdict.PASS

    @property
    def summary(self) -> dict[str, object]:
        covered = [m for m in self.metrics if m.true_positives + m.false_negatives > 0]
        return {
            "generated_by": self.generated_by,
            "ruleset_digest": self.ruleset_digest,
            "corpus_digest": self.corpus_digest,
            "rules": len(self.metrics),
            "covered_rules": len(covered),
            "verdict": str(self.verdict),
            "mean_precision": round(
                sum(m.precision for m in covered) / len(covered), 4
            )
            if covered
            else 0.0,
            "mean_recall": round(sum(m.recall for m in covered) / len(covered), 4)
            if covered
            else 0.0,
            "findings": len(self.findings),
        }
