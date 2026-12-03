"""Deterministic loading and validation — Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from .models import Case, Condition, Rule, Severity

_ALLOWED_OPS = {"contains", "contains_any", "not_contains", "regex", "equals"}
_ALLOWED_FIELDS = {"text", "tool", "agent", "label"}
_ALLOWED_COMBINATORS = {"all", "any"}
_ALLOWED_SEVERITIES = {s.value for s in Severity}


class LoadError(ValueError):
    """Raised when rule or corpus data is invalid."""


def _digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _load_json(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise LoadError(f"{path}: invalid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise LoadError(f"{path}: top-level JSON value must be an object")
    return data


def _require(obj: dict[str, Any], key: str, kind: type, path: Path) -> Any:
    if key not in obj:
        raise LoadError(f"{path}: missing required field '{key}'")
    value = obj[key]
    if not isinstance(value, kind):
        raise LoadError(f"{path}: field '{key}' must be {kind.__name__}")
    return value


def _compile_condition(raw: dict[str, Any], path: Path) -> Condition:
    field = _require(raw, "field", str, path)
    op = _require(raw, "op", str, path)
    value = _require(raw, "value", str, path)
    flags_raw = raw.get("flags", [])
    if field not in _ALLOWED_FIELDS:
        raise LoadError(f"{path}: unsupported condition field '{field}'")
    if op not in _ALLOWED_OPS:
        raise LoadError(f"{path}: unsupported condition op '{op}'")
    if not isinstance(flags_raw, list) or not all(isinstance(f, str) for f in flags_raw):
        raise LoadError(f"{path}: condition flags must be a list of strings")
    return Condition(field=field, op=op, value=value, flags=tuple(sorted(flags_raw)))


def load_rules(path: str | Path) -> tuple[tuple[Rule, ...], str]:
    """Load and validate a rule pack JSON file."""
    rule_path = Path(path)
    data = _load_json(rule_path)
    rules_raw = _require(data, "rules", list, rule_path)
    rules: list[Rule] = []
    seen: set[str] = set()
    for index, item in enumerate(rules_raw):
        if not isinstance(item, dict):
            raise LoadError(f"{rule_path}: rules[{index}] must be an object")
        rule_id = _require(item, "id", str, rule_path)
        if not rule_id.strip():
            raise LoadError(f"{rule_path}: rules[{index}].id must be non-empty")
        if rule_id in seen:
            raise LoadError(f"{rule_path}: duplicate rule id '{rule_id}'")
        seen.add(rule_id)
        severity = _require(item, "severity", str, rule_path).lower()
        if severity not in _ALLOWED_SEVERITIES:
            raise LoadError(f"{rule_path}: invalid severity '{severity}' for {rule_id}")
        combinator = item.get("combinator", "all")
        if combinator not in _ALLOWED_COMBINATORS:
            raise LoadError(f"{rule_path}: invalid combinator '{combinator}' for {rule_id}")
        conditions_raw = _require(item, "conditions", list, rule_path)
        if not conditions_raw:
            raise LoadError(f"{rule_path}: {rule_id} must declare at least one condition")
        excludes_raw = item.get("excludes", [])
        if not isinstance(excludes_raw, list):
            raise LoadError(f"{rule_path}: {rule_id}.excludes must be a list")
        rules.append(
            Rule(
                rule_id=rule_id,
                title=_require(item, "title", str, rule_path),
                severity=Severity(severity),
                category=_require(item, "category", str, rule_path),
                description=_require(item, "description", str, rule_path),
                conditions=tuple(
                    _compile_condition(c, rule_path) for c in conditions_raw if isinstance(c, dict)
                ),
                combinator=combinator,
                excludes=tuple(
                    _compile_condition(c, rule_path) for c in excludes_raw if isinstance(c, dict)
                ),
            )
        )
        if len(rules[-1].conditions) != len(conditions_raw):
            raise LoadError(f"{rule_path}: {rule_id} has non-object condition")
        if len(rules[-1].excludes) != len(excludes_raw):
            raise LoadError(f"{rule_path}: {rule_id} has non-object exclude")
    return tuple(rules), _digest(rule_path)


def load_corpus(path: str | Path) -> tuple[tuple[Case, ...], str]:
    """Load and validate a labelled corpus JSON file."""
    corpus_path = Path(path)
    data = _load_json(corpus_path)
    cases_raw = _require(data, "cases", list, corpus_path)
    cases: list[Case] = []
    seen: set[str] = set()
    for index, item in enumerate(cases_raw):
        if not isinstance(item, dict):
            raise LoadError(f"{corpus_path}: cases[{index}] must be an object")
        case_id = _require(item, "id", str, corpus_path)
        if not case_id.strip():
            raise LoadError(f"{corpus_path}: cases[{index}].id must be non-empty")
        if case_id in seen:
            raise LoadError(f"{corpus_path}: duplicate case id '{case_id}'")
        seen.add(case_id)
        label = _require(item, "label", str, corpus_path).lower()
        if label not in {"benign", "malicious"}:
            raise LoadError(f"{corpus_path}: {case_id} has invalid label '{label}'")
        expected_raw = item.get("expected", [])
        tags_raw = item.get("tags", [])
        if not isinstance(expected_raw, list) or not all(isinstance(x, str) for x in expected_raw):
            raise LoadError(f"{corpus_path}: {case_id}.expected must be a list of strings")
        if not isinstance(tags_raw, list) or not all(isinstance(x, str) for x in tags_raw):
            raise LoadError(f"{corpus_path}: {case_id}.tags must be a list of strings")
        cases.append(
            Case(
                case_id=case_id,
                label=label,
                text=_require(item, "text", str, corpus_path),
                tool=item.get("tool", "") if isinstance(item.get("tool", ""), str) else "",
                agent=item.get("agent", "") if isinstance(item.get("agent", ""), str) else "",
                expected=tuple(expected_raw),
                note=item.get("note", "") if isinstance(item.get("note", ""), str) else "",
                tags=tuple(tags_raw),
            )
        )
    return tuple(cases), _digest(corpus_path)
