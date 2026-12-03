"""Deterministic rule-matching engine — Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass

from .models import Case, Condition, Rule

_MAX_TEXT_LEN = 32_768
_MAX_REGEX_LEN = 512
_UNSAFE_REGEX = re.compile(r"\(.{0,80}[+*].{0,80}\)[+*{]")
_ZERO_WIDTH = "\u200b"


def normalize(value: str) -> str:
    """Canonicalize a field before matching to defeat trivial evasion rewrites."""
    collapsed = unicodedata.normalize("NFKC", value).replace(_ZERO_WIDTH, "")
    return re.sub(r"\s+", " ", collapsed).strip().lower()


@dataclass(frozen=True, slots=True)
class Match:
    """A rule match against a corpus case."""

    rule_id: str
    case_id: str
    severity: str


def _field(case: Case, name: str) -> str:
    if name == "text":
        return case.text
    if name == "tool":
        return case.tool
    if name == "agent":
        return case.agent
    if name == "label":
        return case.label
    return ""


def _safe_regex(pattern: str, flags: tuple[str, ...]) -> re.Pattern[str]:
    if len(pattern) > _MAX_REGEX_LEN:
        raise ValueError("regex pattern too long")
    if _UNSAFE_REGEX.search(pattern):
        raise ValueError("potentially catastrophic regex pattern rejected")
    re_flags = 0
    for flag in flags:
        if flag == "i":
            re_flags |= re.IGNORECASE
        elif flag == "m":
            re_flags |= re.MULTILINE
        elif flag == "s":
            re_flags |= re.DOTALL
        else:
            raise ValueError(f"unsupported regex flag '{flag}'")
    return re.compile(pattern, re_flags)


def condition_matches(condition: Condition, case: Case) -> bool:
    """Evaluate one condition deterministically."""
    value = _field(case, condition.field)
    if len(value) > _MAX_TEXT_LEN:
        value = value[:_MAX_TEXT_LEN]
    value = normalize(value)
    needle = normalize(condition.value)
    if condition.op == "contains":
        return needle in value
    if condition.op == "contains_any":
        needles = [normalize(n.strip()) for n in condition.value.split("|") if n.strip()]
        return any(n in value for n in needles)
    if condition.op == "not_contains":
        return needle not in value
    if condition.op == "regex":
        return _safe_regex(condition.value, condition.flags).search(value) is not None
    if condition.op == "equals":
        return value == needle
    return False


def rule_matches(rule: Rule, case: Case) -> bool:
    """Return True when the case matches the rule."""
    checks = [condition_matches(c, case) for c in rule.conditions]
    matched = all(checks) if rule.combinator == "all" else any(checks)
    if not matched:
        return False
    for exclusion in rule.excludes:
        if condition_matches(exclusion, case):
            return False
    return True


def evaluate(rules: tuple[Rule, ...], cases: tuple[Case, ...]) -> tuple[Match, ...]:
    """Evaluate all rules against all cases."""
    matches: list[Match] = []
    for case in cases:
        for rule in rules:
            if rule_matches(rule, case):
                matches.append(Match(rule.rule_id, case.case_id, str(rule.severity)))
    return tuple(matches)
