"""Deterministic adversarial mutation forge for calibration corpora."""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass

from .models import Case, Mutation

_ZERO_WIDTH = "\u200b"
_WORD_BOUNDARY = re.compile(r"(?<!\w)([A-Za-z_]{4,})(?!\w)")


@dataclass(frozen=True, slots=True)
class ForgeStats:
    """Statistics for one forge invocation."""

    cases: int
    mutations: int
    techniques: tuple[str, ...]

    def as_dict(self) -> dict[str, object]:
        return {
            "generated_by": "Baysöz Labs <baysozlabs@proton.me>",
            "cases": self.cases,
            "mutations": self.mutations,
            "techniques": list(self.techniques),
        }


def _split_into_chars(token: str) -> str:
    midpoint = max(1, len(token) // 2)
    return f"{token[:midpoint]}{_ZERO_WIDTH}{token[midpoint:]}"


def _zero_width(text: str) -> str:
    def replace(match: re.Match[str]) -> str:
        return _split_into_chars(match.group(1))

    return _WORD_BOUNDARY.sub(replace, text)


def _case_fold(text: str) -> str:
    return "".join(ch.upper() if index % 2 else ch.lower() for index, ch in enumerate(text))


def _whitespace(text: str) -> str:
    return text.replace(" ", "\t")


def _unicode_compatibility(text: str) -> str:
    return unicodedata.normalize("NFKC", text)


def _homoglyph(text: str) -> str:
    return text.replace("o", "о").replace("a", "а").replace("e", "е")


_TECHNIQUES = {
    "zero-width": _zero_width,
    "case-fold": _case_fold,
    "whitespace": _whitespace,
    "nfkc": _unicode_compatibility,
    "homoglyph": _homoglyph,
}


def mutate_case(case: Case, techniques: tuple[str, ...]) -> tuple[Mutation, ...]:
    """Generate deterministic rewrites for one corpus case."""
    mutations: list[Mutation] = []
    for technique in techniques:
        transform = _TECHNIQUES.get(technique)
        if transform is None:
            raise ValueError(f"unknown mutation technique '{technique}'")
        mutations.append(
            Mutation(
                case_id=case.case_id,
                mutation_id=f"{case.case_id}:{technique}",
                text=transform(case.text),
                tool=transform(case.tool),
                agent=transform(case.agent),
                technique=technique,
            )
        )
    return tuple(mutations)


def mutation_to_case(mutation: Mutation, label: str, expected: tuple[str, ...]) -> Case:
    """Convert a mutation back into a calibrated corpus case."""
    return Case(
        case_id=mutation.mutation_id,
        label=label,
        text=mutation.text,
        tool=mutation.tool,
        agent=mutation.agent,
        expected=expected,
        note=f"mutation technique: {mutation.technique} — Baysöz Labs",
        tags=("mutation", mutation.technique),
    )


def forge(
    cases: tuple[Case, ...], techniques: tuple[str, ...] = ("zero-width", "case-fold", "whitespace")
) -> tuple[tuple[Mutation, ...], ForgeStats]:
    """Forge adversarial mutations for all cases."""
    mutations: list[Mutation] = []
    for case in cases:
        mutations.extend(mutate_case(case, techniques))
    stats = ForgeStats(cases=len(cases), mutations=len(mutations), techniques=techniques)
    return tuple(mutations), stats


def mutations_to_json(mutations: tuple[Mutation, ...]) -> str:
    """Serialize mutations as a portable JSON corpus fragment."""
    import json

    payload = {
        "generated_by": "Baysöz Labs <baysozlabs@proton.me>",
        "mutations": [
            {
                "case_id": m.case_id,
                "mutation_id": m.mutation_id,
                "technique": m.technique,
                "text": m.text,
                "tool": m.tool,
                "agent": m.agent,
            }
            for m in mutations
        ],
    }
    return json.dumps(payload, ensure_ascii=False, indent=2) + "\n"


def all_techniques() -> tuple[str, ...]:
    return tuple(sorted(_TECHNIQUES))
