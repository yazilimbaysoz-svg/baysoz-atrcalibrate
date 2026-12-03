"""Command-line interface for Baysöz Labs ATR rule calibration."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .calibrate import calibrate, report_to_dict
from .forge import all_techniques, forge, mutations_to_json
from .loader import LoadError, load_corpus, load_rules
from .models import Case, GateConfig
from .sarif import to_sarif

VERSION = "1.0.0"
ORG = "Baysöz Labs <baysozlabs@proton.me>"
DESCRIPTION = (
    "Offline adversarial false-positive and false-negative calibration oracle for AI-agent "
    f"threat detection rules. Developed by {ORG}."
)


def _base_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="baysoz-atrcalibrate",
        description=DESCRIPTION,
        epilog=f"Attribution: {ORG}. No network, no services, no local LLMs.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"baysoz-atrcalibrate {VERSION} — {ORG}",
    )
    return parser


def _add_io_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--rules", required=True, help="Path to the rule pack JSON file")
    parser.add_argument("--corpus", required=True, help="Path to the labelled corpus JSON file")


def _add_gate_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--min-precision", type=float, default=0.90)
    parser.add_argument("--min-recall", type=float, default=0.90)
    parser.add_argument("--max-benign-false-positives", type=int, default=0)
    parser.add_argument("--max-mutation-evasions", type=int, default=0)
    parser.add_argument(
        "--techniques", nargs="+", default=["zero-width", "case-fold", "whitespace"]
    )


def _gate_config(args: argparse.Namespace) -> GateConfig:
    return GateConfig(
        min_precision=args.min_precision,
        min_recall=args.min_recall,
        max_benign_false_positives=args.max_benign_false_positives,
        max_mutation_evasions=args.max_mutation_evasions,
    )


def _validate_config(config: GateConfig, techniques: list[str]) -> None:
    valid = set(all_techniques())
    unknown = [t for t in techniques if t not in valid]
    if unknown:
        raise ValueError(f"unknown mutation techniques: {', '.join(unknown)}")
    for name, value in (
        ("min_precision", config.min_precision),
        ("min_recall", config.min_recall),
    ):
        if not 0.0 <= value <= 1.0:
            raise ValueError(f"{name} must be between 0 and 1")


def _print_report(report: object) -> None:
    summary = report.summary  # type: ignore[attr-defined]
    findings = report.findings  # type: ignore[attr-defined]
    print(f"baysoz-atrcalibrate | {ORG}")
    print(f"verdict: {summary['verdict']}")
    print(
        f"rules: {summary['rules']} | mean precision: {summary['mean_precision']} "
        f"| mean recall: {summary['mean_recall']}"
    )
    print(
        f"ruleset digest: {summary['ruleset_digest'][:16]} "
        f"| corpus digest: {summary['corpus_digest'][:16]}"
    )
    for finding in findings:
        print(f"  - {finding}")


def build_parser() -> argparse.ArgumentParser:
    """Build the full CLI parser."""
    parser = _base_parser()
    sub = parser.add_subparsers(dest="command", required=True)

    info = sub.add_parser("info", help="Print attribution and supported mutation techniques")
    info.add_argument("--json", action="store_true")

    check = sub.add_parser("check", help="Validate a rule pack and corpus without calibrating")
    _add_io_args(check)

    calibrate_cmd = sub.add_parser("calibrate", help="Calibrate rules and print a text report")
    _add_io_args(calibrate_cmd)
    _add_gate_args(calibrate_cmd)
    calibrate_cmd.add_argument("--json", action="store_true")

    gate = sub.add_parser("gate", help="CI gate with text and SARIF output")
    _add_io_args(gate)
    _add_gate_args(gate)
    gate.add_argument("--sarif", required=True, help="Path for the SARIF report")
    gate.add_argument("--json", dest="json_path", help="Optional JSON report path")

    forge_cmd = sub.add_parser("forge", help="Forge deterministic adversarial mutations")
    forge_cmd.add_argument("--corpus", required=True)
    forge_cmd.add_argument("--output", required=True)
    forge_cmd.add_argument(
        "--techniques", nargs="+", default=["zero-width", "case-fold", "whitespace"]
    )

    return parser


def run(argv: list[str] | None = None) -> int:
    """Execute CLI commands and return a process exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "info":
            if args.json:
                print(
                    json.dumps(
                        {
                            "generated_by": ORG,
                            "version": VERSION,
                            "techniques": list(all_techniques()),
                        },
                        ensure_ascii=False,
                        indent=2,
                    )
                )
            else:
                print(f"baysoz-atrcalibrate {VERSION} — {ORG}")
                print("techniques: " + ", ".join(all_techniques()))
            return 0

        if args.command == "forge":
            cases, _ = load_corpus(args.corpus)
            techniques = tuple(args.techniques)
            mutations, stats = forge(cases, techniques)
            Path(args.output).write_text(mutations_to_json(mutations), encoding="utf-8")
            print(f"forged {stats.mutations} mutations from {stats.cases} cases | {ORG}")
            return 0

        rules, _ = load_rules(args.rules)
        cases, _ = load_corpus(args.corpus)

        if args.command == "check":
            print(f"validated {len(rules)} rules and {len(cases)} cases | {ORG}")
            return 0

        config = _gate_config(args)
        _validate_config(config, args.techniques)
        report = calibrate(rules, cases, config, tuple(args.techniques))

        if args.command == "calibrate":
            if args.json:
                print(json.dumps(report_to_dict(report), ensure_ascii=False, indent=2))
            else:
                _print_report(report)
            return 0 if report.passed else 1

        Path(args.sarif).write_text(to_sarif(report, rules), encoding="utf-8")
        if args.json_path:
            Path(args.json_path).write_text(
                json.dumps(report_to_dict(report), ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
            )
        _print_report(report)
        print(f"sarif: {args.sarif}")
        return 0 if report.passed else 1
    except (LoadError, ValueError, OSError) as exc:
        print(f"error: {exc} — {ORG}", file=sys.stderr)
        return 2


def main() -> None:
    """Console-script entry point."""
    raise SystemExit(run())


if __name__ == "__main__":
    main()


__all__ = ["Case", "DESCRIPTION", "ORG", "VERSION", "build_parser", "main", "run"]
