"""Command line interface for the defender-content-pack tooling."""

from __future__ import annotations

import argparse
from collections.abc import Sequence
from pathlib import Path

from . import __version__
from .index import build_catalog
from .schema import RuleLoadError, discover_rule_files, validate_rules_dir


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="contentpack",
        description="Validate defender-content-pack rules and generate the rule catalog.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    validate = subparsers.add_parser("validate", help="validate every rule in a directory")
    validate.add_argument("rules_dir", nargs="?", default=Path("rules"), type=Path)

    index = subparsers.add_parser("index", help="generate the Markdown rule catalog")
    index.add_argument("rules_dir", nargs="?", default=Path("rules"), type=Path)
    index.add_argument("--out", default=Path("CATALOG.md"), type=Path)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    if args.command == "validate":
        return _run_validate(args.rules_dir)
    if args.command == "index":
        return _run_index(args.rules_dir, args.out)
    return 2


def _run_validate(rules_dir: Path) -> int:
    if not rules_dir.is_dir():
        print(f"error: {rules_dir} is not a directory")
        return 1
    errors = validate_rules_dir(rules_dir)
    if errors:
        print(f"FAIL: {len(errors)} error(s) in {rules_dir}")
        for error in errors:
            print(f"  {error.path}: {error.message}")
        return 1
    count = len(discover_rule_files(rules_dir))
    print(f"OK: {count} rule(s) validated in {rules_dir}")
    return 0


def _run_index(rules_dir: Path, out: Path) -> int:
    if not rules_dir.is_dir():
        print(f"error: {rules_dir} is not a directory")
        return 1
    try:
        catalog = build_catalog(rules_dir)
    except RuleLoadError as exc:
        print(f"error: {exc}")
        return 1
    out.write_text(catalog, encoding="utf-8")
    print(f"Wrote {out}")
    return 0
