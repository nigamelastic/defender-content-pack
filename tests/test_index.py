"""Catalog generation lists every rule's ID, title, format and ATT&CK tag."""

from __future__ import annotations

from pathlib import Path

from contentpack.index import build_catalog
from contentpack.schema import discover_rule_files, load_rule

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def test_catalog_lists_every_rule() -> None:
    catalog = build_catalog(PROJECT_ROOT / "rules")
    for rule_path in discover_rule_files(PROJECT_ROOT / "rules"):
        rule = load_rule(rule_path)
        assert f"`{rule.meta.id}`" in catalog
        assert rule.meta.title in catalog
        assert f"| {rule.format.value} |" in catalog
        assert rule.meta.attack[0] in catalog


def test_empty_rules_directory_produces_empty_catalog(tmp_path: Path) -> None:
    catalog = build_catalog(tmp_path)
    assert "0 rules across 0 formats." in catalog
