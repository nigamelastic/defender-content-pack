"""Documentation stays in sync with the rules it describes."""

from __future__ import annotations

from pathlib import Path

from contentpack.schema import discover_rule_files, load_rule

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def test_coverage_lists_every_rule() -> None:
    coverage = (PROJECT_ROOT / "docs" / "coverage.md").read_text(encoding="utf-8")
    for rule_path in discover_rule_files(PROJECT_ROOT / "rules"):
        rule = load_rule(rule_path)
        assert f"`{rule.meta.id}`" in coverage, f"{rule.meta.id} is missing from coverage.md"
        for attack_id in rule.meta.attack:
            assert attack_id in coverage, f"{attack_id} is missing from coverage.md"


def test_lab_guide_states_ownership_rule_up_front() -> None:
    guide = (PROJECT_ROOT / "docs" / "lab-guide.md").read_text(encoding="utf-8")
    assert "Only scan systems you own" in guide[:500]
