"""Every rule is exercised by its synthetic positive and negative fixtures."""

from __future__ import annotations

from pathlib import Path

import pytest

from contentpack.schema import RuleFormat, discover_rule_files, load_rule
from helpers import fixture_matches, fixture_path
from nuclei_harness import NUCLEI_CASES, run_nuclei_template, serve

RULE_FILES = discover_rule_files(Path(__file__).resolve().parent.parent / "rules")


def _nuclei_case(rule_id: str, polarity: str) -> dict[str, object]:
    positive, negative = NUCLEI_CASES[rule_id]
    return positive if polarity == "positive" else negative


@pytest.mark.parametrize("rule_path", RULE_FILES, ids=lambda path: path.stem)
def test_positive_fixture_matches(rule_path: Path) -> None:
    rule = load_rule(rule_path)
    if rule.format is RuleFormat.nuclei:
        assert isinstance(rule.data, dict)
        with serve(_nuclei_case(rule.meta.id, "positive")) as base_url:
            assert run_nuclei_template(rule.data, base_url) is True
        return
    assert fixture_matches(rule, fixture_path(rule.meta.id, rule.format, "positive")) is True


@pytest.mark.parametrize("rule_path", RULE_FILES, ids=lambda path: path.stem)
def test_negative_fixture_does_not_match(rule_path: Path) -> None:
    rule = load_rule(rule_path)
    if rule.format is RuleFormat.nuclei:
        assert isinstance(rule.data, dict)
        with serve(_nuclei_case(rule.meta.id, "negative")) as base_url:
            assert run_nuclei_template(rule.data, base_url) is False
        return
    assert fixture_matches(rule, fixture_path(rule.meta.id, rule.format, "negative")) is False


@pytest.mark.parametrize(
    "rule_path",
    [path for path in RULE_FILES if path.suffix == ".yar"],
    ids=lambda path: path.stem,
)
def test_yara_native_engine(rule_path: Path) -> None:
    yara = pytest.importorskip("yara")
    rule = load_rule(rule_path)
    compiled = yara.compile(source=rule_path.read_text(encoding="utf-8"))
    positive = fixture_path(rule.meta.id, rule.format, "positive")
    negative = fixture_path(rule.meta.id, rule.format, "negative")
    assert compiled.match(str(positive))
    assert not compiled.match(str(negative))
