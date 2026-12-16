"""Shared helpers for rule/fixture tests."""

from __future__ import annotations

import json
from pathlib import Path

from contentpack.matchers import ParsedYara, semgrep_matches, sigma_matches, yara_matches
from contentpack.schema import LoadedRule, RuleFormat

PROJECT_ROOT = Path(__file__).resolve().parent.parent
RULES_DIR = PROJECT_ROOT / "rules"
FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"


def fixture_path(rule_id: str, rule_format: RuleFormat, polarity: str) -> Path:
    matches = sorted((FIXTURES_DIR / rule_format.value).glob(f"{rule_id}.{polarity}.*"))
    assert len(matches) == 1, (
        f"expected exactly one {polarity} fixture for {rule_id}, found {matches}"
    )
    return matches[0]


def fixture_matches(rule: LoadedRule, fixture: Path) -> bool:
    """Return True when the fixture triggers the loaded rule."""
    text = fixture.read_text(encoding="utf-8")
    if rule.format is RuleFormat.sigma:
        assert isinstance(rule.data, dict)
        return any(
            sigma_matches(rule.data, json.loads(line)) for line in text.splitlines() if line.strip()
        )
    if rule.format is RuleFormat.yara:
        assert isinstance(rule.data, ParsedYara)
        return yara_matches(rule.data, text)
    if rule.format is RuleFormat.semgrep:
        assert isinstance(rule.data, dict)
        entries = rule.data["rules"]
        return any(semgrep_matches(entry, text) for entry in entries)
    raise AssertionError(f"no static matcher for format {rule.format.value!r}")
