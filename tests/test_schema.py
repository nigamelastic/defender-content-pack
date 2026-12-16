"""Metadata schema, ATT&CK list and duplicate-ID validation."""

from __future__ import annotations

import json
from pathlib import Path

import jsonschema
import pytest
import yaml

from contentpack.attack import ATTACK_ID_RE, load_attack_ids
from contentpack.schema import (
    RuleLoadError,
    RuleMeta,
    discover_rule_files,
    load_rule,
    validate_rules_dir,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SAMPLES = Path(__file__).resolve().parent / "samples"


def test_valid_sample_loads() -> None:
    rule = load_rule(SAMPLES / "valid-metadata.yml")
    assert isinstance(rule.meta, RuleMeta)
    assert rule.meta.id == "sample-rule-001"
    assert rule.meta.format.value == "sigma"


@pytest.mark.parametrize(
    ("sample", "fragment"),
    [
        ("broken-01-missing-title.yml", "title"),
        ("broken-02-bad-id.yml", "id"),
        ("broken-03-one-false-positive.yml", "falsepositives"),
        ("broken-04-no-references.yml", "references"),
        ("broken-05-unknown-attack.yml", "unknown ATT&CK ID"),
        ("broken-06-bad-level.yml", "level"),
        ("broken-07-nuclei-no-scope-note.yml", "scope_note"),
    ],
)
def test_broken_samples_report_specific_errors(sample: str, fragment: str) -> None:
    with pytest.raises(RuleLoadError) as excinfo:
        load_rule(SAMPLES / sample)
    assert fragment in str(excinfo.value)


def test_duplicate_ids_are_rejected(tmp_path: Path) -> None:
    content = (SAMPLES / "valid-metadata.yml").read_text(encoding="utf-8")
    (tmp_path / "one.yml").write_text(content, encoding="utf-8")
    (tmp_path / "two.yml").write_text(content, encoding="utf-8")
    errors = validate_rules_dir(tmp_path)
    assert any("duplicate rule id" in error.message for error in errors)


def test_json_schema_accepts_valid_sample() -> None:
    schema = json.loads((PROJECT_ROOT / "schema" / "rule.schema.json").read_text(encoding="utf-8"))
    sample = yaml.safe_load((SAMPLES / "valid-metadata.yml").read_text(encoding="utf-8"))
    # YAML turns the date into a date object; JSON Schema sees the string form.
    sample = json.loads(json.dumps(sample, default=str))
    jsonschema.validate(instance=sample, schema=schema, format_checker=jsonschema.FormatChecker())


def test_every_rule_metadata_validates_against_json_schema() -> None:
    schema = json.loads((PROJECT_ROOT / "schema" / "rule.schema.json").read_text(encoding="utf-8"))
    checker = jsonschema.FormatChecker()
    for rule_path in discover_rule_files(PROJECT_ROOT / "rules"):
        rule = load_rule(rule_path)
        jsonschema.validate(
            instance=rule.meta.model_dump(mode="json", exclude_none=True),
            schema=schema,
            format_checker=checker,
        )


def test_vendored_attack_ids_are_well_formed() -> None:
    ids = load_attack_ids()
    assert ids
    assert all(ATTACK_ID_RE.fullmatch(value) for value in ids)
