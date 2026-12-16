"""CLI exit codes and output."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from contentpack.cli import main

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SAMPLES = Path(__file__).resolve().parent / "samples"


def test_validate_repository_rules(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["validate", str(PROJECT_ROOT / "rules")]) == 0
    assert "OK:" in capsys.readouterr().out


def test_validate_invalid_rule_exits_nonzero(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    shutil.copy(SAMPLES / "broken-06-bad-level.yml", tmp_path / "bad.yml")
    assert main(["validate", str(tmp_path)]) == 1
    output = capsys.readouterr().out
    assert "FAIL" in output
    assert "level" in output


def test_validate_missing_directory(tmp_path: Path) -> None:
    assert main(["validate", str(tmp_path / "missing")]) == 1


def test_index_writes_catalog(tmp_path: Path) -> None:
    out = tmp_path / "CATALOG.md"
    assert main(["index", str(PROJECT_ROOT / "rules"), "--out", str(out)]) == 0
    text = out.read_text(encoding="utf-8")
    assert "# Rule catalog" in text
    assert "| ID | Title | Format" in text


def test_index_invalid_rule_exits_nonzero(tmp_path: Path) -> None:
    shutil.copy(SAMPLES / "broken-03-one-false-positive.yml", tmp_path / "bad.yml")
    assert main(["index", str(tmp_path), "--out", str(tmp_path / "CATALOG.md")]) == 1
