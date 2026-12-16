"""The shipped content contains no banned phrases, credentials or executables."""

from __future__ import annotations

from pathlib import Path

from contentpack.safety import scan_file, scan_repository, scan_text

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def test_repository_content_is_clean() -> None:
    findings = scan_repository(PROJECT_ROOT)
    assert findings == [], "\n".join(str(finding) for finding in findings)


def test_flags_synthetic_credential() -> None:
    findings = scan_text('aws_access_key_id = "AKIAZ7Q2M4N6P8R0T2V4"', source="sample.txt")
    assert any(finding.kind == "aws-access-key" for finding in findings)


def test_placeholder_credentials_are_allowed() -> None:
    assert scan_text('key = "AKIAIOSFODNN7EXAMPLE"') == []


def test_flags_banned_phrase() -> None:
    findings = scan_text("This rule guarantees detection.")
    assert any(finding.kind == "banned-phrase" for finding in findings)


def test_negated_policy_language_is_allowed() -> None:
    assert scan_text("This rule does not guarantee detection.") == []


def test_flags_executable_fixture(tmp_path: Path) -> None:
    payload = tmp_path / "payload.py"
    payload.write_text("print('inert, never executed')\n", encoding="utf-8")
    kinds = {finding.kind for finding in scan_file(payload)}
    assert "executable" in kinds


def test_flags_shebang_marker(tmp_path: Path) -> None:
    snippet = tmp_path / "snippet.txt"
    snippet.write_text("#!/bin/sh\necho inert\n", encoding="utf-8")
    kinds = {finding.kind for finding in scan_file(snippet)}
    assert "executable-marker" in kinds
