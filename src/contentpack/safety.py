"""Safety scan for shipped content.

The scan looks for three classes of problem in rule and fixture content:

* banned phrases that promise too much or point at offensive use,
* real-looking credentials,
* executable file types or shebang markers inside fixtures.

Negated policy language ("does not guarantee detection") is allowed, so the
docs can discuss the limits honestly without tripping the scan.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

BANNED_PHRASES: tuple[str, ...] = ("guarantee", "bypass", "exploit code", "scan any host")

EXECUTABLE_SUFFIXES = frozenset(
    {
        ".bat",
        ".bin",
        ".cmd",
        ".com",
        ".dll",
        ".dylib",
        ".elf",
        ".exe",
        ".jar",
        ".js",
        ".msi",
        ".ps1",
        ".py",
        ".pyc",
        ".sh",
        ".so",
    }
)

EXECUTABLE_MARKERS = ("\x7fELF", "MZ\x90", "#!/bin/sh", "#!/bin/bash", "#!/usr/bin/env")

DEFAULT_SCAN_PATHS: tuple[str, ...] = (
    "rules",
    "tests/fixtures",
    "docs",
    "README.md",
    "CATALOG.md",
    "CONTRIBUTING.md",
    "CODE_OF_CONDUCT.md",
    "SECURITY.md",
)

_CREDENTIAL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("aws-access-key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github-token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("slack-token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("openai-style-key", re.compile(r"\bsk-[A-Za-z0-9]{20,}\b")),
    ("bearer-token", re.compile(r"\bBearer\s+[A-Za-z0-9._~+/-]{24,}=*")),
)
_PRIVATE_KEY_BLOCK = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----\s*\n\s*[A-Za-z0-9+/=]{16,}")
_PLACEHOLDER_MARKERS = (
    "example",
    "fake",
    "demo",
    "placeholder",
    "notreal",
    "not-a-real",
    "redacted",
    "xxxx",
    "0000",
)
_NEGATION_RE = re.compile(
    r"\b(no|not|never|without|cannot|can't|doesn't|don't|isn't|avoid|prevents?)\b",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class Finding:
    path: str
    line: int
    kind: str
    message: str

    def __str__(self) -> str:
        return f"{self.path}:{self.line}: [{self.kind}] {self.message}"


def _is_placeholder(token: str) -> bool:
    lowered = token.lower()
    return any(marker in lowered for marker in _PLACEHOLDER_MARKERS)


def _banned_phrase_findings(line: str, line_number: int, source: str) -> Iterable[Finding]:
    lowered = line.lower()
    for phrase in BANNED_PHRASES:
        start = lowered.find(phrase)
        while start != -1:
            prefix = lowered[max(0, start - 48) : start]
            if not _NEGATION_RE.search(prefix):
                yield Finding(
                    source,
                    line_number,
                    "banned-phrase",
                    f"banned phrase {phrase!r}; state the limitation in negated form or remove it",
                )
            start = lowered.find(phrase, start + len(phrase))


def scan_text(
    text: str, *, source: str = "<text>", check_executable_markers: bool = False
) -> list[Finding]:
    """Scan one piece of text and return every finding."""
    findings: list[Finding] = []
    for line_number, line in enumerate(text.splitlines(), start=1):
        findings.extend(_banned_phrase_findings(line, line_number, source))
        for kind, pattern in _CREDENTIAL_PATTERNS:
            for match in pattern.finditer(line):
                if not _is_placeholder(match.group(0)):
                    findings.append(
                        Finding(source, line_number, kind, "value looks like a real credential")
                    )
        if check_executable_markers:
            for marker in EXECUTABLE_MARKERS:
                if marker in line:
                    findings.append(
                        Finding(
                            source,
                            line_number,
                            "executable-marker",
                            f"executable marker {marker!r} is not allowed in fixtures",
                        )
                    )
    for match in _PRIVATE_KEY_BLOCK.finditer(text):
        if _is_placeholder(match.group(0)):
            continue
        line_number = text.count("\n", 0, match.start()) + 1
        findings.append(
            Finding(source, line_number, "private-key", "value looks like a real private key")
        )
    return findings


def scan_file(path: Path) -> list[Finding]:
    """Scan one file, including its extension and any executable markers."""
    findings: list[Finding] = []
    if path.suffix.lower() in EXECUTABLE_SUFFIXES:
        findings.append(
            Finding(
                str(path),
                1,
                "executable",
                f"executable file extension {path.suffix!r} is not allowed in content",
            )
        )
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        findings.append(Finding(str(path), 1, "read-error", str(exc)))
        return findings
    findings.extend(scan_text(text, source=str(path), check_executable_markers=True))
    return findings


def scan_paths(paths: Iterable[Path]) -> list[Finding]:
    """Scan files and directories (recursively) for safety findings."""
    findings: list[Finding] = []
    for path in paths:
        if path.is_dir():
            for file_path in sorted(path.rglob("*")):
                if not file_path.is_file():
                    continue
                if any(part.startswith(".") for part in file_path.relative_to(path).parts):
                    continue
                findings.extend(scan_file(file_path))
        elif path.is_file():
            findings.extend(scan_file(path))
    return findings


def scan_repository(root: Path) -> list[Finding]:
    """Scan the shipped content of the repository rooted at *root*."""
    return scan_paths(root / relative for relative in DEFAULT_SCAN_PATHS)
