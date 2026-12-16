"""Lightweight matchers used to test rules against synthetic fixtures.

These are deliberately not a replacement for the real engines (a Sigma
backend, YARA, Semgrep, Nuclei). They implement the subset of each format
that this pack uses, so positive/negative fixtures can be checked in CI
without installing every engine. Native engine checks are optional
integration tests that skip when the engine is unavailable.
"""

from __future__ import annotations

import fnmatch
import json
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Literal

# --------------------------------------------------------------------------
# Shared condition evaluation
# --------------------------------------------------------------------------

_TokenKind = Literal["and", "or", "not", "lparen", "rparen", "quant", "name"]


@dataclass(frozen=True)
class _Token:
    kind: _TokenKind
    value: str = ""
    count: int = 0
    names: tuple[str, ...] = ()


_QUANTIFIER_RE = re.compile(
    r"(?P<head>any|all|\d+)\s+of\s+(?P<target>them|\([^)]*\)|\$?[\w*]+)",
    re.IGNORECASE,
)
_WORD_RE = re.compile(r"[A-Za-z_$][\w*$]*")


def _expand_target(target: str, universe: tuple[str, ...]) -> tuple[str, ...]:
    if target.lower() == "them":
        return universe
    if target.startswith("(") and target.endswith(")"):
        names: list[str] = []
        for part in target[1:-1].split(","):
            item = part.strip()
            if item:
                names.extend(_expand_target(item, universe))
        return tuple(names)
    if "*" in target:
        return tuple(name for name in universe if fnmatch.fnmatchcase(name, target))
    return (target,)


def _tokenize_condition(condition: str, universe: tuple[str, ...]) -> list[_Token]:
    tokens: list[_Token] = []
    pos = 0
    while pos < len(condition):
        char = condition[pos]
        if char.isspace():
            pos += 1
            continue
        if char == "(":
            tokens.append(_Token("lparen"))
            pos += 1
            continue
        if char == ")":
            tokens.append(_Token("rparen"))
            pos += 1
            continue
        quantifier = _QUANTIFIER_RE.match(condition, pos)
        if quantifier:
            head = quantifier.group("head").lower()
            names = _expand_target(quantifier.group("target"), universe)
            if head == "any":
                count = 1
            elif head == "all":
                count = len(names)
            else:
                count = int(head)
            tokens.append(_Token("quant", count=count, names=names))
            pos = quantifier.end()
            continue
        word = _WORD_RE.match(condition, pos)
        if word:
            value = word.group(0)
            lowered = value.lower()
            if lowered == "and":
                tokens.append(_Token("and"))
            elif lowered == "or":
                tokens.append(_Token("or"))
            elif lowered == "not":
                tokens.append(_Token("not"))
            else:
                tokens.append(_Token("name", value=value))
            pos = word.end()
            continue
        raise ValueError(f"unsupported token in condition at {condition[pos:]!r}")
    return tokens


class _ConditionParser:
    def __init__(self, tokens: list[_Token], resolve: Callable[[str], bool]) -> None:
        self._tokens = tokens
        self._pos = 0
        self._resolve = resolve

    def parse(self) -> bool:
        result = self._parse_or()
        if self._pos != len(self._tokens):
            raise ValueError("unexpected trailing tokens in condition")
        return bool(result)

    def _peek(self) -> _Token | None:
        if self._pos >= len(self._tokens):
            return None
        return self._tokens[self._pos]

    def _take(self) -> _Token:
        token = self._peek()
        if token is None:
            raise ValueError("unexpected end of condition")
        self._pos += 1
        return token

    def _parse_or(self) -> bool:
        result = self._parse_and()
        while (token := self._peek()) is not None and token.kind == "or":
            self._take()
            right = self._parse_and()
            result = result or right
        return result

    def _parse_and(self) -> bool:
        result = self._parse_not()
        while (token := self._peek()) is not None and token.kind == "and":
            self._take()
            right = self._parse_not()
            result = result and right
        return result

    def _parse_not(self) -> bool:
        token = self._peek()
        if token is not None and token.kind == "not":
            self._take()
            return not self._parse_not()
        return self._parse_atom()

    def _parse_atom(self) -> bool:
        token = self._take()
        if token.kind == "lparen":
            result = self._parse_or()
            closing = self._take()
            if closing.kind != "rparen":
                raise ValueError("missing closing parenthesis in condition")
            return result
        if token.kind == "quant":
            hits = sum(1 for name in token.names if self._resolve(name))
            return hits >= token.count
        if token.kind == "name":
            return bool(self._resolve(token.value))
        raise ValueError(f"unexpected token {token.kind!r} in condition")


def evaluate_condition(
    condition: str, resolve: Callable[[str], bool], universe: tuple[str, ...]
) -> bool:
    """Evaluate a Sigma/YARA style condition against *resolve*.

    Supports ``and``/``or``/``not``, parentheses, and quantifiers such as
    ``any of them``, ``all of ($prefix*)`` or ``2 of them``.
    """
    return _ConditionParser(_tokenize_condition(condition, universe), resolve).parse()


# --------------------------------------------------------------------------
# Sigma
# --------------------------------------------------------------------------


def _lookup(event: dict[str, Any], field_name: str) -> Any:
    if field_name in event:
        return event[field_name]
    current: Any = event
    for part in field_name.split("."):
        if not isinstance(current, dict) or part not in current:
            return None
        current = current[part]
    return current


def _sigma_scalar(actual: Any, expected: Any, modifiers: tuple[str, ...]) -> bool:
    if expected is None:
        return actual is None
    if actual is None:
        return False
    if "re" in modifiers:
        return re.search(str(expected), str(actual), re.IGNORECASE) is not None
    if isinstance(actual, bool):
        return str(actual).lower() == str(expected).lower()
    actual_text = str(actual).lower()
    expected_text = str(expected).lower()
    if "contains" in modifiers:
        return expected_text in actual_text
    if "startswith" in modifiers:
        return actual_text.startswith(expected_text)
    if "endswith" in modifiers:
        return actual_text.endswith(expected_text)
    return actual_text == expected_text


def _sigma_value(actual: Any, expected: Any, modifiers: tuple[str, ...]) -> bool:
    if isinstance(expected, list):
        results = [_sigma_scalar(actual, item, modifiers) for item in expected]
        return all(results) if "all" in modifiers else any(results)
    return _sigma_scalar(actual, expected, modifiers)


def _sigma_selection(selection: Any, event: dict[str, Any]) -> bool:
    if isinstance(selection, dict):
        for key, expected in selection.items():
            field_name, *modifiers = key.split("|")
            if not _sigma_value(_lookup(event, field_name), expected, tuple(modifiers)):
                return False
        return True
    if isinstance(selection, list):
        haystack = json.dumps(event, default=str).lower()
        return any(str(item).lower() in haystack for item in selection)
    return False


def sigma_matches(rule: dict[str, Any], event: dict[str, Any]) -> bool:
    """Return True when *event* matches the Sigma rule's detection block."""
    detection = rule.get("detection")
    if not isinstance(detection, dict):
        return False
    condition = detection.get("condition")
    if not isinstance(condition, str):
        return False
    selections = {
        key: value for key, value in detection.items() if key != "condition" and key != "timeframe"
    }
    universe = tuple(selections)

    def resolve(name: str) -> bool:
        if name not in selections:
            return False
        return _sigma_selection(selections[name], event)

    return evaluate_condition(condition, resolve, universe)


# --------------------------------------------------------------------------
# YARA
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class YaraPattern:
    name: str
    kind: Literal["text", "regex"]
    value: str
    nocase: bool = False
    wide: bool = False


@dataclass(frozen=True)
class ParsedYara:
    rule_name: str
    meta: dict[str, str]
    strings: dict[str, YaraPattern] = field(default_factory=dict)
    condition: str = ""


_RULE_START_RE = re.compile(r"\brule\s+(?P<name>[A-Za-z_]\w*)[^{]*\{")


def _rule_body(text: str) -> tuple[str, str]:
    match = _RULE_START_RE.search(text)
    if match is None:
        raise ValueError("no YARA rule found")
    depth = 1
    pos = match.end()
    in_string = False
    in_line_comment = False
    in_block_comment = False
    while pos < len(text) and depth > 0:
        char = text[pos]
        nxt = text[pos + 1] if pos + 1 < len(text) else ""
        if in_line_comment:
            if char == "\n":
                in_line_comment = False
        elif in_block_comment:
            if char == "*" and nxt == "/":
                in_block_comment = False
                pos += 1
        elif in_string:
            if char == "\\":
                pos += 1
            elif char == '"':
                in_string = False
        elif char == '"':
            in_string = True
        elif char == "/" and nxt == "/":
            in_line_comment = True
            pos += 1
        elif char == "/" and nxt == "*":
            in_block_comment = True
            pos += 1
        elif char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
        pos += 1
    if depth != 0:
        raise ValueError("unbalanced braces in YARA rule")
    return match.group("name"), text[match.end() : pos - 1]


def _unescape_yara_string(value: str) -> str:
    result = []
    index = 0
    while index < len(value):
        char = value[index]
        if char == "\\" and index + 1 < len(value):
            nxt = value[index + 1]
            result.append({"n": "\n", "t": "\t", "r": "\r"}.get(nxt, nxt))
            index += 2
            continue
        result.append(char)
        index += 1
    return "".join(result)


def _strip_yara_comments(section: str) -> str:
    """Remove YARA comments without touching ``//`` inside quoted strings."""
    output: list[str] = []
    pos = 0
    in_string = False
    while pos < len(section):
        char = section[pos]
        nxt = section[pos + 1] if pos + 1 < len(section) else ""
        if in_string:
            output.append(char)
            if char == "\\" and nxt:
                output.append(nxt)
                pos += 2
                continue
            if char == '"':
                in_string = False
            pos += 1
            continue
        if char == '"':
            in_string = True
            output.append(char)
            pos += 1
            continue
        if char == "/" and nxt == "/":
            while pos < len(section) and section[pos] != "\n":
                pos += 1
            continue
        if char == "/" and nxt == "*":
            end = section.find("*/", pos + 2)
            pos = len(section) if end == -1 else end + 2
            continue
        output.append(char)
        pos += 1
    return "".join(output)


def parse_yara(text: str) -> ParsedYara:
    """Parse the first YARA rule in *text* into metadata, strings and condition."""
    rule_name, body = _rule_body(text)
    meta_match = re.search(r"^\s*meta\s*:", body, re.MULTILINE)
    strings_match = re.search(r"^\s*strings\s*:", body, re.MULTILINE)
    condition_match = re.search(r"^\s*condition\s*:", body, re.MULTILINE)
    if condition_match is None:
        raise ValueError("YARA rule has no condition section")

    meta: dict[str, str] = {}
    if meta_match is not None:
        end = strings_match.start() if strings_match else condition_match.start()
        for raw_line in _strip_yara_comments(body[meta_match.end() : end]).splitlines():
            line = raw_line.strip()
            if not line:
                continue
            entry = re.match(r'(?P<key>\w+)\s*=\s*(?P<value>".*"|true|false|\d+)', line)
            if entry is None:
                raise ValueError(f"cannot parse YARA meta line: {line!r}")
            value = entry.group("value")
            meta[entry.group("key")] = (
                _unescape_yara_string(value[1:-1]) if value.startswith('"') else value
            )

    strings: dict[str, YaraPattern] = {}
    if strings_match is not None:
        for raw_line in _strip_yara_comments(
            body[strings_match.end() : condition_match.start()]
        ).splitlines():
            line = raw_line.strip()
            if not line:
                continue
            entry = re.match(
                r"\$(?P<name>\w+)\s*=\s*"
                r'(?P<value>"(?:[^"\\]|\\.)*"|/(?:[^/\\]|\\.)*/)'
                r"(?P<modifiers>.*)$",
                line,
            )
            if entry is None:
                raise ValueError(f"cannot parse YARA string line: {line!r}")
            value = entry.group("value")
            modifiers = {
                modifier.lower() for modifier in entry.group("modifiers").split() if modifier
            }
            if value.startswith('"'):
                strings[entry.group("name")] = YaraPattern(
                    name=entry.group("name"),
                    kind="text",
                    value=_unescape_yara_string(value[1:-1]),
                    nocase="nocase" in modifiers,
                    wide="wide" in modifiers,
                )
            else:
                strings[entry.group("name")] = YaraPattern(
                    name=entry.group("name"),
                    kind="regex",
                    value=value[1:-1],
                    nocase="nocase" in modifiers,
                    wide=False,
                )

    condition = _strip_yara_comments(body[condition_match.end() :]).strip()
    return ParsedYara(rule_name=rule_name, meta=meta, strings=strings, condition=condition)


def _yara_pattern_matches(pattern: YaraPattern, text: str) -> bool:
    if pattern.kind == "regex":
        flags = re.IGNORECASE if pattern.nocase else 0
        return re.search(pattern.value, text, flags) is not None
    needle = pattern.value
    if pattern.wide:
        needle = "\x00".join(needle)
    haystack = text
    if pattern.nocase:
        needle = needle.lower()
        haystack = haystack.lower()
    return needle in haystack


def yara_matches(parsed: ParsedYara, text: str) -> bool:
    """Return True when *text* satisfies the parsed YARA rule's condition."""
    universe = tuple(f"${name}" for name in parsed.strings)

    def resolve(reference: str) -> bool:
        pattern = parsed.strings.get(reference.lstrip("$"))
        if pattern is None:
            return False
        return _yara_pattern_matches(pattern, text)

    return evaluate_condition(parsed.condition, resolve, universe)


# --------------------------------------------------------------------------
# Semgrep
# --------------------------------------------------------------------------


def _semgrep_regexes(rule: dict[str, Any], key: str) -> list[str]:
    found: list[str] = []

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            for child_key, value in node.items():
                if child_key == key:
                    if isinstance(value, str):
                        found.append(value)
                    elif isinstance(value, list):
                        found.extend(str(item) for item in value if isinstance(item, str))
                else:
                    walk(value)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(rule)
    return found


def semgrep_matches(rule: dict[str, Any], text: str) -> bool:
    """Return True when *text* matches a Semgrep rule's regex patterns.

    For pattern-only rules (no regex operator) this falls back to a literal
    search after turning ``...`` into a wildcard.
    """
    for pattern in _semgrep_regexes(rule, "pattern-not-regex"):
        if re.search(pattern, text, re.MULTILINE):
            return False
    positives = _semgrep_regexes(rule, "pattern-regex")
    if positives:
        return any(re.search(pattern, text, re.MULTILINE) for pattern in positives)
    literal_pattern = rule.get("pattern")
    if isinstance(literal_pattern, str):
        expression = r".*?".join(re.escape(part) for part in literal_pattern.split("..."))
        return re.search(expression, text, re.DOTALL) is not None
    return False
