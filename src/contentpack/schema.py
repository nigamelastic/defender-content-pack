"""Rule metadata model, per-format extraction and repository validation."""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import date as Date
from enum import StrEnum
from pathlib import Path
from typing import Any, Self

import yaml
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    HttpUrl,
    ValidationError,
    field_validator,
    model_validator,
)

from .attack import ATTACK_ID_RE, is_known_attack_id
from .matchers import ParsedYara, parse_yara

RULE_SUFFIXES = frozenset({".yml", ".yaml", ".yar"})


class RuleFormat(StrEnum):
    sigma = "sigma"
    yara = "yara"
    semgrep = "semgrep"
    nuclei = "nuclei"


class Level(StrEnum):
    informational = "informational"
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


class Status(StrEnum):
    experimental = "experimental"
    stable = "stable"
    deprecated = "deprecated"


class RuleMeta(BaseModel):
    """Normalized metadata shared by every rule format."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str = Field(pattern=r"^[a-z0-9-]+$")
    title: str = Field(min_length=1)
    description: str = Field(min_length=10)
    author: str = Field(min_length=1)
    date: Date
    level: Level
    status: Status
    references: list[HttpUrl] = Field(min_length=1)
    falsepositives: list[str] = Field(min_length=2)
    tags: list[str] = Field(min_length=1)
    attack: list[str] = Field(min_length=1)
    license: str = Field(min_length=1)
    format: RuleFormat
    lab_only: bool = False
    scope_note: str | None = None

    @field_validator("date", mode="before")
    @classmethod
    def _normalize_date(cls, value: object) -> object:
        # Sigma uses YYYY/MM/DD; the shared model uses ISO dates.
        if isinstance(value, str):
            return value.replace("/", "-")
        return value

    @field_validator("attack")
    @classmethod
    def _validate_attack(cls, values: list[str]) -> list[str]:
        for value in values:
            if not ATTACK_ID_RE.fullmatch(value):
                raise ValueError(f"invalid ATT&CK ID {value!r}; expected T1234 or T1234.001")
            if not is_known_attack_id(value):
                raise ValueError(
                    f"unknown ATT&CK ID {value!r}; add it to attack_ids.txt after verifying it"
                )
        return values

    @model_validator(mode="after")
    def _validate_scope_note(self) -> Self:
        if self.format is RuleFormat.nuclei:
            note = (self.scope_note or "").lower()
            if "your own" not in note:
                raise ValueError("nuclei rules require scope_note containing 'your own'")
        return self


@dataclass(frozen=True)
class LoadedRule:
    path: Path
    format: RuleFormat
    meta: RuleMeta
    data: dict[str, Any] | ParsedYara


@dataclass(frozen=True)
class RuleError:
    path: Path
    message: str


class RuleLoadError(Exception):
    """Raised when a rule file cannot be parsed or fails validation."""

    def __init__(self, path: Path, errors: Iterable[str]) -> None:
        self.path = path
        self.errors = tuple(errors)
        detail = "; ".join(self.errors)
        super().__init__(f"{path}: {detail}")


# --------------------------------------------------------------------------
# Loading
# --------------------------------------------------------------------------

_SIGMA_FIELDS = (
    "id",
    "title",
    "description",
    "author",
    "date",
    "level",
    "status",
    "references",
    "falsepositives",
    "tags",
    "attack",
    "license",
    "lab_only",
    "scope_note",
)

_LIST_FIELDS = frozenset({"references", "falsepositives", "tags", "attack"})
_YARA_LIST_FIELDS = {
    "reference": "references",
    "falsepositive": "falsepositives",
    "tag": "tags",
}


def discover_rule_files(root: Path) -> list[Path]:
    """Return every rule file below *root*, sorted for deterministic output."""
    if not root.exists():
        return []
    return sorted(
        path for path in root.rglob("*") if path.is_file() and path.suffix.lower() in RULE_SUFFIXES
    )


def load_rule(path: Path) -> LoadedRule:
    """Parse and validate one rule file, raising :class:`RuleLoadError` on failure."""
    if path.suffix.lower() == ".yar":
        return _load_yara(path)
    data = _read_yaml_mapping(path)
    if "format" in data:
        # Metadata-only sample used by the validator tests; no rule body.
        rule_format = _parse_format(path, data["format"])
        payload = {key: value for key, value in data.items() if key != "format"}
        payload["format"] = rule_format.value
        return _build_loaded(path, rule_format, payload, data)
    rule_format = _detect_format(path, data)
    payload, errors = _extract_metadata(rule_format, data)
    if errors:
        raise RuleLoadError(path, errors)
    return _build_loaded(path, rule_format, payload, data)


def load_and_validate(path: Path) -> RuleMeta:
    """Load a rule file and return its validated metadata."""
    return load_rule(path).meta


def validate_rules_dir(root: Path) -> list[RuleError]:
    """Validate every rule below *root* and report duplicate IDs as errors."""
    errors: list[RuleError] = []
    seen: dict[str, Path] = {}
    for path in discover_rule_files(root):
        try:
            loaded = load_rule(path)
        except RuleLoadError as exc:
            errors.extend(RuleError(path, message) for message in exc.errors)
            continue
        rule_id = loaded.meta.id
        if rule_id in seen:
            errors.append(
                RuleError(path, f"duplicate rule id {rule_id!r} (already used by {seen[rule_id]})")
            )
        else:
            seen[rule_id] = path
    return errors


def _read_yaml_mapping(path: Path) -> dict[str, Any]:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise RuleLoadError(path, [f"cannot read file: {exc}"]) from exc
    try:
        loaded = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise RuleLoadError(path, [f"invalid YAML: {exc}"]) from exc
    if not isinstance(loaded, dict):
        raise RuleLoadError(path, ["file must contain a YAML mapping"])
    return {str(key): value for key, value in loaded.items()}


def _parse_format(path: Path, value: object) -> RuleFormat:
    try:
        return RuleFormat(str(value))
    except ValueError:
        raise RuleLoadError(path, [f"unknown format {value!r}"]) from None


def _detect_format(path: Path, data: Mapping[str, Any]) -> RuleFormat:
    if "rules" in data:
        return RuleFormat.semgrep
    if "info" in data and ("http" in data or "requests" in data):
        return RuleFormat.nuclei
    if "detection" in data:
        return RuleFormat.sigma
    raise RuleLoadError(
        path,
        [
            "cannot detect rule format: expected Sigma, Semgrep or Nuclei structure, "
            "or a top-level 'format' key for a metadata-only sample",
        ],
    )


def _build_loaded(
    path: Path,
    rule_format: RuleFormat,
    payload: Mapping[str, Any],
    data: dict[str, Any] | ParsedYara,
) -> LoadedRule:
    try:
        meta = RuleMeta.model_validate(payload)
    except ValidationError as exc:
        raise RuleLoadError(path, _format_validation_errors(exc.errors())) from exc
    return LoadedRule(path=path, format=rule_format, meta=meta, data=data)


def _format_validation_errors(errors: Iterable[Any]) -> list[str]:
    messages: list[str] = []
    for error in errors:
        location = ".".join(str(part) for part in error["loc"])
        message = str(error["msg"])
        messages.append(f"{location}: {message}" if location else message)
    return messages


# --------------------------------------------------------------------------
# Per-format extraction and structure checks
# --------------------------------------------------------------------------


def _extract_metadata(
    rule_format: RuleFormat, data: dict[str, Any]
) -> tuple[dict[str, Any], list[str]]:
    if rule_format is RuleFormat.sigma:
        return _extract_sigma(data)
    if rule_format is RuleFormat.semgrep:
        return _extract_semgrep(data)
    if rule_format is RuleFormat.nuclei:
        return _extract_nuclei(data)
    raise RuleLoadError(Path("<memory>"), [f"unsupported format {rule_format.value!r}"])


def _extract_sigma(data: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    payload = {key: data[key] for key in _SIGMA_FIELDS if key in data}
    payload["format"] = RuleFormat.sigma.value
    return payload, _sigma_structure_errors(data)


def _sigma_structure_errors(data: Mapping[str, Any]) -> list[str]:
    errors: list[str] = []
    if not isinstance(data.get("logsource"), Mapping):
        errors.append("Sigma rule requires a logsource mapping")
    detection = data.get("detection")
    if not isinstance(detection, Mapping):
        errors.append("Sigma rule requires a detection mapping")
        return errors
    condition = detection.get("condition")
    if not isinstance(condition, str) or not condition.strip():
        errors.append("Sigma detection requires a condition")
    if not any(key not in ("condition", "timeframe") for key in detection):
        errors.append("Sigma detection requires at least one selection")
    return errors


def _extract_semgrep(data: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    payload: dict[str, Any] = {"format": RuleFormat.semgrep.value}
    rules = data.get("rules")
    if not isinstance(rules, list) or len(rules) != 1:
        return payload, ["Semgrep file must contain exactly one rule under 'rules'"]
    rule = rules[0]
    if not isinstance(rule, dict):
        return payload, ["Semgrep rule must be a mapping"]
    metadata = rule.get("metadata")
    if isinstance(metadata, dict):
        payload.update({str(key): value for key, value in metadata.items()})
    payload["id"] = rule.get("id", payload.get("id"))
    payload.setdefault("title", rule.get("id"))
    payload.setdefault("description", rule.get("message"))
    errors: list[str] = []
    for key in ("id", "message", "languages", "severity"):
        if key not in rule:
            errors.append(f"Semgrep rule requires {key!r}")
    if not any(key in rule for key in ("pattern", "patterns", "pattern-regex", "pattern-either")):
        errors.append(
            "Semgrep rule requires a pattern (pattern, patterns, pattern-regex or pattern-either)"
        )
    return payload, errors


def _extract_nuclei(data: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    info = data.get("info")
    if not isinstance(info, dict):
        return {"format": RuleFormat.nuclei.value}, ["Nuclei template requires an 'info' mapping"]
    metadata = info.get("metadata")
    meta: dict[str, Any] = (
        {str(key): value for key, value in metadata.items()} if isinstance(metadata, dict) else {}
    )
    payload: dict[str, Any] = {
        "id": data.get("id"),
        "title": info.get("name"),
        "description": info.get("description"),
        "author": info.get("author"),
        "tags": _split_csv(info.get("tags")),
        "level": _nuclei_level(info.get("severity")),
    }
    payload.update(meta)
    payload["format"] = RuleFormat.nuclei.value

    errors: list[str] = []
    if not isinstance(data.get("id"), str):
        errors.append("Nuclei template requires a string 'id'")
    if not isinstance(info.get("name"), str):
        errors.append("Nuclei template requires info.name")
    if not isinstance(info.get("severity"), str):
        errors.append("Nuclei template requires info.severity")
    requests = data.get("http", data.get("requests"))
    if not isinstance(requests, list) or not requests:
        errors.append("Nuclei template requires a non-empty 'http' or 'requests' list")
    else:
        for index, request in enumerate(requests):
            label = f"Nuclei request #{index + 1}"
            if not isinstance(request, dict):
                errors.append(f"{label} must be a mapping")
                continue
            if "path" not in request:
                errors.append(f"{label} requires 'path'")
            matchers = request.get("matchers")
            if not isinstance(matchers, list) or not matchers:
                errors.append(f"{label} requires at least one matcher")
    return payload, errors


def _nuclei_level(value: object) -> object:
    if isinstance(value, str):
        lowered = value.lower()
        return "informational" if lowered == "info" else lowered
    return value


def _split_csv(value: object) -> list[str]:
    if isinstance(value, str):
        return [part.strip() for part in value.split(",") if part.strip()]
    if isinstance(value, list):
        return [str(item) for item in value]
    return []


def _load_yara(path: Path) -> LoadedRule:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise RuleLoadError(path, [f"cannot read file: {exc}"]) from exc
    try:
        parsed = parse_yara(text)
    except ValueError as exc:
        raise RuleLoadError(path, [f"invalid YARA: {exc}"]) from exc
    errors: list[str] = []
    if not parsed.strings:
        errors.append("YARA rule requires at least one string")
    if not parsed.condition:
        errors.append("YARA rule requires a condition")
    if errors:
        raise RuleLoadError(path, errors)
    payload = _yara_metadata(parsed.meta)
    return _build_loaded(path, RuleFormat.yara, payload, parsed)


def _yara_metadata(meta: Mapping[str, str]) -> dict[str, Any]:
    scalars: dict[str, Any] = {}
    lists: dict[str, list[str]] = {}
    for key, value in meta.items():
        base = re.sub(r"_\d+$", "", key)
        canonical = _YARA_LIST_FIELDS.get(base, base)
        if canonical in _LIST_FIELDS:
            if canonical == "attack":
                lists.setdefault(canonical, []).extend(
                    part.strip() for part in value.split(",") if part.strip()
                )
            else:
                lists.setdefault(canonical, []).append(value)
        else:
            scalars[canonical] = value
    return {**scalars, **lists, "format": RuleFormat.yara.value}
