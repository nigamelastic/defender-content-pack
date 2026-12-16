# SPEC.md — defender-content-pack

`AGENTS.md` overrides anything here.

---

## 1. Goals

| ID | Goal | Measurable success |
|---|---|---|
| G1 | Immediate utility | 10 validated rules across ≥4 formats |
| G2 | Rule quality | Every rule has ≥2 false positives, ≥1 reference, valid ATT&CK tag |
| G3 | Tested content | Every rule has a positive and negative synthetic fixture |
| G4 | Automated validation | `contentpack validate` exits non-zero on any invalid rule |
| G5 | Safe by default | No executable payloads; no third-party targeting; lab guide states ownership rule |
| G6 | Beginner-contributable | A newcomer can add a rule by following `CONTRIBUTING.md` alone |

## 2. Non-goals

No exploits, no evasion, no malware samples, no guaranteed-detection claims, no active scanning in tests.

---

## 3. Rule metadata schema

Every rule file has front matter or top-level keys with:

```yaml
id: sigma-ai-001
title: Prompt injection instruction seen in model input log
description: "Detects log lines where user-supplied text contains instructions that try to override system rules. Plain language: someone is trying to tell the AI to ignore its instructions."
author: contributor-name
date: 2026-12-06
level: medium            # informational | low | medium | high | critical
status: experimental     # experimental | stable | deprecated
references:
  - https://attack.mitre.org/techniques/T1056/
falsepositives:
  - "Support tickets that quote instructions verbatim"
  - "Security training examples in logs"
tags:
  - ai-app
  - prompt-injection
attack:
  - T1056
license: DRL-1.1
lab_only: false          # true for rules that require a local lab
scope_note: "For your own systems only"   # required on nuclei rules
```

Required fields: `id`, `title`, `description`, `author`, `date`, `level`, `status`, `references`, `falsepositives`, `tags`, `attack`, `license`.

Validation rules:
- `id` unique across the repository, pattern `^[a-z0-9-]+$`.
- `references` non-empty, URLs parse, and at least one is an official/well-known source.
- `falsepositives` has ≥2 entries.
- `attack` IDs match `T\d{4}(\.\d{3})?` and exist in the vendored ATT&CK ID list.
- `level` and `status` are from the enums above.
- Nuclei rules require `scope_note` containing "your own".

---

## 4. Format-specific requirements

### Sigma
- Valid `title`, `id`, `logsource`, `detection` (with `condition`), `level`, `falsepositives`, `references`.
- At least one synthetic log line fixture under `tests/fixtures/sigma/`.

### YARA
- Valid YARA syntax, checked by `yara-python` or a lightweight parser in CI.
- Test file is a plain text file containing the pattern string — no executable content.

### Semgrep
- Valid Semgrep rule YAML with `rules:`, `pattern`, `message`, `languages`, `severity`.
- Match fixture is a non-executing code snippet stored as `.txt` or in a fenced Markdown block, never an importable module.

### Nuclei
- Valid template YAML with `id`, `info`, `requests`.
- **Only checks for exposure on the user's own assets** (e.g., is a known debug endpoint reachable on localhost).
- `scope_note` required. Tests use a local test server started by pytest, never an external host.

### CI checks
- GitHub Actions snippet with a clear name and comment explaining what it prevents.
- No step that publishes artifacts or secrets.

---

## 5. Topics for v1

| Topic | Format | Example detection idea |
|---|---|---|
| Prompt injection in request logs | Sigma | Untrusted input contains "ignore previous instructions" phrasing |
| Agent tool-call anomalies | Sigma | Unexpected tool invocation after a user message containing markup |
| Secrets in model calls | Sigma / Semgrep | API keys or tokens included in prompts or source constants |
| Over-permissioned agent config | Semgrep | Agent configured with broad tool permissions or no allowlist |
| Exposed MCP / debug endpoints | Nuclei | Debug or model-control endpoint reachable on own host |
| Model file tampering indicators | YARA | Unexpected strings or markers in a model artifact |
| CI checks that can't fail | CI | `continue-on-error: true` on security steps |
| Dependency confusion patterns | Semgrep / CI | Internal package name with public registry fallback |

---

## 6. Testing strategy

- `tests/test_schema.py`: validate all rule files against the schema.
- `tests/test_fixtures.py`: each rule's positive fixture matches, negative fixture does not.
- `tests/test_safety.py`: scan the repository for executable payload markers, real credentials, and banned phrases ("guarantee", "bypass", "exploit code").
- Nuclei tests bind to `127.0.0.1` on an ephemeral port only; socket guard blocks any other host.
- CI runs all of the above plus ruff, mypy, and format check.

---

## 7. Documentation requirements

- `README.md`: what the pack is, install/usage per format, safety notice.
- `docs/lab-guide.md`: step-by-step local lab using synthetic data; states "only scan systems you own" at the top.
- `docs/coverage.md`: table of rules → ATT&CK techniques, with gaps marked honestly.
- `CONTRIBUTING.md`: how to add a rule, required metadata, fixture rules, review steps.
- `docs/review.md`: human review checklist including safety and false-positive sanity.

---

## 8. Risks & mitigations

| Risk | Mitigation |
|---|---|
| Rule causes alert fatigue | ≥2 documented false positives; `experimental` status by default |
| Content used offensively | No exploits; nuclei restricted to own assets; scope notes |
| Bad rule breaks user pipelines | CI validation; fixtures; `experimental` status |
| Legal/licensing ambiguity | DRL for rules, Apache-2.0 tooling, CC-BY docs, per-file license field |
| Stale ATT&CK mapping | Vendored ID list with update task; `deprecated` status |

---

## 9. Dependencies

No runtime service required. Tooling uses Python 3.12+, PyYAML, pydantic v2, pytest. Optional: `yara-python` and `semgrep` for integration tests, skipped when unavailable.
