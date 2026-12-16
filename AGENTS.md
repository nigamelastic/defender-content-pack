# AGENTS.md — defender-content-pack

**Authoritative instructions. This file wins on conflict.**

---

## 1. Mission

Publish a free library of ready-to-use detection rules for the threats AI-era applications create — so a defender gets value on day one without building a tool.

One-sentence product: *"Ready-to-use detection rules for AI-era apps."*

This is the fastest project to ship and the best community-onramp of the five: content is useful immediately, easy to review, and easy for newcomers to contribute.

---

## 2. Scope guard

**IN SCOPE**
- Sigma rules (log events), YARA rules (files/artifacts), Semgrep rules (source code), Nuclei templates (your own assets only), CI/CD checks.
- MITRE ATT&CK tagging, false-positive notes, references.
- **Inert, synthetic** test fixtures and a safe local lab guide.
- Validation tooling: schema checks, unit tests for each rule, CI.

**OUT OF SCOPE — do not add**
- Working exploit code, weaponized payloads, or bypass techniques for real targets.
- Rules designed to attack third parties.
- Malware samples, even "harmless" ones, unless clearly synthetic and non-executable.
- Instructions to scan systems you don't own.
- Claims that a rule is "complete" or "guarantees detection".
- Active scanning as part of tests.

If a task requires any of these: **stop and ask a human.**

---

## 3. Technical conventions

| Area | Decision |
|---|---|
| Content formats | Sigma YAML, YARA, Semgrep YAML, Nuclei YAML, GitHub Actions snippets |
| Layout | `rules/<format>/<topic>/`, `tests/`, `docs/`, `schema/` |
| Metadata | Every rule has `id`, `title`, `description`, `author`, `date`, `references`, `falsepositives`, `level`, `tags`, `attack` |
| Validation | Python 3.12+ CLI using `pytest`, `jsonschema`/`pydantic`, `yaml.safe_load` |
| Testing | Each rule has at least one positive and one negative **synthetic** fixture |
| Lint | `ruff`, `ruff format --check`, `mypy --strict src` for tooling code |
| License | Detection Rule License (DRL) for rules where compatible; Apache-2.0 for tooling; CC-BY-4.0 for docs |

**Commands:**
```bash
pip install -e ".[dev]"
ruff check src tests && ruff format --check src tests
mypy --strict src
pytest -q                 # validates every rule against fixtures
python -m contentpack validate rules/
```

---

## 4. Working protocol

1. Read `AGENTS.md`, `README.md`, `SPEC.md`, `ROADMAP.md`, `TASKS.md`.
2. Claim **one** task ID and announce it. One rule = one task where applicable.
3. Branch `task/T-0X-short-name`, touch only listed files.
4. Write the **fixtures first** (synthetic log line / code snippet / file), then the rule.
5. Run all checks; update status to `[review]`; stop.

**Commit style:** `T-05: add prompt injection log rule` — task ID prefix, under 72 chars.

---

## 5. Non-negotiable rules

1. **Inert fixtures only.** Log lines are text; code snippets are non-executing strings; YARA test files are text files with no executable payload. Never include a working exploit.
2. **Own assets only.** Nuclei templates are for scanning systems the user owns or is explicitly authorized to test. Put this warning in the template metadata and the docs.
3. **False positives documented.** Every rule has a `falsepositives` list with at least two realistic entries.
4. **Explain the rule.** `description` says what it detects and why it matters in plain language; no acronym without expansion.
5. **Cite references.** Every rule has at least one reference (MITRE ATT&CK technique page, vendor doc, or official guide).
6. **No guarantees.** No "will detect all", "prevents", "guaranteed", or "complete coverage" language.
7. **Safe lab guide.** All testing instructions use a local container or synthetic data and state "only scan systems you own".

---

## 6. Definition of done

- [ ] Task acceptance criteria met.
- [ ] Positive and negative synthetic fixtures pass.
- [ ] `ruff`, format check, `mypy --strict`, `pytest` all pass.
- [ ] `falsepositives` has ≥2 entries; `references` non-empty; ATT&CK tag valid.
- [ ] No exploit code, no real target, no guarantee language.
- [ ] Docs updated if a new rule/topic is added.
- [ ] Status moved to `[review]`.

---

## 7. Task dispatch

| ID | Task | Primary files |
|---|---|---|
| T-01 | Bootstrap, schema, CI | `pyproject.toml`, `schema/`, CI, tests |
| T-02 | Validation CLI + rule index generator | `src/contentpack/`, tests |
| T-03 | Sigma rules: prompt injection & agent activity (3 rules) | `rules/sigma/ai-app/` |
| T-04 | Sigma rules: secrets & CI bypass (3 rules) | `rules/sigma/ci/` |
| T-05 | Semgrep rules: unsafe agent patterns (2–3 rules) | `rules/semgrep/` |
| T-06 | YARA rules: model file tampering indicators (2 rules) | `rules/yara/` |
| T-07 | Nuclei templates: own-asset exposure checks (2 rules) | `rules/nuclei/` |
| T-08 | Safe lab guide + README + rule catalog | `docs/`, `README.md` |
| T-09 | ATT&CK mapping review + coverage table | `docs/coverage.md` |
| T-10 | Community contribution guide and review checklist | `CONTRIBUTING.md`, `docs/review.md` |

---

## 8. Stop conditions

- A rule would only be useful for attacking a system you don't own.
- A fixture contains real executable malicious code.
- A reference cannot be checked or is a blog asserting unverified claims.
- A task asks for "bypass" or "evasion" content.
- You find a real vulnerability in a dependency — report privately.

---

## 9. Vocabulary

| Term | Meaning here |
|---|---|
| Sigma | Vendor-neutral format for log detection rules. |
| YARA | Pattern-matching rules for files and artifacts. |
| Semgrep | Static analysis rules for source code. |
| Nuclei | Template-based scanner — here restricted to your own assets. |
| False positive | An alert that fires when nothing is wrong. |
| Inert fixture | Test data that cannot execute or harm anything. |
