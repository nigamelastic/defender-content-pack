# TASKS.md — defender-content-pack

Claim one card. **Fixtures first. Inert data only. No exploits.** Status: `[planned]` → `[in progress]` → `[review]` → `[done]`.

---

## T-01 — Bootstrap, schema, CI `[review]`

**Steps**
1. `pyproject.toml`: Python ≥3.12, PyYAML, pydantic v2; dev extras pytest, ruff, mypy, jsonschema.
2. `schema/rule.schema.json` implementing SPEC §3 required fields and enums.
3. `src/contentpack/schema.py`: `load_and_validate(path) -> RuleMeta`, checking id pattern, unique ids, falsepositives ≥2, references non-empty, ATT&CK regex, level/status enums, nuclei `scope_note`.
4. CI: ruff, format check, mypy, pytest, safety scan.
5. `tests/test_schema.py`: valid sample passes; seven deliberately broken samples fail.

**Acceptance criteria**
- All seven broken samples report specific errors.
- Clean install and all checks pass.

**Files:** as listed. **Estimate:** 3 h. **Depends on:** none.

---

## T-02 — Validation CLI and index `[review]`

**Steps**
1. `src/contentpack/cli.py`: `contentpack validate RULES_DIR` exits 0/1 with a readable table of errors; `contentpack index --out CATALOG.md` generates a rule catalog from metadata.
2. `src/contentpack/safety.py`: scan repository for banned phrases ("guarantee", "bypass", "exploit code", "scan any host"), real-looking credentials, and executable file extensions in fixtures.
3. Socket guard test in `tests/conftest.py` blocking non-loopback connections.
4. Tests for CLI exit codes and catalog generation.

**Acceptance criteria**
- A directory with one invalid rule exits non-zero.
- Safety scan flags a synthetic test credential.
- Catalog lists id, title, format, ATT&CK tags.

**Files:** `src/contentpack/`, tests. **Estimate:** 3 h. **Depends on:** T-01.

---

## T-03 — Sigma rules: prompt injection & agent activity `[review]`

**Goal:** 3 rules.

**Steps**
1. For each rule, create a synthetic log fixture first in `tests/fixtures/sigma/` (plain JSON/text lines with fictional hosts and users).
2. Write the Sigma rule under `rules/sigma/ai-app/` with metadata per SPEC §3.
3. Test asserts positive fixture matches the detection condition and a benign negative fixture does not.
4. Describe in plain language what each detects and why it matters.
5. References: official/vendor docs or MITRE ATT&CK pages only.

**Candidate rules** (choose 3):
- Untrusted user input contains instruction-override phrases in an AI gateway log.
- Unexpected tool invocation immediately following user-supplied markup.
- Model input log contains a pasted private key or bearer token.

**Acceptance criteria**
- Positive/negative fixtures pass.
- ≥2 false positives documented per rule.
- No real data or working payloads.

**Files:** `rules/sigma/ai-app/`, fixtures, tests. **Estimate:** 3 h. **Depends on:** T-02.

---

## T-04 — Sigma rules: secrets & CI bypass `[review]`

**Goal:** 3 rules.

**Candidate rules**
- CI log shows a security step marked `continue-on-error` or equivalent.
- Repo audit log shows a sensitive workflow triggered from a fork with write permissions.
- Application log includes a raw secret value from a model call.

**Steps:** same as T-03, under `rules/sigma/ci/`.

**Acceptance criteria**
- Same as T-03.
- No rule names a real organization or repository.

**Files:** `rules/sigma/ci/`, fixtures, tests. **Estimate:** 3 h. **Depends on:** T-02.

---

## T-05 — Semgrep rules: unsafe agent patterns `[review]`

**Goal:** 2–3 rules.

**Candidate rules**
- Agent configured with a tool allowlist missing or set to "all".
- Model client passing raw user input into a shell command.
- Hard-coded API key constant in an AI client module.

**Steps**
1. Create match/non-match fixtures as **plain text snippets** (`.txt` or fenced Markdown), never importable Python modules.
2. Write Semgrep YAML with `rules:`, `pattern`, `message`, `languages`, `severity`.
3. Tests assert match/non-match using the Semgrep CLI when available; skip gracefully otherwise with schema validation still passing.

**Acceptance criteria**
- Fixtures cannot execute.
- Each rule has ≥2 false positives and a reference.
- No banned phrases.

**Files:** `rules/semgrep/`, fixtures, tests. **Estimate:** 3 h. **Depends on:** T-02.

---

## T-06 — YARA rules: model file tampering `[review]`

**Goal:** 2 rules.

**Steps**
1. Create plain-text fixture files containing the indicator strings — no executable code, no real model files.
2. Write YARA rules under `rules/yara/` with metadata.
3. Test asserts the fixture matches and a benign file does not. Use `yara-python` if available, else a lightweight string-match test with the same patterns.
4. Note in `description` that these are indicators, not proof of tampering.

**Acceptance criteria**
- Fixtures are inert text files.
- Rules describe indicators, not certainty.
- ≥2 false positives each.

**Files:** `rules/yara/`, fixtures, tests. **Estimate:** 3 h. **Depends on:** T-02.

---

## T-07 — Nuclei templates: own-asset checks `[review]`

**Goal:** 2 templates.

**Candidate templates**
- Local model debug endpoint reachable on `127.0.0.1`.
- Agent control panel exposed without authentication on a local test host.

**Steps**
1. `scope_note` required, containing "your own".
2. Tests start a local HTTP server on `127.0.0.1` ephemeral port; socket guard blocks any other host.
3. Template checks only for presence/exposure — never attempts authentication bypass, command execution, or data extraction.
4. Warning in `info.description`: "Only test systems you own or are authorized to test."

**Acceptance criteria**
- No external host contacted in any test.
- No bypass or exploitation technique present.
- Templates pass schema and safety scan.

**Files:** `rules/nuclei/`, tests. **Estimate:** 3 h. **Depends on:** T-02.

---

## T-08 — Lab guide, README, catalog `[review]`

**Steps**
1. `docs/lab-guide.md`: "Only scan systems you own" at the top; local Docker or Python HTTP server example; synthetic data only; cleanup steps.
2. `README.md`: overview, usage examples per format, safety notice, honest limitations.
3. Generate `CATALOG.md` with `contentpack index`.
4. Add a "what this pack does not do" section listing exploits, evasion, guaranteed detection.

**Acceptance criteria**
- Lab guide never mentions a third-party target.
- Catalog generated, not hand-written.
- No guarantee language.

**Files:** docs, README, catalog. **Estimate:** 2 h. **Depends on:** T-03–T-07.

---

## T-09 — ATT&CK mapping review `[review]`

**Steps**
1. `docs/coverage.md`: table of rule IDs → ATT&CK techniques with a one-line explanation of the mapping.
2. Mark gaps honestly ("no coverage yet for technique X").
3. Validate all ATT&CK IDs against the vendored list.
4. Record reviewer and date.

**Acceptance criteria**
- Every rule appears in the table.
- Gaps listed, not hidden.
- All IDs valid.

**Files:** `docs/coverage.md`, tests. **Estimate:** 2 h. **Depends on:** T-08.

---

## T-10 — Contribution guide and review checklist `[review]`

**Steps**
1. `CONTRIBUTING.md`: step-by-step for adding a rule — fixtures first, metadata table, tests, safety rules, PR template.
2. `docs/review.md`: human checklist — inert fixtures, false positives, references, plain language, scope note, no guarantee language.
3. `CODE_OF_CONDUCT.md` and `SECURITY.md` with private disclosure path.
4. Test the guide: have a newcomer add a trivial valid rule and record the result in `docs/onboarding-notes.md`.

**Acceptance criteria**
- A newcomer succeeds using only the guide.
- Review checklist covers every AGENTS.md rule.
- No unsafe content in the example rule.

**Files:** docs. **Estimate:** 2 h. **Depends on:** T-08.
