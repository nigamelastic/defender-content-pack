# Contributing to defender-content-pack

Thanks for helping. This project is a library of detection content, so the most
valuable contribution is one small, well-tested rule with honest limitations.

## Ground rules

1. Only test systems you own or are explicitly authorized to test.
2. Fixtures are inert: log lines, plain text or non-executing snippets.
3. No working exploit code, weaponized payloads or malware samples.
4. Every rule is a signal, not a promise. Do not claim guaranteed detection.
5. Document at least two realistic false positives and at least one reference.

If a task would need any of the first three, stop and open an issue instead.

## Ways to contribute

- Add a rule in an existing topic.
- Add a synthetic fixture that exposes a false positive or a parser gap.
- Improve the validator or the lightweight matchers.
- Fix documentation, typo or broken reference.
- Review an open rule PR with the checklist in `docs/review.md`.

## Adding a rule

### 1. Claim the work

Open or claim an issue (or the matching task card in `TASKS.md`) and say which
rule ID you are taking. One rule per pull request keeps review small.

### 2. Write the fixtures first

Fixtures live next to the tests and are named after the rule ID:

```text
tests/fixtures/<format>/<rule-id>.positive.<ext>
tests/fixtures/<format>/<rule-id>.negative.<ext>
```

- Sigma: `.jsonl`, one JSON log event per line, fictional hosts and users.
- YARA: `.txt`, plain text containing the indicator strings.
- Semgrep: `.txt`, a code snippet that is never imported or executed.
- Nuclei: no static fixture; add a positive and a negative route set for your
  template ID in `tests/nuclei_harness.py`. They are served on `127.0.0.1` only.

The positive fixture must match the rule; the negative fixture must be a
nearby benign case that does not.

### 3. Required metadata

Every rule carries this metadata, either as top-level keys (Sigma), in
`metadata:` (Semgrep), in `meta:` (YARA) or in `info.metadata` (Nuclei):

| Field | Required | Example | Notes |
|---|---|---|---|
| `id` | yes | `sigma-ai-001` | Lowercase letters, digits and hyphens; unique. |
| `title` | yes | `Prompt injection instruction override in AI gateway log` | One behavior. |
| `description` | yes | Plain language: what is detected and why it matters. | Expand every acronym. |
| `author` | yes | `your-name` | How you want to be credited. |
| `date` | yes | `2026-12-16` | ISO date (Sigma also accepts `YYYY/MM/DD`). |
| `level` | yes | `medium` | `informational`, `low`, `medium`, `high`, `critical`. |
| `status` | yes | `experimental` | `experimental`, `stable`, `deprecated`. |
| `references` | yes | ATT&CK or vendor doc URL | At least one official source. |
| `falsepositives` | yes | Two realistic benign causes. | At least two. |
| `tags` | yes | `ai-app`, `prompt-injection` | Topical tags. |
| `attack` | yes | `T1056` | Must exist in the vendored ATT&CK list. |
| `license` | yes | `DRL-1.1` | See the README license section. |
| `lab_only` | no | `false` | Set `true` when a local lab is required. |
| `scope_note` | Nuclei | `For your own systems only...` | Must contain "your own". |

Example metadata block:

```yaml
id: sigma-ai-900
title: Short behavior-focused title
description: >-
  What the rule detects and why it matters, in plain language.
author: your-name
date: 2026-12-16
level: medium
status: experimental
references:
  - https://attack.mitre.org/techniques/T1056/
falsepositives:
  - First realistic benign cause
  - Second realistic benign cause
tags:
  - ai-app
  - prompt-injection
attack:
  - T1056
license: DRL-1.1
lab_only: false
```

### 4. Format notes

**Sigma** (`rules/sigma/<topic>/`)

- Keep the standard keys: `logsource`, `detection` with at least one selection
  and a `condition`, plus `title`, `id`, `status`, `level`, `falsepositives`,
  `references`.
- The metadata lives at the top level, including `attack` and `license`.
- The lightweight matcher supports field equals, lists, `contains`,
  `startswith`, `endswith`, `re`, `all`, and conditions with `and`, `or`,
  `not` and `N of selection*`.

**YARA** (`rules/yara/`)

- One rule per file.
- Metadata goes in `meta:`. Use `reference_1`, `reference_2`,
  `falsepositive_1`, `falsepositive_2`, `tag_1`, ... for repeated keys, and a
  comma-separated `attack` value.
- Prefer plain text strings. The CI fallback parser supports text and simple
  regex strings, plus `nocase` and `wide`; hex strings need the optional
  `yara-python` engine.
- Say in the description that the rule shows indicators, not proof.

**Semgrep** (`rules/semgrep/`)

- Exactly one rule under `rules:` per file.
- Metadata goes under the rule's `metadata:` key.
- Prefer `pattern-regex` (optionally with `pattern-not-regex`) so the fallback
  matcher can check the fixture without the Semgrep CLI. A plain `pattern`
  still works when Semgrep is installed.

**Nuclei** (`rules/nuclei/`)

- Only check presence or exposure on the user's own assets.
- `scope_note` is required and must contain "your own".
- The description must say: "Only test systems you own or are authorized to
  test."
- One or two GET requests, status/word matchers. No login attempts, no command
  execution, no data extraction, no evasion.
- Tests bind to `127.0.0.1` on an ephemeral port; the socket guard blocks
  anything else.

**CI checks**

- A GitHub Actions snippet with a clear name and a comment explaining what it
  prevents.
- No step that publishes artifacts or exposes secrets.
- Never put `continue-on-error: true` on a security step; that is the behavior
  `sigma-ci-001` detects.

### 5. Run every check

```bash
ruff check src tests
ruff format --check src tests
mypy --strict src
pytest -q
python -m contentpack validate rules/
python -m contentpack index --out CATALOG.md
```

If you changed an ATT&CK mapping, update `docs/coverage.md` too.

### 6. Open the pull request

Use the pull request template. Include the rule ID, format, ATT&CK mapping and
which fixtures you added. A reviewer will use `docs/review.md`.

**The maintainer reviews and merges every change.** Do not merge your own pull
request, and do not ask automation to approve or merge it. The maintainer is the
only person with merge rights; see `GOVERNANCE.md`.

## What gets rejected

- Content aimed at systems the contributor does not own.
- Executable fixtures or anything that runs during tests.
- Real credentials, customer data or unredacted logs.
- Rules with no negative fixture, no false positives or no reference.
- Wording that implies detection is certain or complete.
- Nuclei templates that try to authenticate, execute commands or extract data.

## Code of conduct and security

Participation is covered by `CODE_OF_CONDUCT.md`. Report vulnerabilities
privately as described in `SECURITY.md`.
