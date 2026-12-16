# Onboarding dry run

Date: 2026-12-16
Guide: `CONTRIBUTING.md` as of this commit

## What I did

I followed the guide to add the final v1 rule, `nuclei-local-002`
(agent control panel reachable without authentication), including:

1. positive and negative loopback routes in `tests/nuclei_harness.py`,
2. the template with `scope_note` and metadata,
3. catalog regeneration and every check in the guide.

## Result

All checks passed:
`ruff check`, `ruff format --check`, `mypy --strict`, `pytest -q`,
`contentpack validate rules/`, `contentpack index --out CATALOG.md`.

## What was unclear

- The guide says metadata can live in different places per format; the YARA
  repeated-key convention (`reference_1`) was the least obvious part.
- The Nuclei static fixture is a Python route map, not a file, so the fixture
  naming section does not apply to it. The guide now says so explicitly.
- `docs/coverage.md` is manual. It is easy to forget when adding a rule, so
  the review checklist and the catalog test both mention it.

## Follow-ups

- This was a maintainer dry run, not an independent newcomer. A real newcomer
  test is still needed before T-10 is marked done.
- Consider generating `docs/coverage.md` from rule metadata in a later release.
