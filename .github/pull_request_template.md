## What this adds

- Rule ID:
- Format:
- ATT&CK:

## Checklist

- [ ] Fixtures written first and inert (text, log lines or non-executing snippets)
- [ ] Positive fixture matches and negative fixture does not
- [ ] At least two false positives, one reference, a valid ATT&CK ID
- [ ] No real credentials, hosts, users or customer data
- [ ] Nuclei: `scope_note` contains "your own" and only presence checks are used
- [ ] `ruff check`, format check, `mypy --strict`, `pytest -q` pass
- [ ] `contentpack validate rules/` passes
- [ ] `CATALOG.md` regenerated
- [ ] `docs/coverage.md` updated if the ATT&CK mapping changed

## Notes for the reviewer

Which fixture is the tricky one? Anything you are unsure about?

## Maintainer sign-off

- [ ] Maintainer reviewed and approved
- [ ] Maintainer merged (automation never merges)
