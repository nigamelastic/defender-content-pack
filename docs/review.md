# Rule review checklist

Use this checklist for every rule pull request. A rule is ready to merge when
every applicable box is ticked and a second person has read the fixtures.

## Metadata

- [ ] All required fields are present: `id`, `title`, `description`, `author`,
      `date`, `level`, `status`, `references`, `falsepositives`, `tags`,
      `attack`, `license`.
- [ ] `id` is lowercase, hyphenated and unique across the repository.
- [ ] `status` is `experimental` unless the rule has been through review and testing.
- [ ] `level` reflects real-world impact, not how clever the rule is.
- [ ] At least two realistic `falsepositives` entries are listed.
- [ ] At least one `references` entry is an official source (MITRE ATT&CK,
      vendor documentation, a standard, or the project's own docs).
- [ ] Every `attack` ID exists in the vendored ATT&CK list.
- [ ] Nuclei rules have a `scope_note` containing "your own".

## Detection quality

- [ ] `title` names one behavior, not a whole attack chain.
- [ ] `description` says what is detected and why it matters in plain language.
- [ ] No acronym is used without expansion.
- [ ] The rule detects a signal, not a certainty. Wording describes indicators.
- [ ] No language claims guaranteed detection or complete coverage.
- [ ] The log fields or code pattern are documented and plausible for the
      stated log source or language.
- [ ] The condition actually uses every selection it defines (or explains why not).

## Safety

- [ ] Fixtures are inert: log lines, plain text, or non-executing snippets only.
- [ ] No working exploit code, weaponized payload or malware sample is included.
- [ ] No real credentials, private keys, customer data, real hosts or real users
      appear in rules or fixtures. Placeholder values are clearly fake.
- [ ] No instruction tells the reader to scan a system they do not own.
- [ ] Nuclei templates only check for presence or exposure. They do not attempt
      authentication, command execution, extraction or evasion.
- [ ] The rule cannot be repurposed as offensive tooling without significant additional work.

## Tests

- [ ] A positive fixture was written first and matches the rule.
- [ ] A negative fixture exercises a nearby benign case and does not match.
- [ ] `ruff check src tests` passes.
- [ ] `ruff format --check src tests` passes.
- [ ] `mypy --strict src` passes.
- [ ] `pytest -q` passes.
- [ ] `contentpack validate rules/` passes.
- [ ] `CATALOG.md` was regenerated with `contentpack index --out CATALOG.md`.
- [ ] `docs/coverage.md` was updated if the ATT&CK mapping changed.

## Reviewer notes

- Reviewer:
- Date:
- Maintainer approval: pending
- Open questions:
