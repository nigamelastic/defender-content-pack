# Release process

Only the maintainer cuts a release (see [`GOVERNANCE.md`](../GOVERNANCE.md)).
Automation never publishes.

## Versioning

- Semantic Versioning `MAJOR.MINOR.PATCH` for the tooling and the content pack
  as a whole.
- `MAJOR`: a breaking CLI change, or removal of a rule ID that consumers
  reference.
- `MINOR`: new rules, new formats, new CLI features.
- `PATCH`: fixes to existing rules, tests or documentation.
- Rule status is independent of the release version: `experimental` rules can
  ship in any release.
- Tags are `vMAJOR.MINOR.PATCH` (for example `v0.1.0`). A rule ID is never
  reused, even after a rule is deprecated.

## Before the release

- [ ] `CHANGELOG.md` has a section for the new version with today's date.
- [ ] The version is bumped in `pyproject.toml` and `CITATION.cff`.
- [ ] `CATALOG.md` is regenerated: `python -m contentpack index --out CATALOG.md`.
- [ ] `docs/coverage.md` reflects any new rule.
- [ ] `make check` passes.
- [ ] Every included pull request was reviewed and approved by the maintainer.
- [ ] The diff contains no real credentials, customer data or third-party logs.

## Cut the release

```bash
git switch main
git pull --ff-only
make check
git tag -s v0.1.0 -m "v0.1.0"
git push origin v0.1.0
```

Then create the GitHub release from the signed tag, paste the matching
`CHANGELOG.md` section, and mark it as a pre-release if any included rule is
still `experimental`. Do not attach build artifacts unless they were produced by
CI from the tagged commit.

## Deprecating a rule

1. Set `status: deprecated` in the rule metadata and explain why in the
   description.
2. Keep the ID and the file so existing references resolve.
3. Note the deprecation in `CHANGELOG.md`.
4. Remove the rule only in a `MAJOR` release, and say so in the changelog.

## After the release

- Announce the release where the project is discussed.
- Move completed task cards from `[review]` to `[done]`.
- Close the milestone and open the next one.
