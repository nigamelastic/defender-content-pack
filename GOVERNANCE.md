# Governance

## Model

This project is **maintainer-led**. The project owner is the maintainer and is
the only person who approves and merges changes or publishes releases.

## Change flow

1. Open an issue (or claim a task card) describing the change.
2. Work on a fork or a topic branch.
3. Open a pull request using the template.
4. CI must pass: lint, format, types, tests, rule validation and a current
   catalog.
5. **The maintainer reviews and approves.** A pull request is merged only by
   the maintainer after approval.
6. Automation (agents, bots, Dependabot) may open or update pull requests, but
   it never approves or merges them.

Direct pushes to the default branch are reserved for the maintainer, and even
then they are documented afterwards in the changelog.

## Recommended branch protection

The maintainer should enable these settings on `main` in the repository
settings:

- Require a pull request before merging.
- Require at least one approval (the maintainer).
- Dismiss stale approvals when new commits are pushed.
- Require the CI status checks to pass.
- Require conversation resolution.
- Restrict force pushes and deletions.
- Optionally require signed commits.

If a GitHub handle is added to `.github/CODEOWNERS`, also enable "Require
review from Code Owners" so every path routes to the maintainer.
`CODEOWNERS` already assigns every path to `@nigamelastic`, so enable that
setting to enforce it.

## Roles

| Role | Rights | How it is obtained |
|---|---|---|
| Maintainer | Final review, merge, releases, security response | Project owner |
| Reviewer | Can review but not merge | Invited by the maintainer |
| Contributor | Issues and pull requests | Anyone |

Additional maintainers can be added only by the current maintainer, normally
after a sustained record of reviewed contributions.

## Decisions

Small decisions use lazy consensus on the issue. The maintainer makes the final
call and records it in the issue or pull request. Disagreement is resolved by
discussion, not by merging unapproved work.

## Releases

Only the maintainer tags and publishes a release. The process is documented in
[`docs/releasing.md`](docs/releasing.md).

## Conduct and security

- Behavior: [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md)
- Vulnerabilities: [`SECURITY.md`](SECURITY.md) (private reporting only)
- Support: [`SUPPORT.md`](SUPPORT.md)
