# Security policy

## Supported versions

The latest content release on the `main` branch is supported. Older snapshots
may still work, but they are not updated.

## Reporting a vulnerability

Do not open a public issue for a security problem.

Use GitHub's private vulnerability reporting: open the repository's
**Security** tab and choose **Report a vulnerability**. Include:

- the affected file, rule ID or tool version,
- what an attacker could do and who is affected,
- a minimal reproduction on a system you own,
- any suggested fix.

If private reporting is unavailable, contact the maintainers through the
repository's listed contact channel and ask for a private channel before
sharing details.

## What counts

- A rule or template that could harm a system when used as documented.
- A credential, private key or personal data accidentally committed.
- A validator or matcher bug with a security impact (path traversal, code
  execution, unsafe YAML loading).
- Hidden malicious content in a rule, fixture or dependency.
- A test that contacts a host outside the loopback interface.

## What does not count

- A rule that misses a detection: open a normal issue with the log or snippet.
- A false positive: open a normal issue and include the benign fixture.
- Disagreement with an ATT&CK mapping: open a normal issue.

## Response

We aim to acknowledge reports within 3 business days and to triage within 10
business days. Fixes are released on the `main` branch with a note in the
changelog; there is no guarantee of a particular timeline.

## Safe harbor

Good-faith research that stays on systems you own or are authorized to test,
and that does not access other people's data, is welcome. Please give us a
reasonable chance to fix the issue before public disclosure.

## Repository hardening

Layered controls on this repository:

- Secret scanning and push protection on GitHub: a credential is blocked before it lands.
- Dependabot alerts and security updates keep dependencies current; every
  dependency pull request is reviewed by the maintainer.
- CodeQL code scanning runs on the default branch and on pull requests.
- Branch protection on `main` requires a pull request, one maintainer
  approval, code-owner review, passing CI, conversation resolution and linear
  history. Force pushes and deletions are blocked.
- GitHub Actions are pinned to full commit SHAs and restricted to
  GitHub-owned actions, the workflow token is read-only, and the workflow
  cannot approve pull requests.
- The test suite blocks every non-loopback network connection and scans the
  content for credentials, banned phrases and executable fixtures.

To audit dependencies locally:

```bash
pip install -e ".[audit]"
make audit
```
