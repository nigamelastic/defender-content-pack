# Changelog

All notable changes are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- Pinned GitHub Actions to full commit SHAs and enabled SHA pinning as a
  repository requirement; added a job timeout, concurrency cancellation and
  `persist-credentials: false` to the CI checkout.
- Enabled Dependabot alerts and security updates, CodeQL default setup and the
  remaining secret-scanning options on the repository.
- Merged the Dependabot updates for `actions/checkout` v7 and
  `actions/setup-python` v7.
- Added an `audit` extra and `make audit` for `pip-audit`.
- Restricted repository Actions to GitHub-owned actions, on top of the
  existing SHA-pinning requirement.

## [0.1.0] - 2026-12-16

First content release. All rules are `experimental` until they get field
feedback.

### Added

- 13 detection rules across four formats:
  - 6 Sigma rules: prompt injection override, agent tool call after markup,
    secrets in model input, security CI step allowed to fail, fork PR with
    write permissions, secrets in model response logs.
  - 3 Semgrep rules: agent tool allowlist missing or all, user input into a
    shell, hard-coded API key.
  - 2 YARA rules: Python execution indicators in a model artifact, chat
    template instruction override.
  - 2 Nuclei templates: local model debug endpoint, agent control panel
    without authentication (own assets only).
- `contentpack` CLI with `validate` and `index` commands.
- Pydantic metadata model, JSON Schema, per-format extraction and a vendored
  ATT&CK ID list.
- Lightweight Sigma, YARA and Semgrep matchers plus a loopback-only Nuclei
  harness, so fixtures run without external engines.
- Safety scan for banned phrases, credential-shaped values and executable
  fixtures.
- Synthetic positive and negative fixtures for every rule.
- Documentation: README, local lab guide, ATT&CK coverage with gaps, review
  checklist, contribution guide, code of conduct and security policy.
- Open-source governance: maintainer-led governance, maintainer roster,
  release process, issue templates, Dependabot and pre-commit configuration.

### Security

- Tests block every non-loopback network connection with a socket guard.
- Nuclei tests bind to `127.0.0.1` on an ephemeral port only.
