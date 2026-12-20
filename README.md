# defender-content-pack

[![CI](https://github.com/nigamelastic/defender-content-pack/actions/workflows/ci.yml/badge.svg)](https://github.com/nigamelastic/defender-content-pack/actions/workflows/ci.yml)
[![License: DRL-1.1 | Apache-2.0 | CC-BY-4.0](https://img.shields.io/badge/license-DRL--1.1%20%7C%20Apache--2.0%20%7C%20CC--BY--4.0-blue)](LICENSE)

**Ready-to-use detection rules for AI-era apps.**

A free library of Sigma, YARA, Semgrep, Nuclei and CI checks for the threats
AI-assisted applications create: prompt-injection traces, over-permissioned
agents, exposed local endpoints, secrets in model calls, and CI checks that can
no longer fail the build.

**13 rules across 4 formats**, each with a plain-language description,
false-positive notes, references, a MITRE ATT&CK tag, and synthetic positive
and negative fixtures.

---

## Why this exists

Practitioners rank supply-chain attacks (93%) and prompt injection (90%) among
their top concerns, yet most feel underprepared. Community investment
priorities put better tooling and supply-chain security at the top. Content is
the fastest way to deliver value: a rule can be dropped into an existing SIEM or
pipeline today.

## What's inside

| Format | Location | Rules |
|---|---|---|
| Sigma | `rules/sigma/ai-app/`, `rules/sigma/ci/` | 6 |
| Semgrep | `rules/semgrep/` | 3 |
| YARA | `rules/yara/` | 2 |
| Nuclei | `rules/nuclei/` | 2 |

See [`CATALOG.md`](CATALOG.md) for every rule ID, title, level and ATT&CK tag.

## Quick start

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -e ".[dev]"

contentpack validate rules/
pytest -q
contentpack index --out CATALOG.md
```

The validator needs no network access: ATT&CK IDs are vendored.

## Using the rules

### Sigma

Load the YAML into your Sigma backend, or convert it with `sigma-cli`:

```bash
sigma convert -t splunk rules/sigma/ai-app/sigma-ai-001-prompt-injection-override.yml
```

### Semgrep

```bash
semgrep --metrics off --config rules/semgrep/ src/
```

### YARA

```bash
yara rules/yara/yara-model-001-python-execution-indicators.yar ./your-model-artifact.bin
```

### Nuclei - your own assets only

```bash
# The target must be a host you own. The bundled templates only check presence.
nuclei -u http://127.0.0.1:8000 -t rules/nuclei/nuclei-local-001-model-debug-endpoint.yaml
```

### CI checks

The Sigma CI rules detect weakened pipelines (a security step allowed to fail,
fork pull requests with write permissions, secrets in logs). The workflow in
this repository is the example to copy: it has read-only permissions and no
`continue-on-error` on a security step.

## Safety

**Only test systems you own.** The Nuclei templates are for your own assets,
and every test in this repository runs against synthetic data or a loopback
server.

- No scanning of third-party systems.
- No working exploits, weaponized payloads or malware samples.
- No claim that a rule guarantees detection. Rules are signals for a human to
  review.

Read the local lab guide in [`docs/lab-guide.md`](docs/lab-guide.md) before
running anything.

## What this pack does not do

- It does not guarantee detection or complete coverage.
- It does not replace a SIEM, EDR or an incident response process.
- It does not provide offensive or evasion content.
- It does not scan systems you do not own.

## Layout

```text
rules/
  sigma/ai-app/       prompt injection, agent tool use, secrets in prompts
  sigma/ci/           weakened CI checks, fork PR permissions, secrets in logs
  semgrep/            unsafe agent patterns in source code
  yara/               model file tampering indicators
  nuclei/             own-asset exposure checks (loopback in tests)
schema/               rule metadata JSON Schema
src/contentpack/      validator, catalog generator and safety scan
tests/                unit tests, samples and synthetic fixtures
docs/                 lab guide, ATT&CK coverage, review checklist
```

## Documentation

- [`docs/lab-guide.md`](docs/lab-guide.md) - local, synthetic lab exercises.
- [`docs/coverage.md`](docs/coverage.md) - ATT&CK mapping and honest gaps.
- [`docs/review.md`](docs/review.md) - rule review checklist.
- [`docs/releasing.md`](docs/releasing.md) - maintainer release process.
- [`CONTRIBUTING.md`](CONTRIBUTING.md) - how to add a rule.
- [`GOVERNANCE.md`](GOVERNANCE.md) - maintainer-led decision making.
- [`CHANGELOG.md`](CHANGELOG.md) and [`SUPPORT.md`](SUPPORT.md).
- [`SECURITY.md`](SECURITY.md) - private vulnerability reporting.

## Contributing

Read `AGENTS.md` first, then `CONTRIBUTING.md`. Claim one task or issue, write
the fixtures first, and keep every fixture inert. Participation is covered by
`CODE_OF_CONDUCT.md`.

## License

- Rules: Detection Rule License (DRL) where compatible; each rule records its
  license in metadata.
- Tooling in `src/` and `tests/`: Apache-2.0.
- Documentation: CC-BY-4.0.
