# ROADMAP.md — defender-content-pack

The fastest of the five projects: M0–M3 can ship in a weekend.

---

## M0 — Foundation *(T-01, T-02)*

**Deliverables:** package, schema, CI, validation CLI, rule index generator.

**Exit gate**
- `contentpack validate` rejects an intentionally broken sample rule.
- Socket guard and safety scan pass.
- All checks green on an empty rules directory.

---

## M1 — First six rules *(T-03, T-04)*

**Deliverables:** 3 Sigma AI-app rules, 3 Sigma CI/secret rules, with synthetic fixtures.

**Exit gate**
- Every rule has positive and negative fixtures that pass.
- Every rule has ≥2 false positives, ≥1 reference, valid ATT&CK tag.
- No executable content in fixtures.

---

## M2 — Other formats *(T-05, T-06, T-07)*

**Deliverables:** 2–3 Semgrep rules, 2 YARA rules, 2 Nuclei templates.

**Exit gate**
- Nuclei tests use only a local loopback test server.
- YARA fixtures are plain text.
- All rules pass schema + safety scan.

---

## M3 — Docs & launch *(T-08, T-09, T-10)*

**Deliverables:** README, lab guide, coverage table, contribution guide, review checklist.

**Exit gate**
- A newcomer adds a valid rule following `CONTRIBUTING.md` alone.
- Coverage table honestly marks gaps.
- Launch checklist complete: license, disclaimer, safety notice, no guarantee language.

---

## M4 — Future *(unassigned)*

Rule translations; additional log sources; parity mapping between Sigma and Splunk/Elastic queries; community rule-of-the-month process.

---

## Dependency graph

```
M0 ──► M1 ──► M2 ──► M3 ──► M4
```
