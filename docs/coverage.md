# ATT&CK coverage

Mapped against the MITRE ATT&CK Enterprise list vendored in
`src/contentpack/attack_ids.txt`. ATT&CK is not an AI-specific framework, so
each mapping is the closest enterprise analog, not an exact equivalence.
MITRE ATLAS covers AI-specific behavior such as prompt injection
(AML.T0051); use both when triaging.

Reviewer: defender-content-pack contributors
Date: 2026-12-16

## Rule to technique map

| Rule | Format | ATT&CK | Why this mapping |
|---|---|---|---|
| `sigma-ai-001` | Sigma | T1056 | Untrusted text tries to capture/override model input handling; Input Capture is the closest enterprise analog for prompt injection. |
| `sigma-ai-002` | Sigma | T1059 | An agent invokes a command-capable tool after untrusted markup; the tool can reach an interpreter. |
| `sigma-ai-003` | Sigma | T1552 | A credential-shaped value appears in model input, where it can be stored or reused. |
| `sigma-ci-001` | Sigma | T1685 | A security step marked continue-on-error weakens or disables a defensive tool. |
| `sigma-ci-002` | Sigma | T1195.002 | A fork pull request runs with write permissions in the software supply chain. |
| `sigma-ci-003` | Sigma | T1552.001 | A credential-shaped value is written to a model response log, a credentials-in-files exposure. |
| `semgrep-ai-001` | Semgrep | T1548 | An agent with no effective tool allowlist can exceed its intended privilege boundary. |
| `semgrep-ai-002` | Semgrep | T1059.004 | User-controlled input reaches a Unix shell. |
| `semgrep-ai-003` | Semgrep | T1552.001 | A hard-coded key lives in source, a credentials-in-files exposure. |
| `yara-model-001` | YARA | T1565.001, T1059.006 | A model artifact carries execution markers, indicating stored-data manipulation and a Python execution path. |
| `yara-model-002` | YARA | T1565.001 | A chat template in a model artifact was modified to contain instruction-override text. |
| `nuclei-local-001` | Nuclei | T1133 | A debug service is reachable on the local host, an exposed remote-service analog. |
| `nuclei-local-002` | Nuclei | T1133 | An agent control panel is reachable without authentication, an exposed remote-service analog. |

## Gaps (honest)

These techniques are relevant to AI-era applications and have **no coverage
yet** in this pack:

| Technique | Gap |
|---|---|
| T1078 | Valid Accounts: no rule for stolen or over-broad agent/service credentials. |
| T1204 | User Execution: no rule for a user being tricked into running an agent action directly. |
| T1027 | Obfuscated Files or Information: the YARA rules catch a few markers, not obfuscation generally. |
| T1567 | Exfiltration Over Web Service: no rule for data leaving through an agent's HTTP tool. |
| T1686 | Disable or Modify System Firewall: no rule for firewall tampering around AI services. |
| T1700 | AI-Enabled Exfiltration: ATT&CK's AI-specific exfiltration technique is not covered. |

Coverage is a snapshot, not a claim of completeness. A rule that is not listed
here does not exist yet; adding one is a good first contribution.
