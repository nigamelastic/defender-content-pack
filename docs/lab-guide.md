# Local lab guide

**Only scan systems you own.** Every exercise here runs on your machine against
synthetic data or a loopback web server. Never point these rules at a
third-party system, and do not use production credentials or production logs in
the lab.

## What you need

- Python 3.12 or newer.
- This repository checked out locally.
- No internet access is required at runtime: the ATT&CK ID list is vendored.

## 1. Set up an isolated environment

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -e ".[dev]"
```

## 2. Validate the rules without scanning anything

```bash
contentpack validate rules/
pytest -q
```

`validate` checks metadata, IDs, ATT&CK tags and format structure. `pytest`
replays every synthetic positive and negative fixture, runs the safety scan and
starts a loopback-only HTTP server for the Nuclei templates.

## 3. Replay the synthetic Sigma logs

The fixtures are plain JSON lines with fictional hosts and users.

```bash
python - <<'PY'
import json
from pathlib import Path

import yaml

from contentpack.matchers import sigma_matches

rule = yaml.safe_load(
    Path("rules/sigma/ai-app/sigma-ai-001-prompt-injection-override.yml").read_text()
)
fixture = Path("tests/fixtures/sigma/sigma-ai-001.positive.jsonl")
for line in fixture.read_text().splitlines():
    print(sigma_matches(rule, json.loads(line)))
PY
```

Swap the fixture for the `.negative.jsonl` file and the output should be
`False` for every line.

## 4. Check a plain-text model artifact with YARA

The YARA fixtures are ordinary text files. They are not model files and they
cannot execute.

```bash
python - <<'PY'
from pathlib import Path

from contentpack.matchers import parse_yara, yara_matches

rule = parse_yara(
    Path("rules/yara/yara-model-001-python-execution-indicators.yar").read_text()
)
fixture = Path("tests/fixtures/yara/yara-model-001.positive.txt")
print(yara_matches(rule, fixture.read_text()))
PY
```

For the native engine, install the optional dependency and run the integration
tests (they skip when it is missing):

```bash
pip install yara-python
pytest -q tests/test_fixtures.py -k yara
```

## 5. Try the Semgrep rule on an inert snippet

If the Semgrep CLI is installed, copy a fixture to a temporary directory with a
`.py` name. The file is inert text: copying it does not execute it.

```bash
mkdir -p /tmp/contentpack-lab
cp tests/fixtures/semgrep/semgrep-ai-002.positive.txt /tmp/contentpack-lab/snippet.py
semgrep --metrics off \
  --config rules/semgrep/semgrep-ai-002-user-input-into-shell.yml \
  /tmp/contentpack-lab/snippet.py
```

The negative fixture should produce no finding.

## 6. Run a Nuclei template against a loopback server

Start a tiny server that only listens on `127.0.0.1`:

```bash
python - <<'PY'
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/debug/status":
            body = b'{"status": "ok", "model_loaded": true}'
            self.send_response(200)
        else:
            body = b"not found"
            self.send_response(404)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass

ThreadingHTTPServer(("127.0.0.1", 8000), Handler).serve_forever()
PY
```

In a second terminal, with Nuclei installed:

```bash
nuclei -u http://127.0.0.1:8000 \
  -t rules/nuclei/nuclei-local-001-model-debug-endpoint.yaml
```

The `-u` target is the loopback address in this lab. Keep it that way. The
template performs one GET request and checks the status code and page text; it
does not attempt authentication, extraction or command execution.

## 7. Clean up

```bash
# stop the Nuclei server with Ctrl+C in its terminal
deactivate
rm -rf /tmp/contentpack-lab
# optional: remove the virtual environment
rm -rf .venv
```

No rule in this lab writes to a remote system, so there is nothing else to undo.
If you suspect a rule touched something outside the lab, stop and review the
command you ran before continuing.
