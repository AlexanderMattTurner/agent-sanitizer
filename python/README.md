# agent-sanitizer (Python client)

Python bridge to the [`agent-sanitizer`](https://github.com/AlexanderMattTurner/agent-sanitizer) Node.js CLI. It shells out to the CLI instead of reimplementing it, so verdicts are byte-identical to the JavaScript.

## Requirements

Node.js (>= 22) on `PATH`. There is no pure-Python fallback.

`pip install agent-sanitizer` is enough: the wheel bundles a single-file build of the CLI, so no JS checkout or environment variable is needed.

To run against a checkout instead (e.g. unreleased `src/` changes), set `AGENT_SANITIZER_CLI` to its `bin/sanitize-cli.mjs`. Importing from a repo checkout finds the source CLI automatically.

## Usage

```python
from agent_sanitizer import sanitize

result = sanitize("untrusted text", html=True)
print(result.cleaned, result.found, result.warnings)
```

Other entry points (see the package docstring): `sanitize_text`, `classify_prompt`, `scan_instruction_files`, `clean_file`, and the long-lived `Sanitizer` worker.

## Secret redaction (`[secrets]` extra)

```bash
pip install "agent-sanitizer[secrets]"
```

Adds `agent_sanitizer.secrets`: detect-secrets plus custom detectors, benign-value skipping, cross-line reassembly, PEM collapse, and exact-match redaction of caller-supplied env-var values. It needs **no Node.js**; its only dependency is `detect-secrets`. A plain `import agent_sanitizer` never imports it. It shares `agent_sanitizer.invisible` with the parent package.

### In-process

```python
from agent_sanitizer.secrets import RedactorConfig, redact, redact_map

redacted, found = redact("aws_key = AKIAIOSFODNN7EXAMPLE")
# -> ("aws_key = [REDACTED: AWS Access Key]", ["AWS Access Key"])

# Secret values are passed in, never discovered.
cfg = RedactorConfig(host_cred_vars={"GH_TOKEN": "ghp_realtokenvalue123"})
redact("tok=ghp_realtokenvalue123", cfg)  # -> ("tok=[REDACTED: GH_TOKEN]", ["GH_TOKEN"])
```

### Rehydration map

`redact_map(text, config)` returns:

```python
{"text": "<redacted>",
 "pairs": [{"placeholder": "[REDACTED: …]", "original": "<secret>", "start": <int>}],
 "found": ["<type>", ...]}
```

Substituting each `original` at its `start` (a Unicode code-point offset into `text`) reconstructs the input exactly. U+E000 and U+E001 are reserved sentinels: input containing either is refused with `{"unmappable": "input contains reserved sentinel characters"}`.

### Daemon and one-shot

Both console scripts come with the extra and fail loudly if `detect-secrets` is missing.

- **`agent-secret-redactor`**: reads text on stdin, writes the redaction result as JSON on stdout. Re-registers detect-secrets plugins on every call (slow under load).
- **`agent-secret-redactor-daemon <socket-path>`**: Unix-socket server that configures plugins once at startup; a bound socket means ready. Wire format in both directions: 4-byte big-endian length prefix, then UTF-8 JSON, specified in `agent_sanitizer/secrets/data/redactor-protocol.json`. Every request field (`text`, `map`, `web_ingress`, `env_secrets`) is required. The response is the one-shot result, JSON `null` when nothing is redacted, or `{"error": …}` for a malformed request or scan failure. Failures are logged to `daemon.log` beside the socket.

## Versioning

Released in lockstep with the npm [`agent-sanitizer`](https://www.npmjs.com/package/agent-sanitizer): `agent-sanitizer==X.Y.Z` on PyPI and `agent-sanitizer@X.Y.Z` on npm come from the same commit.
