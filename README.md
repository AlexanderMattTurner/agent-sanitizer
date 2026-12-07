# `agent-sanitizer`

**Cleans untrusted text before your agent reads it.** Invisible Unicode, ANSI escapes, human-hidden HTML, confusable glyphs, look-alike hosts and exfil-shaped URLs are each handled by their own layer. Ships as a Claude Code plugin, a JS library, and a Python client.

```
/plugin marketplace add AlexanderMattTurner/agent-sanitizer
/plugin install agent-sanitizer@agent-sanitizer
/agent-sanitizer:enable-auto-update
```

Claude Code does not auto-update third-party marketplaces; `/agent-sanitizer:enable-auto-update` sets the same bit as `/plugin` → Marketplaces → `agent-sanitizer` → **Enable auto-update**, and refuses if the marketplace was never added. To update by hand: `/plugin marketplace update agent-sanitizer`, then `/plugin update agent-sanitizer@agent-sanitizer`. Fleet-wide enabling and the full hook/knob reference: [`plugin/README.md`](./plugin/README.md).

## Quick start

```js
import { sanitize } from "agent-sanitizer";

// Layer 1 (invisible chars + ANSI), zero heavy deps
const { cleaned, found, warnings, notes } = await sanitize(untrustedText);

// HTML layers for web ingress (lazy-loads ~200 ms of deps)
await sanitize(pageSource, { html: true });

// Layer 3 only: flag exfil-shaped URLs without rewriting (byte-faithful text, e.g. a diff).
// Implied by `html: true`.
await sanitize(diffText, { exfilScan: true });

// Also flag exact-digest-length hex values under generic parameter names
// (`?v=<md5>`). Default treats them as fingerprints. More false positives; for monitors.
await sanitize(logText, { exfilScan: true, flagDigestValues: true });
```

`sanitize` never throws and never silently drops content: any change comes with a `warnings` or `notes` entry. `cleaned` is the safe text (hidden HTML replaced by placeholders); `found` lists the category codes below.

## Entry points

Subpaths keep the HTML dependency opt-in. **Seam** is the callback you inject; `—` is a pure transform; `fs (direct)` does its own file I/O.

| Layer | Import                      | Purpose                                                                                                                                                                                                                                  | Seam                        |
| ----- | --------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------- |
| 1     | `/invisible`                | Strip zero-width, bidi, variation-selector and tag chars, plus ANSI/SGR escapes. Keeps ZWNJ/ZWJ for Arabic/Indic/emoji. Zero deps.                                                                                                       | —                           |
| 1     | `/layer1`                   | Layer 1 in one call: invisible and ANSI strips run to a fixed point, then a control-introducer sweep. `applyLayer1` leaves unpaired surrogates; `applyLayer1WellFormed` maps them to U+FFFD (what `/output` shows the model). Zero deps. | —                           |
| 2     | `/html`                     | Splice out HTML comments and elements hidden via `display:none`, off-screen, white-on-white or `hidden`; each splice leaves a keyed, round-trippable placeholder.                                                                        | —                           |
| 3     | `/html`                     | Detect exfil-shaped URLs (payloads in query/path, embedded creds, `data:`/`javascript:`, off-origin redirects) and confusable hosts (`аpple.com`). Reports only.                                                                         | —                           |
| —     | `/confusables`              | Fold look-alike glyphs in tool-call input (paths, commands) to ASCII. Gated per token, so non-Latin prose is untouched.                                                                                                                  | `scan` (optional)           |
| —     | `/instructions`             | Scan and auto-clean `CLAUDE.md`, `AGENTS.md`, `SKILL.md` etc.; decodes Unicode-tag and zero-width-binary payloads.                                                                                                                       | `fs` (direct)               |
| —     | `/prompt`                   | Classify a prompt as pass / note / block on payload-capable invisible/ANSI content (inert escapes get a note).                                                                                                                           | —                           |
| 1–5   | `/output`                   | Layers 1–4 over structured tool output, preserving shape. The Layer 5 slot takes a delete-only filter.                                                                                                                                   | `redact`, `filterInjection` |
| —     | `/rehydrate`                | Re-anchor a model Edit or whole-file Write composed from the sanitized view onto real bytes; gate MultiEdit on verified view==disk; deny anything ambiguous or secret-exposing.                                                          | `io`                        |
| —     | `/view-map`                 | Offset/text mapping between on-disk bytes and the sanitized view (Layer 1 deletions, Layer 4 redactions). No I/O; used by `/rehydrate`.                                                                                                  | —                           |
| —     | `/credential-names-matcher` | `credentialNameMatcher({ scope })`: does an env-var NAME hold a credential? `"trailing"` for a redactor, `"any-segment"` for an env scrub. Linear in name length.                                                                        | —                           |
| —     | `/credential-names`         | The credential-noun vocabulary as JSON (the file the Python package reads).                                                                                                                                                              | —                           |

Per-vector detail: [`THREAT-MODEL.md`](./THREAT-MODEL.md).

### `found` codes

Stable and machine-readable: branch on these, not on `warnings` prose.

| Code                  | Meaning                                                                                          |
| --------------------- | ------------------------------------------------------------------------------------------------ |
| `cf-format`           | Unicode format chars (`Cf`): zero-width space/joiner, bidi overrides, tag chars                  |
| `variation-selectors` | Variation selectors (U+FE00–FE0F, U+E0100–E01EF)                                                 |
| `blank-fillers`       | Blank-rendering fillers outside `Cf` (Hangul fillers, Braille blank, zero-width combining marks) |
| `ansi`                | ANSI/SGR escapes and other terminal control sequences                                            |
| `lone-surrogates`     | Unpaired UTF-16 surrogates                                                                       |
| `html-comments`       | HTML comments (incl. bogus `<!…>`/`<?…?>`) spliced out by Layer 2; recoverable via `splices`     |
| `hidden-html`         | Elements hidden via CSS/attribute (`display:none`, `hidden`, …) spliced out by Layer 2           |
| `exfil-urls`          | Exfil-shaped URLs (Layer 3; reported, not removed)                                               |
| `confusable-host`     | URL hosts that look like an ASCII name (`аpple.com`) (Layer 3; reported, not rewritten)          |
| `unscannable`         | Input nested too deeply for Layer 3; any URL in it is unvetted (reported as a warning)           |

### Warnings vs notes

On `sanitize` and `/output`:

- **`warnings`**: injection-shaped. Something was hidden from a human, a payload-capable char was removed, or a secret was redacted. Surface these.
- **`notes`**: not attack-shaped: a preserved `<script>` on a fetched page, a link whose URL merely looks exfil-shaped, or (in `/output` under `sgrCarveOut`) pasted terminal colour or a stray soft hyphen.

The tier does not change what is removed. `/output` also returns `sgrNote: true` when a result is note-only. Which finding lands where: [`THREAT-MODEL.md`](./THREAT-MODEL.md#severity-warnings-vs-notes).

### `FILTER_WARNING` codes (Layer 5)

The `filterInjection` seam may only request verbatim span deletions (`removeSpans`) and warn with one of these closed codes, never free text. Any other value makes `sanitizeText` throw. Spans are matched against the original text and applied in one pass; overlapping spans resolve first-match-wins.

| Code             | Meaning                                                                      |
| ---------------- | ---------------------------------------------------------------------------- |
| `spans-removed`  | The filter removed one or more verbatim spans it flagged as prompt injection |
| `filter-flagged` | The filter flagged the output as possible injection without deleting         |
| `filter-error`   | The filter reported a non-fatal internal error (a fatal filter throws)       |

## Secret redaction (Layer 4)

Opt-in. Set `AGENT_SANITIZER_SECRETS_ENABLED=1` in the environment Claude Code runs hooks with; unset, no redactor runs. Secrets in tool output are redacted locally by an injected engine (the plugin wires [`detect-secrets`](https://github.com/Yelp/detect-secrets); the library bundles none), and the model sees stable `[REDACTED…]` placeholders. Edits composed against the redacted view are re-anchored onto real bytes, and placeholders in new content resolve back to the real secrets (disk → tool input only). Ambiguous edits are denied. A write that would persist placeholder text over a real secret is refused once, even when the hook itself fails, and proceeds with a warning when re-issued.

## Claude Code plugin

Five hooks run on every session:

| Event                | `--hook=`                  | Does                                                                                                                                                            |
| -------------------- | -------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `SessionStart`       | `scan-invisible-chars`     | Scan and auto-clean instruction files loaded at launch (project `CLAUDE.md`/`AGENTS.md`, the `CLAUDE.md` chain above it, root `.claude/` rules, skills, agents) |
| `InstructionsLoaded` | `scan-loaded-instructions` | Scan every instruction file loaded later (subdirectory `CLAUDE.md`, path-scoped rules, `@import`, `~/.claude/`) from the bytes the load event carries           |
| `UserPromptSubmit`   | `sanitize-user-prompt`     | Block prompts with payload-capable invisible/ANSI chars; pasted terminal colour passes with a note                                                              |
| `PreToolUse`         | `pretooluse-sanitize`      | Fold look-alike glyphs in tool input to ASCII; strip stego/terminal control from model-authored fields; rehydrate redacted edits                                |
| `PostToolUse`        | `sanitize-output`          | Strip invisible chars and ANSI, splice hidden HTML, flag exfil URLs, redact secrets (if enabled)                                                                |

Only files inside the project are rewritten; a file shared with other projects (e.g. `~/.claude/CLAUDE.md`) is reported, not edited.

Costs: a few seconds on the first secret-shaped output, ~200 ms on the first web page, occasional over-redaction of credential-shaped text.

Env vars:

| Variable                                                | Effect                                                                                                                                                                          |
| ------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `AGENT_SANITIZER_SECRETS_ENABLED=1`                     | Turn on Layer 4 redaction and rehydration                                                                                                                                       |
| `AGENT_SANITIZER_OUTPUT_DISABLED=1`                     | Opt out of the output rewrites                                                                                                                                                  |
| `AGENT_SANITIZER_FLAG_DIGEST_VALUES=1`                  | Flag a digest-length hex value under a generic query/fragment parameter name (exempt by default; names that already say credential always flag; path segments are never exempt) |
| `AGENT_SANITIZER_FAIL_OPEN=0`                           | Block instead of failing open (see below)                                                                                                                                       |
| `_AGENT_SANITIZER_EXTRA_SECRET_VARS`                    | Comma-separated `[A-Z0-9_]` variable names added to the env-bound redaction set; a malformed entry throws                                                                       |
| `_AGENT_SANITIZER_TRACE`, `_AGENT_SANITIZER_TRACE_FILE` | Trace channel each hook announces itself on                                                                                                                                     |

Other `_AGENT_SANITIZER_*` variables (redactor daemon path/socket/timeouts, sanitize budget, Layer 2 reveal dir) are unstable internals; the supported surface is the `--hook=` CLI.

**Failure posture.** Hooks fail **open**: a hook that cannot run lets the action through with a warning the model and transcript both carry. With `AGENT_SANITIZER_FAIL_OPEN=0` the same failures block: prompts are blocked, permission asks name the cause, and tool output is withheld (the node hook substitutes `[output sanitizer unavailable — original output suppressed]`; `plugin/scripts/safe-launch.sh` also emits a top-level `decision`/`reason` pair telling the model any output still visible is unsanitized). With secrets enabled, a write-shaped call carrying `[REDACTED…]` text is refused once when the hook itself is broken; the exact re-issue proceeds with a warning. A plugin that never loaded is invisible, so confirm with `/plugin`. Neither posture changes what a sanitizer that ran decided (see `plugin/README.md`).

**Requirements.** `python3` on PATH for Layer 4 (the plugin ships and provisions the engine at SessionStart). `InstructionsLoaded` needs Claude Code 2.1.69 or newer. The plugin installs from the `plugin-dist` branch, built by CI from each release tag; on a checkout of `main`, run `pnpm install` (and `pnpm build:redactor` for the zipapp).

### Wiring hooks yourself

One entry per event (`PreToolUse`/`PostToolUse` also take `"matcher": "*"`), dispatching on `--hook=` with the names in the table above:

```jsonc
{
  "type": "command",
  "command": "node ./node_modules/agent-sanitizer/claude-hooks/plugin-hooks.mjs --hook=sanitize-output",
}
```

- **Wire all five.** `SessionStart` covers launch-time files and `InstructionsLoaded` covers later ones; without the second, a nested `CLAUDE.md` is scanned by nothing.
- Peer dependency `agent-control-plane-core` (`>=0.11.2 <1.0.0`): npm 7+ and pnpm install it; on Yarn classic, npm 6, `--legacy-peer-deps` or pnpm with `auto-install-peers=false`, add it yourself or every hook reports it unavailable.
- Layer 4 needs the Python engine: `pip install 'agent-sanitizer[secrets]'`, version-matched to the npm package. Without it `sanitize-output` passes secret-shaped output through with a warning, or suppresses it under `AGENT_SANITIZER_FAIL_OPEN=0`. Layers 1–3 still run.
- Layer 5 (second-model filtering) is not included; these hooks never supply `filterInjection`, so nothing calls a model or leaves the machine.
- `require.resolve("agent-sanitizer/claude-hooks")` gives the dispatcher path.

### Composing hook modules

Each module is a typed subpath; importing one runs no CLI and reads no stdin. The set is curated: anything unlisted throws `ERR_PACKAGE_PATH_NOT_EXPORTED`. The supported surface is the `--hook=` CLI, so these may change between minor versions.

```js
import {
  sanitizeText,
  evaluateToolOutput,
} from "agent-sanitizer/claude-hooks/sanitize-output";
import {
  lazyImport,
  makeDeadline,
} from "agent-sanitizer/claude-hooks/lib/hook-io";
```

<!-- exports-table: rows are asserted to equal package.json's ./claude-hooks* exports by test/claude-hooks-exports.test.mjs -->

| Subpath                                 | What it is                                                                                 |
| --------------------------------------- | ------------------------------------------------------------------------------------------ |
| `claude-hooks`                          | The `--hook=` CLI dispatcher every hook is spawned through (`plugin-hooks`)                |
| `claude-hooks/pretooluse-sanitize`      | PreToolUse orchestrator: invisible-char gate, confusable folding, stego strip, rehydration |
| `claude-hooks/sanitize-output`          | PostToolUse pipeline: Layers 1–4 over tool output, plus the host-extension bag             |
| `claude-hooks/sanitize-user-prompt`     | UserPromptSubmit verdict on payload-capable invisible/ANSI content                         |
| `claude-hooks/scan-invisible-chars`     | SessionStart scan of the instruction files that load at launch                             |
| `claude-hooks/scan-loaded-instructions` | InstructionsLoaded scan of each instruction file as Claude Code loads it                   |
| `claude-hooks/lib/hook-io`              | Shared hook I/O: the lazy-module registry, the CLI slot, deadlines, the hookgate marker    |
| `claude-hooks/lib/control-plane`        | Bridge to `agent-control-plane-core` and the shared judge-CLI transport                    |
| `claude-hooks/lib/authored-content`     | Stego + terminal-control stripping of the fields the MODEL authors (colour is kept)        |
| `claude-hooks/lib/env-config`           | The env-bound secret vocabulary the Layer-4 pre-gate and the redactor client share         |
| `claude-hooks/lib/invisible-alert`      | Cross-hook alert state for uncleanable invisible-char injection in instruction files       |
| `claude-hooks/lib/redactor-client`      | Client for the long-lived `agent-secret-redactor-daemon` (Layer 4's transport)             |
| `claude-hooks/lib/reveal`               | The Layer-2 sidecar that lets the model re-read what the HTML splice removed               |
| `claude-hooks/lib/secret-annotate`      | The cheap deterministic Layer-4 pre-gate checks around the daemon call                     |
| `claude-hooks/lib/trace`                | The opt-in structured trace channel every layer announces itself on                        |
| `claude-hooks/lib/hook-timing`          | The shared slow-hook budget, its measured windows and the notice they compose              |

`lib/hook-io` is exported because it must be shared, not copied: it owns the lazy-module registry and CLI-slot singleton, and two copies in one bundle double-fire the inlined CLIs.

**Host-extension bag.** An optional last argument on `sanitizeText`, `sanitizeValue`, `evaluateToolOutput`, `judgeSanitizeOutput` and `cliMain` (from `sanitize-output`). Omit it and every seam is inert. A callback that throws is not caught: it reaches the CLI's failure catch (warn and pass through, or suppress under `AGENT_SANITIZER_FAIL_OPEN=0`); wire `emitFailClosed` yourself to suppress regardless. `postText` does not run on object field names, since rewriting a key can collapse two fields into one.

| Field        | Runs                                                     | Does                                                                     |
| ------------ | -------------------------------------------------------- | ------------------------------------------------------------------------ |
| `postText`   | once per string **value** leaf, after Layers 1–4         | returns `{cleaned?, warning?}`; `cleaned` replaces the model-facing text |
| `redactNote` | on the pre-redaction text of a leaf that tripped Layer 4 | returns a note appended to that leaf's redaction warning                 |
| `audit`      | once per judged event carrying a tool response           | is handed the output the model will see, and its `session_id`            |
| `trace`      | on every exit, in place of the package's trace channel   | receives the engagement announcement                                     |

**Trace sink.** Each hook announces that it engaged, by default via `_AGENT_SANITIZER_TRACE` / `_AGENT_SANITIZER_TRACE_FILE`. Pass your own sink to replace (not supplement) that channel; it receives the same `TraceEvent` names and may throw freely. Its time is charged to the slow-hook notice's host-extension window.

```js
import { cliMain } from "agent-sanitizer/claude-hooks/scan-invisible-chars";
await cliMain({ trace: (event, fields) => myChannel.emit(event, fields) });
```

Where the sink goes: `cliMain({trace})` on `scan-invisible-chars`, `scan-loaded-instructions` and `pretooluse-sanitize`; the extension bag's `trace` on `sanitize-output`; `main(read, write, {trace})` on `sanitize-user-prompt`.

**Host overrides** (from `lib/hook-io` unless noted):

- `configureHookgateMarker(path)`: replaces the cold-start marker path derived from `CLAUDE_PROJECT_DIR`. Call before importing any hook module; `lib/control-plane` resolves the marker at module scope, so a later call warns on stderr and cannot steer the wait already started. The marker's first line is the setup pid. A second line `flock` (`SETUP_LOCK_DECLARATION`) declares the writer holds an exclusive `flock` for the whole install, and liveness is then judged by the lock; the writer must take the lock BEFORE the marker becomes visible, or waiters abandon a running install.
- `configureMissingPackageRemedy(text)`: replaces the default `pnpm install` remedy in every failure reason that takes no per-call remedy. A per-call remedy (including `MESSAGES.remedy`) still wins; `null` restores the default. Keep it under ~260 characters (300-char message budget).
- `configureEnvConfigSource({ minSecretLen, extraVars })` (from `lib/env-config`): replaces the placeholder floor and unions extra `[A-Z0-9_]` names into `envBoundSecretVars()`. Unset fields keep the package derivation; `null` restores it. A malformed source throws on first use, inside the consuming hook's failure catch.

## Library examples

```js
import { stripInvisibleWithReport } from "agent-sanitizer/invisible";
const { cleaned, found } = stripInvisibleWithReport(text); // found: ["variation-selectors"]

import {
  sanitizeHtml,
  detectExfil,
  checkExfilUrl,
  detectConfusableHosts,
} from "agent-sanitizer/html";
sanitizeHtml(pageSource); // { text, removed, warned } | null
detectExfil(pageSource); // [{ isImage, reason, target }] | null
checkExfilUrl(oneUrl); // reason string | null
detectConfusableHosts(pageSource); // [{ severity, description }] | null

import { normalizeConfusables } from "agent-sanitizer/confusables";
normalizeConfusables("Bash", { command: "/аpt update" }); // null | { updatedInput, normalized }
normalizeConfusables(
  "Bash",
  { command: "/аpt update" },
  { scan: (t) => myHomoglyphEngine.scan(t) }, // replaces the default namespace-guard engine
);

import {
  contextScanExclude,
  scanInstructionFiles,
  cleanFile,
} from "agent-sanitizer/instructions";
const { findings, skipped } = scanInstructionFiles(
  ["CLAUDE.md", "**/SKILL.md"],
  { cwd: projectDir, exclude: contextScanExclude(projectDir) }, // skips git-ignored dirs and nested worktrees; ignored FILES still scanned
);
// `skipped` = { file, reason }[] that could not be read: treat as unvetted.
// `root` is required: a rewrite whose realpath leaves it throws.
for (const { file } of findings)
  cleanFile(`${projectDir}/${file}`, { root: projectDir });

import { classifyPrompt } from "agent-sanitizer/prompt";
classifyPrompt(submittedPrompt); // { action: "pass" | "note" | "block", reason? }

import { sanitizeText } from "agent-sanitizer/output";
await sanitizeText(toolText, {
  html: isWebPage,
  exfilScan: isUntrustedIngress,
  redact: async (t) => myRedactor.redact(t), // -> { text, found, note? } | null
  filterInjection: (t) => mySemanticFilter(t), // -> { removeSpans, warning } | null; delete-only, warning is a FILTER_WARNING code
});

import { rehydrateRedacted } from "agent-sanitizer/rehydrate";
await rehydrateRedacted("Edit", toolInput, {
  readFile: (p) => fs.readFileSync(p, "utf8"),
  redactMap: (t) => myRedactor.map(t), // -> { text, pairs } | { unmappable }
  redact: (t) => myRedactor.redact(t), // -> string | null
}); // { updatedInput, context } | { deny } | null; a deny never exposes a secret
```

### Credential-name matching

Use the shared matcher rather than your own pattern: end-anchored matching misses `DEPLOY_TOKEN_ORG`, case-sensitive matching misses `npm_config__authToken`, and a plain alternation backtracks polynomially. `scope` is your choice: `trailing` for a redactor (must not mangle human-read text), `any-segment` for an env scrub (an unstripped credential leaks silently, an over-stripped one fails loudly).

```js
import { credentialNameMatcher } from "agent-sanitizer/credential-names-matcher";
const holds = credentialNameMatcher({ scope: "any-segment" }); // build once
holds("TEMPLATE_SYNC_TOKEN_ORG"); // true
holds("AWS_ACCESS_KEY_ID"); // false: an identifier, not a secret
```

```python
from agent_sanitizer.secrets import credential_name_matcher
holds = credential_name_matcher(scope="any-segment")
```

The raw vocabulary is published as data. Each noun's `uses` is `env-name` (variable NAME only) or `field-value` (also redacts what follows `noun = `; not used for `key` and `pat`, which stay name-only).

```js
import { createRequire } from "node:module";
createRequire(import.meta.url)("agent-sanitizer/credential-names").nouns;
// [{ parts: ["api", "key"], uses: ["env-name", "field-value"] }, …]
```

## CLI and Python

The JS is the single source of truth; non-JS callers use the bundled CLI. An `op` field selects the entry point (default `sanitize`). Bridged ops: `sanitizeText`, `classifyPrompt`, `scanInstructionFiles`, `cleanFile`; entry points that take a JS callback have no wire form. Bridged `scanInstructionFiles` skips `node_modules`, git-ignored directories and nested worktrees. Bridged `sanitizeText` runs Layers 1–3 only (no redaction, no injection filter) and never wires `sgrCarveOut`, so Layer 1 findings are never downgraded: `notes` carries only Layer 2/3 findings and `sgrNote` is `true` only when those were the whole story.

```sh
echo '{"text":"a​b"}' | npx sanitize-cli           # default op: sanitize
echo '{"op":"classifyPrompt","text":"…"}' | npx sanitize-cli
sanitize-cli --worker                              # newline-delimited, one response per line
```

The [`python/`](./python) client ([`python/README.md`](./python/README.md)) wraps every bridged op. The wheel ships a single-file CLI build, so `pip install` plus Node.js (>=22) on `PATH` is enough; `AGENT_SANITIZER_CLI` overrides the CLI path and a normal install never sets it. The first `html=True` call starts a shared worker (~200 ms HTML load once per process); Layer 1 calls stay one-shot. `persist=True/False` forces the mode; `shutdown_worker()` (also an `atexit` hook) stops it.

```python
from agent_sanitizer import sanitize, Sanitizer

sanitize(untrusted_text)          # Layer 1, one-shot
sanitize(page_source, html=True)  # HTML layers, warm worker reused
with Sanitizer() as s:            # own the worker's lifetime
    s.sanitize(page, html=True)
```

## Limits

The CLI and the Python worker reject any single request larger than `AGENT_SANITIZER_MAX_INPUT_BYTES` UTF-8 bytes (**default 10 MiB**) with a structured error. Set the variable in the calling process to raise or lower it.

## How this compares

ML classifiers (Lakera Guard, Prompt Guard, Rebuff, NeMo Guardrails) score a prompt's intent; PII redactors (Presidio) find personal data. Neither targets the byte-level hiding channel. They are complementary.

|               | `agent-sanitizer`                                                                       | Semantic classifier                                 | PII redactor                          |
| ------------- | --------------------------------------------------------------------------------------- | --------------------------------------------------- | ------------------------------------- |
| Catches       | Invisible chars, ANSI/SGR, hidden HTML, confusable glyphs/hosts, exfil-shaped URLs      | Malicious intent: jailbreaks, injected instructions | Names, emails, SSNs and other PII     |
| Decides by    | Deterministic parsing/regex over real tokenizer output; no model call                   | ML/LLM classification with a tuned threshold        | NER + pattern matching                |
| On ambiguity  | Fails open: false negative over false positive ([`THREAT-MODEL.md`](./THREAT-MODEL.md)) | Probabilistic; false positives block real prompts   | Depends on locale and entity coverage |
| Latency       | Pure JS, mostly zero-dep (`/html` lazy-loads ~200 ms once)                              | Network round-trip or a hosted local model          | Local, heavier NLP pipeline           |
| Reversibility | `/rehydrate` re-anchors edits from the sanitized view onto real bytes                   | Pass/block only                                     | N/A                                   |
| Non-JS        | Same verdicts via bundled CLI/worker; Python client included                            | Hosted API or Python SDK                            | Python-first                          |

## Security

What each layer does and does not defend against: [`THREAT-MODEL.md`](./THREAT-MODEL.md).
