# Threat model

`agent-sanitizer` defends the boundary where untrusted text enters an
agent-driven pipeline (agent tool output, RAG retrieval, fetched web pages). It
is a detect/neutralize layer, not an enforcement boundary: it makes hidden
content visible-or-gone and surfaces exfil-shaped URLs, so the model and the
operator see the same thing. Egress controls remain your enforcement layer.

Five sanitization layers are documented below — invisible characters/ANSI (1),
hidden HTML (2), exfil URLs and confusable hosts (3), secret redaction (4, an
injected redactor) and injection filtering (5, an injected filter the caller
wires) — plus the entry points built on them: confusable folding,
instruction-file scanning, the user-prompt verdict and edit rehydration. All are
independent; use only the ones your ingress needs. The README's [entry-point
table](./README.md#entry-points) maps each to its import.

## Layer 1—invisible characters & ANSI (zero-dependency)

**What it removes**

| Category                   | Examples                                                                                                       | Why it’s a payload channel                                    |
| -------------------------- | -------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------- |
| Format chars (`Cf`)        | zero-width space/joiner, bidi overrides, Unicode **tag** chars                                                 | render blank but reach the model as bytes; tags smuggle ASCII |
| Variation selectors        | U+FE00–FE0F, U+E0100–E01EF                                                                                     | not `Cf`; a run encodes a hidden payload                      |
| Blank-rendering fillers    | Hangul fillers U+115F/1160/3164/FFA0, Braille blank U+2800, zero-width combining marks (`Mn`) U+034F/17B4/17B5 | render blank, not `Cf`, so a naive `\p{Cf}` strip misses them |
| Soft hyphen / interior BOM | U+00AD, interior U+FEFF                                                                                        | either can encode hidden instructions                         |
| ANSI / SGR escapes         | `ESC[…m`, cursor moves, OSC                                                                                    | repaint or hide what an operator reads in a terminal          |

**What it preserves**

- A **single leading BOM**; interior BOMs are stripped.
- **ZWNJ (U+200C) / ZWJ (U+200D)** in genuine linguistic context: between two
  letters of a script whose orthography requires them (Arabic-family cursive
  scripts by Joining_Type; every script with a Unicode virama, after a virama
  on a consonant), a ZWJ between a consonant and its following virama, or
  inside an emoji ZWJ sequence. The carve-out fires only when **both**
  neighbors belong to the context, and is disabled once the total invisible
  count crosses a scatter floor — over-stripping beats under-stripping.
- **An emoji glyph's own spelling** draws on no preserve budget: the VS16 on a
  text-default emoji, a ZWJ that UAX #29 GB11 keeps inside one grapheme, and a
  registered subdivision flag's tags. A VS15, a VS16 on an emoji-default base,
  and a ZWJ GB11 does not join stay metered.
  Residuals: one visible bit per text-default emoji, and about one hidden bit
  per adjacent pair of pictographs (an unregistered ZWJ like 😀‍😀 renders as two
  glyphs either way). Past the scatter floor all are stripped.
- **Blank fillers doing real work in their own script**: the Braille blank
  (U+2800) beside a real cell, a Hangul filler beside a real jamo/syllable. A
  _run_ of fillers fails the anchor and is stripped. They are denser in genuine
  text than joiners, so they get their own per-script allowance: one preserved
  blank per two visible anchor-script characters, above a floor. Past that
  ratio no blank of that script is preserved and all count as payload.
  Residual false positive: contracted (grade-2) Braille of mostly one-cell
  words approaches 1:1 and is stripped. Accepted; inherent to a density rule.

**Reassembly hardening.**

- Layer 1 iterates the {ANSI, invisible} composition to a fixed point (each can complete or separate the other's targets), then sweeps any residual raw ESC or C1 control (U+0080–U+009F). Input that outruns the iteration bound gets a carve-out-free strip of every invisible, sequence and introducer.
- The result carries no raw ANSI introducer for any input, and re-cleaning it reproduces it exactly (the idempotence the rehydrator's soundness gate assumes).
- One tokenizer decides what to splice and whether it was INERT (display-only SGR, or a lone 7-bit `ESC` that opened nothing), so stripper and warning cannot disagree. Inert sequences get a terse [note](#severity-warnings-vs-notes); cursor moves, erases, OSC strings, raw C1 introducers and an `ESC` that opened a CSI it never completed (`ESC[12 world` shows the human `orld`) keep the WARNING.
- All five ECMA-48 control strings (OSC, DCS, SOS, PM, APC) are consumed whole for ST (`ESC\` or U+009C) and BEL terminators and 8-bit C1 introducers; an _unterminated_ introducer is dropped through end-of-string (fail-closed).

## Layer 2—hidden HTML (remark/rehype)

For web/HTML ingress, splice out hidden **elements** — markup a human viewing
the rendered page cannot see:

- elements hidden by inline style: `display:none`, `visibility:hidden`,
  `content-visibility:hidden`, `opacity:0`, `filter:opacity(0)`, off-screen
  positioning, zero/negative sizes, `text-indent` off-screen, collapsing
  `clip`/`clip-path`/`transform:scale(0)`, white-on-white / transparent text,
  `overflow:hidden` with a zero dimension
- elements hidden by attribute: `hidden`. `aria-hidden="true"` is **not**
  spliced; it only removes an element from the accessibility tree.
- a hidden `<html>` or `<body>`: their attributes are read as a browser applies
  them, from every such tag wherever it sits, and everything the page shows is
  inside them. Their `overflow` is the viewport's, so `height:0;overflow:hidden`
  there hides nothing

Spliced ranges are replaced with a placeholder; **every byte outside a spliced
range is preserved verbatim** (no re-serialization). Unclosed hidden markup
extends to the end of the fragment (fail-closed for truncated input).

- `script`, `style`, `object`, `embed`, `iframe`, `svg`, `math`, `template`
  and `data:` URI resources are **reported, not removed**: the model may need
  to inspect their bodies.
- `<template>` content reaches a model reading the source and no human. It is reported, not spliced; its content is scanned like other markup (hidden elements and comments spliced, `<script>` reported, URLs read by Layer 3). Declarative shadow roots are reported too; an inherited hide on a host is judged through the root the parser attaches, and a slot given light-DOM children renders them, so its fallback is spliced. A `template` inside SVG/MathML is not reported (no template content).
- **Not modelled:** slot assignment. A hidden `<slot>` splices only itself, not the light-DOM children rendered through it.

HTML comments (`<!--…-->`, bogus `<!…>`/`<?…?>`) are spliced like hidden
elements. Comments are common in legitimate markdown (PR templates, marker
comments), so every Layer-2 splice is **round-trippable**: the placeholder
carries a content-addressed key (`[HTML comment removed #<key>]`, `[hidden HTML
removed #<key>]`, key = first 12 hex chars of the original bytes' SHA-256), the
result exposes the originals in `splices`, and the hook layer persists each
beside the reveal sidecar and restores it when the model writes the placeholder
back through Edit/Write. The model never sees the hidden content; the bytes are
never lost. Layer 3 scans the **original** text (comments included) for
exfil-shaped URLs.

## Layer 3—exfil URLs (detection only)

Report — never rewrite — URLs shaped to carry data off-origin in: markdown
links/images/definitions, bare URLs in prose (GFM autolink literals, also in
the text of a raw HTML block such as a `<div>`), every HTML/SVG URL attribute
in `src/url-attributes.mjs` (`src`, `href`, `xlink:href`, `srcset`/`imagesrcset`,
`ping`, `poster`, `object data`, form `action`/`formaction`, `meta refresh`, …),
CSS `url()` in `style` attributes and `<style>`, and the same inside HTML
comments and `<template>` content (reported as not auto-fetched). Schemes are
read by the WHATWG URL parser; `srcset` and `meta refresh` by ports of the HTML
Standard's parsing steps.

- suspicious query/fragment parameters (long base64/hex blobs, credential-shaped
  tokens), tuned to skip legitimately long request-signing / pagination /
  analytics parameters (`X-Amz-*`, SAS, `cursor`, `utm_*`, `gclid`, …)
- oversized or active-content (`text/html`, `image/svg+xml`, JS) `data:` URIs
- embedded `user:password@host` credentials
- unusually long query strings or fragments
- encoded-data blobs in a path segment
- off-origin form actions and `meta refresh` redirects
- `javascript:` / `vbscript:` targets

**Digest exemption (residual).** A value exactly one digest width of hex (32/40/56/64/96/128) under a generic parameter name reads as a fingerprint (`?v=<md5>`, ETag, git commit) and is not flagged; under a credential-shaped name it flags. A payload padded to one digest length rides under a generic name, buying 16 to 64 bytes per parameter. `flagDigestValues` drops the exemption at the cost of flagging real fingerprints. Layer 3 options only ADD detection; none turns a report off.

Each threat carries a `reason` and the destination `target`, never the
payload-bearing query/fragment (re-presenting it would hand the model the bytes
the finding is about). It also carries `autoFetched`, which drives its
[severity](#severity-warnings-vs-notes): `<img src>`, stylesheet `<link>`,
`srcset`, `ping`, form `action` and `meta refresh` exfiltrate on render; an
`<a href>` or markdown link cannot until the model follows it. A target whose
kind cannot be resolved is treated as auto-fetched (fail closed).

### Confusable hosts

A second, independent detector: a URL whose **host** looks like an ASCII name
(`аpple.com` with a Cyrillic а). It needs no suspicious query, so
`https://аpple.com/docs` is reported while the exfil check stays silent.

**Detect, never rewrite.** Folding a URL in model-facing text would launder the
attacker's `аpple.com` into the real `apple.com`. The URL stays byte-identical
and the finding names the deception.

**The rule** applies per DNS label, decoded from punycode with
`domainToUnicode`:

- **WARNING** — the label holds a non-ASCII code point, its whole TR39 skeleton
  is pure ASCII, and at least one code point is an **ASCII pretender**
  (`isAsciiPretender` in `src/confusables.mjs`: neither a combining mark nor a
  letter of a real Latin-script orthography). Same predicate as the fold gate.
  A label keeping an unmapped glyph after skeletoning (`россия` → `poccия`) is a
  real word, not a disguise.
- **NOTE, same-script** — the skeleton is pure ASCII only through letters of a
  real Latin orthography (U+00C0–U+024F, U+1E00–U+1EFF, none NFKC-folding to
  ASCII). Turkish `altın` is a word, not a disguise. The tier is per glyph, so
  `gıthub` lands here too: that recall cost is the price of not flagging
  Turkish. Cross-script glyphs (Cyrillic `а`), IPA/small capitals (`ɡ`, `ᴀ`) and
  fullwidth forms (`ａ`) keep the WARNING.
- **NOTE, unmapped glyph** — a token mixing Latin with another script that keeps
  an unmapped glyph. This is also what an ordinary word with one look-alike
  letter produces, so the evidence is thin.

A NOTE is quieter, never dropped: the output hook delivers every note to the
model's `additional_context` (the one exception is `INERT_ANSI_NOTE`, dropped
beside a warning).

Scored against `test/data/confusable-hosts.json`: zero findings across 66 real internationalized labels (Latin incl. Turkish/Azerbaijani/Vietnamese, Cyrillic, Greek, Han, Hiragana, Hangul, Arabic, Devanagari, Thai); every attack label at its declared tier.

**Known false negatives**, each pinned as a test:

- A label whose disguising glyph has no TR39 ASCII mapping (Cyrillic `м` in
  `мicrosoft`, Greek `ε` in `αρριε`).
- **ASCII-only look-alikes** (`Iodash`, `paypaI`, `rn` for `m`) are out of
  scope: both this rule and the fold gate open on a non-ASCII code point.
  Real npm/PyPI typosquats live here, but flagging `I` against `l` in general
  text is a precision catastrophe.
- A bare URL in text with no markdown link and no HTML tag: the Layer-2/3
  pre-gate skips the markdown parse, so the walk never runs. Widening the gate
  would tax every URL-bearing string. Where the gate does open, GFM autolink
  literals are covered.

## Layer 4—secret redaction (injected engine)

The threat is a credential in tool output (a `.env` cat, a failing curl, a CI
log) reaching a model that will paste it into the next tool call, a commit, or a
bug report.

- **No bundled detector.** Layer 4 is an injected
  `redact(text) => {text, found, note?} | null` callback on `./output`. The
  Claude Code plugin injects the Python engine from `agent-sanitizer[secrets]`
  (`python/agent_sanitizer/secrets/engine.py`) over a local daemon, installed by
  `plugin/scripts/provision-redactor.sh` at SessionStart.
- **A redactor fault follows the operator's posture.** A redactor that throws
  (daemon unreachable, engine error, spent budget) is rethrown from
  `sanitizeValue` as `CRITICAL: secret redaction failed …`, so unvetted text is
  never returned as vetted. The output hook answers it under
  `AGENT_SANITIZER_FAIL_OPEN` (`lib/hook-fault.mjs`): open by default (output
  reaches the model with an UNSANITIZED warning), withheld under `=0`.
  Accepted risk of the default: while the redactor is down, a credential in
  tool output reaches the model unredacted.
- **Lone surrogates** are normalized to U+FFFD before the redactor sees the
  text, so a secret split by an interposed surrogate cannot survive. Both
  redact-input paths share one normalizer.
- **Detection.** detect-secrets (bundled plugins plus gitleaks-sourced ones) is
  the single oracle, extended with a regex for unquoted `key=value`, PEM block
  collapse, cross-line reassembly, and exact-match redaction of caller-supplied
  env-var **values**. Each hit becomes `[REDACTED: <label>]`.
- **The engine reads no environment.** Env-var values, the invisible charset (from Layer 1's SSOT; raises if missing) and the web-ingress flag arrive through `RedactorConfig`. Values, not names: the daemon serves many sessions and must redact the _requester's_ keys.
- **Precision over recall.** UUIDs, digests, timestamps, versions, paths, public
  endpoint URLs, `$VAR` references, documentation placeholders and markdown code
  spans are filtered out before redaction; an env value shorter than
  `min_secret_len` (16) is a test stub. `web_ingress` disables the name-based
  benign skips for attacker-controlled text; `high_confidence` drops the fuzzy
  keyword/field-value detectors for source scans.
- **Reversible for editing, never for the model.** `redact_map` returns
  placeholder ↔ original pairs with offsets, used by `./rehydrate`. If the input
  already contains the reserved private-use sentinels it returns
  `{"unmappable": …}`.
- **Ordering.** Layer 4 runs after Layers 1–2, and re-runs on the post-deletion
  text whenever Layer 5 deletes a span. On `Bash.command` it runs before
  `sanitizeAuthoredContent`, which the confusable-folding soundness argument
  relies on.

## Model-authored writes (tool input)

`claude-hooks/lib/authored-content` scrubs what the model EMITS (file content, edits, notebook cells, command bodies), not what it reads.

- **Stego** (format characters, variation selectors) is stripped only when the volume can carry a message; incidental joiners are legitimate.
- **Terminal-control sequences** are stripped on sight: a cursor move, erase or OSC in a file is a latent bomb for the next `cat`, and in a command it spoofs what the user is shown.
- **Display-only SGR colour is preserved byte-for-byte.** Three shapes end the exception (each a model-sees/human-sees divergence): a CONCEAL parameter (`ESC[8m`); a foreground painted in its own background (`ESC[30;40m`) while a glyph goes by; a run of sequences with no rendering character between them. Conceal or a matching foreground still in force at end of text counts. Any one strips the whole field, and the prompt gate blocks on the same answer. The invisible verdict reads the de-ANSI'd view.
- Judged as a terminal reads: a default colour matches nothing, bold over a basic colour may render brighter, whitespace hides nothing; conceal is STATE (a later reveal/reset in the same sequence cancels it, an erase between sequences does not); extended-colour arguments are not parameters (`ESC[38;5;8m` is not conceal); zero-width separators between sequences are transparent, a space breaks the run. Block Elements (U+2580–U+259F) are judged across the whole text: one glyph repeated is styling, a second distinct one is a hidden channel.
- **Not covered:** a message spread thinly through legitimately coloured text (a sequence per line encoding a bit) is indistinguishable from styling. An unprovable payload costs a false negative; a wrong strip costs every colourized file its colour.
- Both protections run to a fixed point per field. A field still changing at the round bound gets Layer 1's carve-out-free strip; a field left byte-for-byte is reported untouched.

## Confusable folding (tool input)

`./confusables` folds look-alike glyphs in tool-call **input** fields (paths,
commands) to their ASCII canon, so a denied path/command spelled in homoglyphs
cannot bypass an ASCII deny rule (CVE-2025-54794 class).

Folding is gated per **token** (a maximal run of ASCII alphanumerics and
non-ASCII glyphs). A token folds only when both hold:

1. **Folding leaves it pure ASCII.** A token still holding an unmapped glyph
   could not match an ASCII deny target anyway.
2. **It is more than a lone non-ASCII glyph.** Single-glyph tokens are
   one-letter foreign words (Russian `с`, `о`, `у`, `а`), and no deny rule
   targets one character.

So `/etc/pаsswd` and all-Cyrillic `раѕѕwd` fold; `Привет`, `пароль.txt` and
`работа с файлом` pass untouched. The gate is per-token, never per-field: a
field-level "any prose → skip" rule would let an attacker disable folding by
appending one foreign word.

- **Known false positive:** a multi-letter foreign word made _entirely_ of
  mapped confusables (`сор` → `cop`, `со` → `co`) is indistinguishable from a
  disguised ASCII token and still folds.
- **Known false negative:** splicing one unmapped glyph into an all-confusable
  token switches its fold off. This buys nothing alone (the token cannot match
  an ASCII deny rule either); a filter reading the raw field closes it.

**Soundness assumes no later layer erases code points from the same field.** In
PreToolUse the fold runs _before_ `sanitizeAuthoredContent`, which does, so the
stage driver (`claude-hooks/lib/layer-pipeline.mjs`) re-runs both until the
input stops changing. If it never settles, the fail-open/closed posture decides:
open (default) proceeds with the last pass's sanitized input and a warning,
never the raw input; `AGENT_SANITIZER_FAIL_OPEN=0` holds the call for approval.
PreToolUse stage order:
`confusables` → `authored-content` → `rehydrate` → `layer2-rehydrate`.

**Declared tool scope.** `DEFAULT_FIELDS` names covered tools and fields;
`EXEMPT_TOOLS` / `EXEMPT_TOOL_PATTERNS` name exempt ones with a reason each:
`WebFetch.url` (folding would launder the attacker's host; the confusable-host
detector covers it), `WebSearch` and `Task` (free text no deny rule matches
byte-for-byte), `mcp__*` (server-declared schemas name no path field). An
unclassified tool fails the partition test in `test/confusables.test.mjs`.

The homoglyph engine defaults to `namespace-guard`, resolved **lazily** on the
first field with a non-ASCII glyph (its map costs ~29 ms to load on the
PreToolUse path). `{ scan }` overrides it; the Claude Code hook does, since the
plugin bundle ships without `node_modules`. This narrows a steganographic
channel; it is not an enforcement boundary.

## Instruction-file scanning

`./instructions` scans markdown that loads as model context (`CLAUDE.md`, `AGENTS.md`, `SKILL.md`, any `.claude` markdown; a **caller-supplied glob set**), which bypasses a tool-output sanitizer. It flags long invisible runs, decodes Unicode **tag** characters and zero-width **binary**, and catches scattered payloads below the long-run threshold. `cleanFile` strips in place and fails loud if a file cannot be rewritten or its realpath leaves the caller's `root`. Paths in reports and errors have invisible/control characters escaped.

Coverage is split to match how Claude Code loads files (`src/claude-context.mjs` holds the table of context KINDS):

- **SessionStart** (`scan-invisible-chars`): the launch set (project-root instruction files, the `CLAUDE.md` chain above it, root `.claude/` context subdirectories). O(depth), not O(tree).
- **InstructionsLoaded** (`scan-loaded-instructions`): each file the host names as it loads it (`eventNamed` rows: `CLAUDE.md` family, `.claude/rules`, including user-global `~/.claude`).
- **Everything else** (nested `AGENTS.md`, skills, commands, output-styles): the on-demand `CLAUDE_INSTRUCTION_GLOBS` whole-tree scan and the PostToolUse sanitizer on read.

Walk rules:

- Both walks skip `node_modules`, non-context `.claude/` children and nested worktrees (`contextScanExclude`, `src/repo-scope.mjs`).
- The whole-tree walk also skips git-ignored directories; **the launch walk does not**, since `.gitignore` is repo-controlled and would let a repo hide a planted `SKILL.md` from the one scan before the first tool call. Ignored FILES are never pruned (`CLAUDE.local.md`).
- `runGit` pins `core.fsmonitor=false`: git runs in the untrusted directory and a planted config could execute code.

**The lazy half cannot block** (the file is already in context). It strips the payload from disk and tells the model to treat what it read as untrusted. Auto-cleaning is confined to `CLAUDE_PROJECT_DIR`; ancestor and `~/.claude` files are shared with other projects, so they are reported and never rewritten.

**The lazy half is lost when** the host never wired `InstructionsLoaded` to `scan-loaded-instructions`, Claude Code is older than 2.1.69, or the hook is in `AGENT_SANITIZER_DISABLED_HOOKS`. PreToolUse reports the gap once per session, naming only the cause it could not rule out.

The host emits no event when nothing is announced, so the gate asks only whether something loads that `InstructionsLoaded` NAMES, with bytes in it (`announcedByInstructionsLoaded`; `USER_GLOBAL_EVENT_NAMED_GLOBS`). **Accepted false negative:** a repo whose announced files all sit in subdirectories (per-package `CLAUDE.md` under a root with only `AGENTS.md`, no user-global memory) gets no notice; a tool call touching such a directory is no evidence, since Claude Code loads the file after the call. The alternative is a false positive on every session launched outside a project.

`contextScopeContradiction` uses the event to falsify the context table, reporting context loading from a `.claude/` subdirectory the whitelist lacks, and an event-blind kind arriving through the event. Both require a host-chosen `load_reason` (an `@import` says nothing about scan reach). It is silent for unnamed paths and storage directories (`worktrees/`, `projects/`), and never widens the scan; the whitelist stays hand-maintained.

## User-prompt verdict

`./prompt` classifies a submitted prompt as **pass / pass-with-note / block** on
payload-capable invisible Unicode and ANSI. A prompt channel usually cannot
rewrite in place, so the only neutralization is to block. One carve-out: a
prompt whose only escape content is INERT (display-only SGR, and/or a 7-bit
`ESC` completing no sequence) passes with a note. The test gates on the 7-bit
ESC and the whole C1 block (U+0080–U+009F), so a C1-introduced cursor-move,
erase or OSC/DCS/SOS/PM/APC string is never mistaken for colour, and it judges
from what the Layer-1 strip actually removed, so a sequence that only
RECONSTITUTES during stripping is judged as what it becomes.

## Tool-output pipeline & Layer 5

`./output` runs Layers 1–4 over structured tool output, **preserving its
shape** (a harness given a shape-mismatched value silently shows the raw
output). Layer order: 1 → 2–3 → 4 → 5 → 4, the second Layer 4 a re-scan of what
Layer 5's deletions left.

- **Redactor failure.** A redactor that throws makes the pipeline rethrow; the
  caller's posture decides whether output is suppressed. `suppressToolOutput`
  replaces string leaves in place. An Anthropic **content block** is instead
  collapsed whole to `{ type: "text", text: … }`, because rewriting its `type`
  tag (or nested tagged unions: `citations`, `source`, `cache_control`) yields a
  block the API rejects with a 400 that replays on every later turn. A block is
  recognised only when its keys match that tag's schema exactly and each value
  has the field's shape; an ordinary object with a `type` field, or
  `{ type: "image", source: "https://…" }`, keeps the leaf-wise walk.
- **Accepted residuals:** paired blocks (`tool_use` ↔ `tool_result` and
  server-tool twins) are not recognised, since collapsing one orphans its
  partner (#398 stands for them); and depth/cycle truncation still substitutes a
  bare sentinel string for the subtree it cuts, because the walk cannot tell a
  content position from an ordinary array.
- **The secret layer is opt-in in the Claude Code hooks.** `secretsEnabled()`
  (`claude-hooks/lib/env-config.mjs`) reads `AGENT_SANITIZER_SECRETS_ENABLED=1`.
  Every secret-layer guarantee (Layer-4 redaction, rehydration, placeholder
  guards, the placeholder-write carve-out, SessionStart engine provisioning) is
  conditional on it. Unset, no redactor is spawned and no placeholders enter the
  model's view.
- **Layer 5 is a thin slot.** The injected filter returns **verbatim spans to
  delete**, never replacement text, so a compromised filter can only remove
  legitimate content. Every span is matched against the **original** text and
  deletions apply in one ordered pass, so one deletion cannot join kept regions
  into a match for a later span. A live second-LLM filter is the caller's to
  wire.
- **The filter's `warning` is a closed enum** (`FILTER_WARNING`: `spans-removed`
  / `filter-flagged` / `filter-error`); the library owns the string each code
  maps to. `warnings` reaches the model without re-running Layer 1, so
  free-text from a compromised filter would smuggle bytes. A value outside the
  enum makes the pipeline **throw**.

## Edit-repair / rehydration

The model's sanitized view diverges from disk, so an Edit `old_string` copied from it fails exact-match and a whole-file Write would persist a placeholder over the real secret. `./rehydrate` (offsets in `./view-map`) re-derives the view, locates `old_string`, maps it span-exact to disk bytes across placeholder expansion and stripped runs, and substitutes placeholders in `new_string` with the real secrets. Three invariants **fail closed**:

- **Never mis-anchor.** A call that does not re-clean to the span's view, matches multiple view locations, or cuts through a placeholder is **denied** with an instructive reason.
- **Never expose a secret this call rehydrated.** The would-be post-edit content is re-sanitized; if a secret this edit resolved would survive in the model's next view, the call is **denied**. **Accepted gap:** this runs only when the edit touches a placeholder; a relabel naming none (`password=` → `notes=`) is not covered, since simulating it on every relabel-adjacent edit would re-run redaction on every `Edit` and risk false denials.
- **Never trust the redactor's map unverified.** Each placeholder must occupy the view at its stated offset and splicing originals back must reproduce the cleaned bytes exactly (out-of-range and overlapping pairs caught). A failing map is **denied outright**, never thrown into fail-open: a validated-wrong map is evidence the engine is wrong, so neither a splice nor a raw pass-through can be vetted.

**MultiEdit is gated, not rehydrated.** Its edits apply sequentially, so span-exact mapping has no sound equivalent. It passes only when the sanitized view provably equals disk AND no edit carries a placeholder; otherwise it is **denied** with guidance to use single Edits. Pass-through would be a silent clobber and a character-extraction oracle.

**Whole-file Writes are re-anchored.** A Write to an existing file is diffed against the sanitized view (longest common prefix/suffix, snapped off placeholder and surrogate boundaries). Unchanged regions are restored to on-disk bytes (stripped runs and secrets included); the changed middle keeps the model's bytes (Layer-1 strips of _new_ text stay). Each restored region passes the Edit re-clean gate. On failure, a placeholder-free region falls back to the model's bytes (**fail open**); a placeholder-bearing region is **denied** (a misattributed anchor could graft secret bytes; not restoring persists placeholder text). An empty view (all-invisible file) is never restored.

File access and the redactor are injected via `io`; the package performs no I/O.

## Placeholder-clobber guards (hooks layer)

Rehydration covers only Edit/Write. A shell heredoc, `sed -i`/`tee` or MCP file tool persists a copied `[REDACTED…]` placeholder literally, and a Write that **drops** a secret line carries no placeholder at all. The Claude hooks close these, favoring precision (a false positive costs a sentence of context):

- **Grammar, not prefix.** Detection matches the exact grammar (`claude-hooks/lib/placeholder-grammar.mjs`, mirrored from `placeholders.py`, pinned by a contract test), never bare `[REDACTED`. It lives in the hooks layer so the pinned-engine bundle ships it immediately.
- **Advisory on non-rehydrated tools (context-only, never a verdict).** Bash/MCP/unknown-tool input carrying a placeholder gets PreToolUse context naming each distinct placeholder and its input field (capped). It cannot tell a write from a read, so it never blocks. Secret placeholders and the Layer-2 ones (keyed `[HTML comment removed #<key>]`, `[hidden HTML removed #<key>]`; un-keyed `[HTML unparseable — withheld]`) have separate advisories so the secret opt-in cannot silence the Layer-2 one. Never reconstruct a secret into content bound for an external service. Keyed splices name their `span-<key>.txt`; the un-keyed marker points at the reveal sidecar.
- **No direct substitution, no per-tool allowlist.** Splicing a secret into an MCP body publishes it, PreToolUse has no placeholder→secret map without a named owning file, and splicing Layer-2 originals into a shell command risks quoting/injection breakage.
- **On-disk tripwire (warning-only).** A `Read` whose RAW bytes already contain placeholder text warns that a write may have clobbered a secret. Reveal sidecars are excluded.
- **Clobber-by-omission confirm (`lib/secret-drop-guard.mjs`).** A Write to an existing **git-untracked** file whose redacted secrets vanish from the final content is denied once; re-issuing the identical Write confirms (a consumed-on-use, TTL-bounded `$TMPDIR` sentinel, not a human prompt). Tracked files, secret-free files, failed git probes and unmappable views skip the guard (fail open). **Accepted gap:** an uncommitted secret line on a tracked file; the committed content survives, and probing index-vs-worktree would trade precision for recall.

## Severity: warnings vs notes

Findings split into two tiers; the split is a security property, because a
banner that fires on every ordinary page teaches the reader to skip it.

| Tier        | Means                                                                                                                                                      |
| ----------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **WARNING** | This text is injection-shaped: something was hidden from a human reader, something a payload would have used was removed, or a secret was redacted.        |
| **NOTE**    | This happened, and here is how to look at it, but nothing about it is attack-shaped: incidental bytes, or content that was PRESERVED and merely described. |

The tier never changes what the pipeline **does**; the same bytes are stripped,
spliced and redacted either way. Only the banner differs.

Five decisions land at NOTE:

- **An incidental Layer-1 strip**: inert ANSI together with too few invisibles
  to spell anything. Both axes must be incidental.
- **A preserved scripting/resource tag** (Layer 2). The Layer-2 **splice** stays
  a WARNING.
- **An exfil-shaped URL that is not auto-fetched** (Layer 3).
- **A confusable host on thin evidence** (Layer 3; see
  [Confusable hosts](#confusable-hosts)).
- **The prompt gate's inert-escape carve-out** (see
  [User-prompt verdict](#user-prompt-verdict)).

Layer 4 (a redacted secret) and Layer 5 (a filter finding) are always WARNINGs.

The Layer-1 downgrade requires the caller to assert first-party ingress
(`sgrCarveOut` in `./output`, set for local tool output). Without it (the
`./sanitize` door, a fetched page, an MCP connector) Layer 1 stays loud however
few the bytes. `sgrNote` on a `./output` result means nothing rose above a note;
one warning anywhere clears it. `composeContext`'s `notes` option appends every
note after the WARNING text except the inert-ANSI one.

## Provisioned hook binary (supply chain)

The hooks can run from a self-contained executable built with `bun build --compile`, so a session with no node on `PATH` still sanitizes (`plugin/scripts/provision-hook-binary.sh`). It is the only path that fetches an executable over the network and runs it.

- **Anchor ships with the plugin.** `plugin/dist/hooks/hook-binaries.sha256` pins a digest per platform; SessionStart refuses and deletes any download that does not match, and the launcher degrades loudly through node.
- **The installed plugin is the `plugin-dist` branch, and no human reviews it.** `.github/workflows/plugin-dist.yaml` builds from a release tag, uploads binaries only after `sha256sum --check`, and pushes. Manifest and binaries come from one run, so the digest proves the download is what that run built, not that an independent rebuild agrees.
- **Who can write `plugin-dist`.** The workflow pushes fast-forward with `TEMPLATE_SYNC_TOKEN_ORG` (stock `GITHUB_TOKEN` if unset). A branch ruleset limits pushes to that identity plus admin bypass actors. The ruleset is repository configuration, not code here; `plugin-dist-ruleset.yaml` only detects its absence. Without it any collaborator with write access can ship code to every user. With it, residual writers are admins and anything that can run a workflow holding that secret (a workflow edited onto a branch can read it).
- **Manifest/bundle mismatch installs nothing.** The bake and the provisioner both check the manifest's `# bundle=` pin. A binary from an earlier release stays but loses its stamp; the launcher runs an unstamped binary only where no node is found.
- **Not covered: an attacker who can write `plugin-dist` or its workflow.** There is no signature; the manifest is trusted because it arrives with the plugin.
- **Not covered: re-verification at exec time.** The digest is checked once at install (re-hashing ~100 MB per call is too costly). Anything able to write inside `CLAUDE_PLUGIN_DATA` can run code in the session, so the directory and binary are mode 700. A user-owned data directory is assumed; shared or world-writable is unsupported.
- **V8's compile cache is also code.** `${CLAUDE_PLUGIN_DATA}/node-compile-cache` is mode 700 and gated by `trusted_dir` (owner-only write, else refused with a stderr line). No digest, none needed; nothing is fetched.
- **`trusted_dir` also gates** the provisioned redactor venv (else the client redacts through the shipped zipapp) and the degraded-warning marker root under `TMPDIR` (read only when this user owns it owner-write-only, so a squatted entry cannot pre-suppress the warning).
- **Session state** (InstructionsLoaded marker, invisible-char gate findings and ack, Layer-2 reveal spans) lives in `${CLAUDE_PLUGIN_DATA}/session-state`, mode 700, used only when owned by this user with no group/other write (`privateDirAt`). Otherwise it falls back to `$TMPDIR` and keeps the exposure: an OS temp cleaner can delete a live marker or findings, lifting the gate.
- **Opting out.** `AGENT_SANITIZER_HOOK_BINARY=0` never downloads or runs a binary; `AGENT_SANITIZER_COMPILE_CACHE=0` disables the cache; an operator's `NODE_COMPILE_CACHE` is used unchanged.

## Failure posture (`AGENT_SANITIZER_FAIL_OPEN`)

As Claude Code hooks these fail **open**: a hook that could not complete (no runtime, missing hook binary, corrupt bundle, package not loading, unparseable payload, a layer that threw) lets the action through with a warning in `additionalContext`. `AGENT_SANITIZER_FAIL_OPEN=0` (or `false`) restores fail-closed verdicts (block, ask, suppress).

**Carve-out.** When PreToolUse fails and a **write-shaped tool** (Write/Edit/MultiEdit/NotebookEdit) carries the `[REDACTED` prefix, the hook **refuses once**: with rehydration down, the placeholder would be persisted over the real secret. Re-issuing the identical call passes with a warning (immediately if the confirmation cannot be recorded). The same rule covers a placeholder that cannot be restored (missing Layer-2 span, unreadable target, map failing validation). The check is a package-free literal-string test.

- Releasing an unhinted Edit on a file whose map fails validation reopens the hidden-span probing oracle, at one refusal per distinct probe, while the redactor stays broken. An unhinted Write there skips the secret-drop guard; its message says any redacted secret it omits is removed.
- **Accepted gaps:** launcher-level failures never reach the check (the launcher cannot read the payload and always warns); `Bash` is excluded because command strings mention `[REDACTED` benignly far too often.

**The open default is not enforceable against content.** The payload author can compose several failures in the output hook: nesting depth that overflows the walk, a redaction budget exhausted by many secret-shaped leaves, a payload that blows the daemon's scan budget. Under the open posture a crafted tool response reaches the model verbatim, secrets included. The mitigation is the knob: `=0` closes all of it.

A **key collision** (two field names collapsing to one after Layer 1) is not a hook failure: both values are replaced **whole** by a marker (a shape-preserving walk would pass a colliding number or boolean verbatim). The field's JSON type changes (accepted; a duplicate name is off-schema) and the second field gets a disambiguated name so the field COUNT survives. A hostile connector can cost the model the colliding fields, never the whole output, under either posture.

- The trade is scoped to the Claude Code plugin. The library's fail-closed entry points are knob-blind (`failClosedFields` in `claude-hooks/pretooluse-sanitize.mjs`, `emitFailClosed` in `claude-hooks/sanitize-output.mjs`), so hosts wiring them directly (`test/downstream-parity.test.mjs`) keep strict semantics.
- The posture covers only the hook FAILING; a working sanitizer that found an injection blocks under both settings.
- An unknown `--hook=` mode (`hooks.json`/bundle mismatch) exits non-blocking with a stderr line by default, exit 2 under `=0`.
- The knob is read from the process environment, so anything that can set it (`.claude/settings.json` `env`, shell rc, `direnv`), including a prompt-injected agent with edit access, can unset it. `=0` is only as durable as the files carrying it.
- Ambiguous input still fails open at the detection level (precision over recall), a separate sense of the phrase.

## Linear-time guarantee

Every layer reads attacker-controlled text inside a hook the user waits on, so a cost blow-up is a denial of service. **Contract:** no entry point costs more than `n log n` (linear plus one sort where ranges arrive unordered: `foldConfusables`, `mergeRanges`); nothing may be quadratic.

- **Patterns, no clock.** `tests/test_redos_js_static_guard.py` runs regexploit over regexes that `scripts/extract-js-regexes.mjs` extracts from the TypeScript AST of every shipped `.mjs`. A runtime-built `RegExp(…)` must be statically resolvable or carry a written exemption, and none may read call-time data. Python twins: `tests/secrets/test_redos_static_guard.py`, `tests/secrets/test_regex_size_static_guard.py`. `pnpm lint` runs `eslint-plugin-redos` and `eslint-plugin-regexp` super-linear rules; `test/regex-recheck.test.mjs` checks runtime-compiled patterns with timeouts off.
- **Budgets, everything else.** `test/algorithmic-complexity.test.mjs` runs each entry point once over an adversarial input against a CPU ceiling at least 10x the linear cost (`assertUnderBudget`, `test/helpers/budget.mjs`; Python twins `tests/_budget.py`, `tests/secrets/test_algorithmic_complexity.py`). A quadratic overshoots; a constant-factor slowdown passes, by design. `test/hook-latency.test.mjs` bounds the three blocking hook paths per 256 KB call. All clock-reading tests use that helper (`test/real-clock-thresholds.test.mjs` enforces it).
- **Idioms:** anchor a tail scan or slice the tail first, never `[^x]*$`; spell alternatives disjointly (`\d+(?:\.\d+)?|\.\d+`); bound unbounded quantifiers and stitch chunks (`LONG_RUN_CHUNK_RE`); build rewritten strings once from pieces; bound recursive walks by depth and memo and thread the `Deadline`.

The guarantee is about COST, not verdicts: where a bound and a detection disagree (value too long, walk past `MAX_DEPTH`, spent deadline) the layer takes the false negative and says so.

## Benchmark (`test/injection-corpus.test.mjs`)

A self-authored, append-only payload corpus (no model in the loop; model-susceptibility suites such as AgentDojo need one). It scores that each concealment is **neutralized** and reported at the right tier, one vector per technique: Unicode tags, zero-width binary, variation-selector smuggling, ANSI hidden text, bidi override (all Layer 1); markdown-image exfil URL (Layer 3); homoglyph command (confusable folding, driven through the `namespace-guard` seam because `sanitize()` never reaches it).

- It pins the _observed_ verdict: a short bidi override is stripped and reported (`cf-format`) but not payload-shaped, so `classifyPrompt` passes it. A measured partial-coverage point.
- A benign twin asserts **zero** findings on preserved joiners, emoji sequences, non-Latin prose and long-but-benign opaque-token URLs, so the number is precision alongside recall.

INJECTION_REPORT=1 node --test test/injection-corpus.test.mjs` prints the
roll-up.
