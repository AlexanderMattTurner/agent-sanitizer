# Threat model

`agent-sanitizer` defends the boundary where untrusted text enters an
agent-driven pipeline (agent tool output, RAG retrieval, fetched web pages). It is
a detect/neutralize layer, not an enforcement boundary: it makes hidden content
visible-or-gone and surfaces exfil-shaped URLs, so the model and the operator
see the same thing. Egress controls remain your enforcement layer.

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

- A **single leading BOM** (a legitimate marker); interior BOMs are stripped.
- **ZWNJ (U+200C) / ZWJ (U+200D)** in genuine linguistic context: between two
  letters of a script whose orthography requires them (the Arabic-family
  cursive scripts by Joining_Type, and every script that owns a Unicode
  virama — Devanagari through Sinhala, plus Brahmi, Grantha, Javanese,
  Balinese, Newa and the rest — after a virama on a consonant), a ZWJ between
  a consonant and the virama after it (the Bengali RA with ya-phala, the
  Marathi eyelash RA), or inside an emoji ZWJ sequence.
  The carve-out fires only when **both**
  neighbors clearly belong to the context, and it is disabled once the total
  invisible count crosses a scatter floor—over-stripping beats under-stripping.
- **An emoji glyph's own spelling** draws on no preserve budget: the VS16 on a
  text-default emoji (❤, ⚠), a ZWJ that UAX #29's GB11 keeps inside one
  grapheme (🏳️‍🌈, 👨‍👩‍👧‍👦), and a registered subdivision flag's tags. A VS15, a
  VS16 on an emoji-default base, and a ZWJ GB11 does not join stay metered.
  Residuals: one visible bit per text-default emoji (VS16 or not), and about one
  hidden bit per adjacent pair of pictographs (an unregistered ZWJ like 😀‍😀
  renders as two glyphs either way). Past the scatter floor all are stripped.
- **Blank fillers doing real work in their own script**: the Braille blank
  (U+2800) beside a real cell, a Hangul filler beside a real jamo/syllable. A
  _run_ of fillers has only fillers for neighbors, so it fails the anchor and is
  stripped. Because U+2800 _is_ the word space of Unicode Braille and a Hangul
  filler completes a defective syllable, these are far denser in genuine text
  than joiners are, so they carry their own document-wide allowance—one
  preserved blank per two visible anchor-script characters, above a floor—rather
  than drawing on the joiner/selector preserve budget. The allowance is counted
  per script (a blank never anchors cross-script, so Korean prose must not fund
  a Braille channel). Past that ratio no blank of that script is preserved
  (never half-spaced) and all of them count as payload, which is the density an
  alternating `syllable filler …` channel needs. Contracted (grade-2) Braille
  sits closest to the boundary: alphabet wordsigns are single cells, so a
  passage of mostly one-cell words approaches 1:1 and is stripped like the
  channel—an accepted residual false positive inherent to a density rule, not a
  gap, and not worth widening the ratio to reach.

**Reassembly hardening.** The two passes feed each other in _both_ directions:
stripping an invisible char can reconstitute an ANSI escape its split had
hidden, and removing an ANSI sequence can make two invisibles adjacent that were
not—a joiner run the invisible pass treats as a payload channel rather than as
linguistic. One ANSI pass alone is already final: each token ends where a
terminal's parser ends it, and an introducer that the next one cancels is
removed with it, so no removal joins the remainder into a new sequence. Layer 1
does not run a fixed sequence of passes; it iterates the whole
{ANSI, invisible} composition to a fixed point (bounded, since each round
deletes at least one character), and only once that is stable does it sweep any
residual raw control introducer—7-bit ESC (U+001B) or any 8-bit C1 control
(U+0080–U+009F)—outright. Sweeping earlier would strand a hidden control as
visible text. Input that outruns the iteration bound—escapes hidden behind
selectors the carve-out keeps until each removal shrinks its budget—falls back
to a carve-out-free strip of every invisible, every sequence and every
introducer, so neither guarantee below depends on the bound; the carve-out is
given up only on input built to outrun it. The result
carries no raw ANSI introducer for _any_ input, and re-cleaning it reproduces
it exactly—the idempotence the Edit-repair rehydrator's soundness gate assumes.
One tokenizer answers every ANSI question (what to splice, and whether what was
removed was INERT—display-only SGR colour, or a lone 7-bit `ESC` that opened
nothing at all), so the stripper and the operator warning cannot disagree about
what a sequence is. That inert/injection-shaped split is one input to the
[severity tier](#severity-warnings-vs-notes) that keeps the warning worth
reading: a stray `ESC` sitting in a file is reported as a terse note, while
a cursor move, an erase, an OSC string, or a raw C1 introducer (which no
legitimate UTF-8 text carries, and which includes the DCS/SOS/PM/APC string
introducers) keeps the WARNING. An `ESC` that _opened_ a CSI it never completed
stays loud too: a terminal's CSI parser is stateful and keeps consuming what
follows until a final byte arrives, so `ESC[12 world` shows the human `orld`
while the model reads every word—the same model-sees/human-sees divergence a
complete sequence buys. All five ECMA-48 control strings—OSC (titles,
clickable-hyperlink URLs), DCS, SOS, PM and APC—are consumed as a
whole, for every terminator form—ST (`ESC\` or 8-bit C1 ST U+009C) and the
legacy BEL—and for the 8-bit C1 introducers (U+0090/0098/009D/009E/009F); an
_unterminated_ introducer is dropped through end-of-string (fail-closed), so no
string body survives to carry a payload. Every one of those bodies is
attacker-controlled text, which is why the introducer alone is not enough to
remove.

## Layer 2—hidden HTML (remark/rehype)

For web/HTML ingress, splice out hidden **elements** — markup a human viewing
the rendered page cannot see:

- elements hidden by inline style: `display:none`, `visibility:hidden`,
  `content-visibility:hidden`, `opacity:0`, `filter:opacity(0)`, off-screen
  positioning, zero/negative sizes, `text-indent` off-screen, collapsing
  `clip`/`clip-path`/`transform:scale(0)`, white-on-white / transparent text,
  `overflow:hidden` with a zero dimension
- elements hidden by attribute: `hidden` (`aria-hidden="true"` is **not**
  spliced — it removes an element only from the accessibility tree; a sighted
  human still sees it on the rendered page)
- a hidden `<html>` or `<body>`: their attributes are read as a browser applies
  them, from every such tag wherever it sits, and everything the page shows is
  inside them. Their `overflow` is the viewport's, so `height:0;overflow:hidden`
  there hides nothing

Spliced ranges are replaced with a placeholder; **every byte outside a spliced
range is preserved verbatim** (no re-serialization). Unclosed hidden markup
extends to the end of the fragment—fail-closed for truncated input.

Scripting/resource tags (`script`, `style`, `object`, `embed`, `iframe`, `svg`,
`math`, `template`) and `data:` URI resources are **reported, not removed**:
their bodies are page source the model may legitimately need to inspect.

A `<template>`'s content is a fragment the browser parses but never renders, so
instructions placed there reach a model reading the source and no human reading
the page. It is also where web components and client-side renderers keep their
UI markup, so the template is reported rather than spliced, and its content is
scanned like any other markup: a hidden element or comment inside it is
spliced, a `<script>` inside it reported, a URL inside it read by Layer 3. A
declarative shadow root (`shadowrootmode="open"`/`"closed"`) is reported too,
since one the parser fails to attach (a second root on one host, say) is an
ordinary inert template; its content is laid out in its host's box, so a flex
host blockifies it as it would a light-DOM child. An inherited hide on the host
(`visibility:hidden`, say) is judged through the root the parser attaches (the
first one, on a host `attachShadow` accepts), whose content inherits from the
host and never from the template's own attributes; a slot given light-DOM
children there renders them, so its fallback content is spliced. Slot
assignment is otherwise not modelled: a hidden `<slot>` splices only itself,
not the light-DOM children the browser renders through it. A `template` inside SVG or MathML (or an HTML
`template.x`) is not reported: it has no template content, so its children are
ordinary children and are scanned as such.

HTML comments (`<!--…-->`, and the bogus `<!…>`/`<?…?>` forms) are spliced
like hidden elements — a human viewing the rendered page never sees them. But
comments are also ubiquitous in _legitimate_ markdown/HTML (PR templates,
tooling marker comments), so a destructive splice corrupts real content: an
agent that reads a spliced body and writes it back persists the loss. Every
Layer-2 splice is therefore **round-trippable**: the placeholder carries a
content-addressed key (`[HTML comment removed #<key>]`, `[hidden HTML removed
#<key>]`, key = first 12 hex chars of the original bytes' SHA-256), the result
exposes the vetted originals in `splices`, and the hook layer persists each
original beside the reveal sidecar and restores it when the model writes the
placeholder back through Edit/Write. The model never sees the hidden content;
the bytes are never lost. A comment-borne injection is additionally covered by
Layer 3, which scans the **original** text (comments included) for
exfil-shaped URLs.

## Layer 3—exfil URLs (detection only)

Report—never rewrite—URLs in markdown links/images/definitions, bare URLs in
prose (GFM autolink literals, also in the text of a raw HTML block such as a
`<div>`), every HTML/SVG
URL attribute in `src/url-attributes.mjs` (`src`, `href`, `xlink:href`,
`srcset`/`imagesrcset`, `ping`, `poster`, `object data`, form
`action`/`formaction`, `meta refresh`, …), CSS `url()` in `style` attributes and
`<style>` elements, and the same again inside HTML comments and `<template>`
content, that are shaped to carry data off-origin. A URL inside a comment or an
inert template is reported as not auto-fetched: nothing there loads until a
reader or a script acts on it. A URL's scheme is read by the WHATWG URL parser,
and `srcset` and `meta refresh` by ports of the HTML Standard's own parsing
steps:

- suspicious query/fragment parameters (long base64/hex blobs, credential-shaped
  tokens), tuned to skip request-signing / pagination / analytics parameters
  that are legitimately long (`X-Amz-*`, SAS, `cursor`, `utm_*`, `gclid`, …)
- oversized or active-content (`text/html`, `image/svg+xml`, JS) `data:` URIs
- embedded `user:password@host` credentials
- unusually long query strings or fragments
- encoded-data blobs smuggled in a path segment (a beacon that avoids the query)
- off-origin form actions and `meta refresh` redirects
- `javascript:` / `vbscript:` targets

**The digest exemption, and the switch that lifts it.** A value that is
exactly one digest width of hex (32/40/56/64/96/128) under a generic parameter
name reads as a fingerprint, not a payload: a cache-buster `?v=<md5>`, an ETag,
a request id, a git commit, imgix's `?s=`. Under a name that already says
credential the same characters read as payload and still flag. That leaves a
residual, because the caller writing the URL picks the name: a payload padded to
exactly one digest length rides under a generic one, buying 16 to 64 bytes per
parameter. `flagDigestValues` moves the trade-off — it drops the exemption
entirely, at the cost of flagging every real fingerprint — for a caller whose
job is monitoring rather than presenting text to a model. Like every Layer 3
option it can only ADD detection; there is no switch that turns a report off.

Each threat carries a `reason` and the destination `target` (never the
payload-bearing query/fragment) — the finding is shown to the operator with the
target named and the payload withheld, since re-presenting the exfil payload in
the model's context would hand the model the very bytes the finding is about.

It also carries `autoFetched`, which is what its [severity](#severity-warnings-vs-notes)
turns on: an `<img src>`, a stylesheet `<link>`, a `srcset`, a `ping`, a form
`action` or a `meta refresh` exfiltrates the moment the content renders, with
nobody deciding anything, while an `<a href>` or a markdown link cannot until
the model chooses to follow it — and the sentence reporting it is precisely the
instruction not to. A target whose kind cannot be resolved is treated as
auto-fetched (fail closed).

### Confusable hosts

The same walk feeds a second, independent detector: a URL whose **host** is a
look-alike of an ASCII name (`аpple.com` with a Cyrillic а, all-Cyrillic
`раураӏ.com`). It is independent of the exfil-shape test above because a
homoglyph domain needs no suspicious query to be the whole attack —
`https://аpple.com/docs` is reported while the exfil check stays silent on it.

**Why detect and never rewrite.** The fold below rewrites confusables in tool
_input_; doing that to a URL in model-facing text would rewrite the attacker's
`аpple.com` to the real `apple.com`, laundering the deception into a name the
model then reports with confidence. Folding is sound only where the folded value
is matched against an ASCII deny target and the original bytes are re-derived.
Here the URL is left byte-identical and the finding names the deception.

**The rule** applies per DNS label, decoded from punycode with `domainToUnicode`
(the URL parser hands back the A-label, which is the punycode rather than the
deception). Its two tiers are evidential strength, not attack class — both
describe a host that resolves and both deceive the same reader; they differ only
in how certain the evidence is:

- **WARNING** — the label holds a non-ASCII code point, its _whole_ TR39
  skeleton is pure ASCII, and at least one of its code points is an **ASCII
  pretender** (`isAsciiPretender` in `src/confusables.mjs`): neither a combining
  mark nor a letter of a real Latin-script orthography. It claims to be an ASCII
  name it is not. That is the same argument the fold gate makes ("folds to pure
  ASCII"), gated on the same predicate, so the two inherit one precision story —
  a label keeping an unmapped glyph after skeletoning (`россия` → `poccия`) is a
  real word in its own script, not a disguise.
- **NOTE, same-script** — the skeleton is pure ASCII, but only through letters
  of a real Latin orthography: Latin-1 Supplement, Latin Extended-A/B
  (U+00C0–U+024F) or Latin Extended Additional (U+1E00–U+1EFF), none NFKC-folding
  to ASCII. Turkish `altın` reads as `altin` because the dotless `ı` skeletons to
  `i`, yet it is a word, not a disguise. The tier is per glyph, so `gıthub` lands
  here too: that recall cost is the price of not flagging Turkish, and the NOTE
  still reaches the model (see below). A cross-script glyph (Cyrillic `а`), an
  IPA or small-capital letter (`ɡ`, `ᴀ`) and a fullwidth form (`ａ`) stay
  pretenders and keep the WARNING.
- **NOTE, unmapped glyph** — the label carries a confusable in a token that
  mixes Latin with another script but keeps an unmapped glyph, so it reads as no
  ASCII name. That is the "unmapped glyph spliced in to suppress the strong
  rule" shape, and it is equally what an ordinary word with one look-alike
  letter produces, so the evidence is thin and the finding stays quiet.

**A NOTE is quieter, never dropped.** In the output hook every note reaches the
model's `additional_context`: alone when nothing rose above a note, after the
WARNING text when a warning co-occurs. The one exception is the inert-ANSI note
(`INERT_ANSI_NOTE`), dropped beside a warning because "these were colour codes"
adds nothing for a reader with a warning to act on. So a confusable host's "do
not fetch them" survives an unrelated zero-width strip on the same page.

Scored against `test/data/confusable-hosts.json`, which is the single source for
both halves: **zero findings** across 66 real internationalized labels spanning
Latin (including Turkish, Azerbaijani and Vietnamese), Cyrillic, Greek, Han,
Hiragana, Hangul, Arabic, Devanagari and Thai; every `sameScript` word at NOTE,
never WARNING; and every attack label caught at its declared tier. Recall alone
would reward a rule that flags everything, so the false-positive half is the
half that makes the number mean anything.

**Known false negatives**, each pinned as a test rather than left as a claim:

- A label whose disguising glyph has no TR39 ASCII mapping at all — Cyrillic `м`
  in `мicrosoft`, Greek `ε` in `αρριε`. Nothing marks it as a confusable, so
  there is no evidence to act on.
- **ASCII-only look-alikes** (`Iodash` for `lodash`, `paypaI`, `rn` for `m`) are
  declared out of scope, not missed by accident. Both this rule and the fold's
  gate open on a non-ASCII code point being present at all, and `paypaI` holds
  none, so the class cannot be expressed on either side. This is where the real
  npm/PyPI typosquats live — those registries are ASCII-only — but flagging `I`
  against `l` in general text is a precision catastrophe, and a detector nobody
  trusts is worse than no detector.
- A bare URL in text carrying no markdown link and no HTML tag: the Layer-2/3
  pre-gate skips the markdown parse entirely, so the walk never runs. Widening
  that gate would make every URL-bearing string pay the heavy parse, which is a
  cost for every consumer rather than a fix for this one. Where the gate does
  open, GFM autolink literals mean bare URLs _are_ covered.

## Layer 4—secret redaction (injected engine)

The threat is the reverse of the other layers: not attacker text reaching the
model, but a credential in tool output (a `.env` cat, a failing curl, a CI log)
reaching a model that will paste it into the next tool call, a commit, or a
bug report.

**The package bundles no detector.** Layer 4 is an injected
`redact(text) => {text, found, note?} | null` callback on `./output`, so the npm
package ships no secret engine and a host may supply its own. The Claude Code
plugin injects the Python engine from `agent-sanitizer[secrets]`
(`python/agent_sanitizer/secrets/engine.py`) over a local daemon;
`plugin/scripts/provision-redactor.sh` installs it at SessionStart.

**A redactor fault follows the operator's posture.** A redactor that throws —
unreachable daemon, engine error, spent budget — is rethrown from
`sanitizeValue` as `CRITICAL: secret redaction failed …` (`src/output.mjs`), so
the seam never returns unvetted text as if it were vetted. The output hook then
answers it like any other fault, under `AGENT_SANITIZER_FAIL_OPEN`
(`lib/hook-fault.mjs`, the one posture resolver, which has no per-hook override):
open by default — the output reaches the model with an UNSANITIZED warning, and
the operator's terminal names the redactor failure — and withheld under `=0`.
Accepted risk of the default: while the redactor is down, a credential in tool
output reaches the model unredacted. The alternative blocks every tool call on
an availability failure, which is what a deployment chooses with `=0`.

**Lone surrogates are normalized to U+FFFD before the redactor sees the text.**
A secret split by an interposed lone surrogate renders as contiguous to the
model but arrives broken at the redactor, so without normalization a
reconstituted secret survives redaction. Both redact-input paths share one
normalizer so they cannot drift.

**Detection.** detect-secrets is the single oracle — its bundled plugins plus
gitleaks-sourced ones for formats it lacks — extended with a regex
for the unquoted `key=value` shapes the keyword detector misses, PEM block
collapse, cross-line reassembly of a secret split across lines, and exact-match
redaction of caller-supplied env-var **values**. Each hit becomes
`[REDACTED: <label>]` and its label joins `found`.

**The engine discovers nothing about its environment.** Every
environment-specific input — which env-var values to redact, the invisible
charset, whether the text is web ingress — arrives through `RedactorConfig`; the
engine never reads `os.environ`. Passing values rather than names is
load-bearing for the daemon, which serves many sessions and must redact the
_requester's_ keys. The invisible charset is sourced from the same SSOT Layer 1
uses (and raises if that dependency is missing rather than silently using a
partial set): a key spliced with a code point one layer omits would otherwise
escape both.

**Precision over recall, deliberately.** Redacting a UUID, a content digest, a
timestamp, a version, a filesystem path, a public endpoint URL, a `$VAR`
reference, a documentation placeholder or a markdown code span would delete text
the model needed, so each is filtered out before redaction, and an env value
shorter than `min_secret_len` (16) is treated as a test stub rather than a key.
Two config switches move the trade-off where the context justifies it:
`web_ingress` disables the name-based benign skips for attacker-controlled text,
and `high_confidence` drops the fuzzy keyword/field-value detectors for source
scans, where secret-shaped names appear legitimately.

**Redaction stays reversible for editing, never for the model.**
`redact_map` returns placeholder ↔ original pairs with offsets, which
`./rehydrate` uses to re-anchor a model `Edit` composed from the redacted view
back onto the real bytes. If the input already contains the private-use
sentinels the map machinery reserves, it returns `{"unmappable": …}` rather than
risk mis-pairing a placeholder with the wrong secret.

**Ordering.** Layer 4 runs after Layers 1–2 have removed bytes, and is re-run on
the post-deletion text whenever Layer 5 deletes a span — a deletion can
reconstitute a secret the first pass never saw intact. On `Bash.command` it runs
before `sanitizeAuthoredContent`, which is the assumption the confusable-folding
soundness argument below relies on.

## Model-authored writes (tool input)

`claude-hooks/lib/authored-content` scrubs what the model EMITS — the file
content, edits, notebook cells and command bodies that get persisted or executed
— rather than what it reads. Two protections, with different gates. Stego
(format characters, variation selectors) is stripped only when the volume can
carry a message, because authored content is persisted and incidental joiners
are legitimate. Terminal-control sequences are stripped on sight: one cursor
move, erase or OSC string in a file is a latent bomb the next `cat` fires, and
one in a command spoofs what the user is shown as it runs.

Display-only SGR colour is the exception, and is preserved byte-for-byte. The
SGR grammar is closed — parameters and a final `m` — so it restyles visible text
and can do nothing else; stripping it costs a model the colourized fixture, TUI
golden file or prompt string it deliberately wrote, and buys no safety. Three
shapes end the exception, all of them the model-sees/human-sees divergence
rather than a display choice: a CONCEAL parameter (`ESC[8m`), which blanks the
text that follows for a human while its bytes stay readable to a model; a
foreground painted in its own background (`ESC[30;40m`) while a glyph goes by,
which hides it the same way; and a run of sequences with nothing that RENDERS
between them, which puts no glyph on the screen at all and is therefore
carrying data rather than colour. Conceal or a matching foreground still in
force when the text ENDS counts too: rendition outlives its bytes. Any one
strips the whole field, and the prompt gate blocks on the same answer. The
invisible verdict reads the de-ANSI'd view on both surfaces, since SGR bytes
render nothing and must not buy preserved joiners and selectors.

The colour match is judged only where unambiguous: a default colour matches
nothing, bold over a basic colour may render brighter, and whitespace hides
nothing. Block Elements (U+2580–U+259F) are judged across the whole text: in
matching colours each paints a solid cell, so one glyph repeated (a half-block
image's flat region) is styling, while a second distinct one is a hidden
channel.

All three are read as terminal semantics rather than token shapes, because a
reader that matches shapes is one encoding away from the wrong answer. Conceal
is threaded as STATE, so a reveal or reset later in the same sequence cancels it
(`ESC[8;28;31m` renders red and visible) while an erase between two sequences
does not. The parameters are read the way a terminal reads them, so an
extended-colour argument is never mistaken for a parameter — `ESC[38;5;8m` is
bright-black foreground, not conceal. And the run is counted over characters
that render, so a zero-width separator between two sequences is as transparent
here as it is to a terminal, while a space — which is what an ANSI-art colour
bar puts between its codes — breaks the run.

What that exception does NOT claim: a message spread thinly through
legitimately coloured text — a sequence per line, encoding a bit — is
indistinguishable from styling, and is left alone. That is the same bargain the
invisible-character thresholds strike, in the same direction: an unprovable
payload costs a false negative, while a wrong strip costs every colourized file
its colour.

Both protections run to a fixed point over each field rather than once each,
because they feed one another: removing an invisible character completes a
sequence that was incomplete when the terminal stage ran (`ESC[`⟨ZWSP⟩`2J`), and
removing a sequence makes invisibles adjacent that were not. A field still
changing at the round bound gets the same carve-out-free strip as Layer 1's
fallback rather than being written unfinished, and a field the strip leaves
byte for byte is reported as untouched, never as a rewrite.

## Confusable folding (tool input)

`./confusables` folds look-alike glyphs in tool-call **input** fields (paths,
commands) to their ASCII canon. A denied path/command spelled in homoglyphs (a
Cyrillic `а` for ASCII `a`) would not match an ASCII deny rule; folding closes
that cross-script bypass (CVE-2025-54794 class).

Folding is gated per **token** — a maximal run of ASCII alphanumerics and
non-ASCII glyphs, with every other ASCII character a boundary. A token folds only
when both hold:

1. **Folding leaves it pure ASCII.** The bypass requires the folded token to come
   out byte-equal to an ASCII deny-rule target, so a token that still holds an
   unmapped glyph after folding could not match one either way — skipping it
   forfeits no enforcement.
2. **It is more than a lone non-ASCII glyph.** A single-code-point token is a
   one-letter foreign word — Russian `с` (with), `о` (about), `у` (at), `а`
   (and), all mapped confusables and all among the most frequent words in the
   language — as readily as it is a disguised argument, and no deny rule targets
   a single character.

So `/etc/pаsswd` and an all-Cyrillic `раѕѕwd` still fold, while `Привет`,
`пароль.txt`, and `работа с файлом` pass through untouched. Without this gate the
layer transliterated ordinary Cyrillic and Greek text — a commit message, an
issue body, a filename — into garbage, which this repo weighs as the worse
failure.

The gate is per-token and never per-field: a field-level "any prose here → skip
the field" rule would let an attacker switch folding off for a whole command by
appending one foreign word.

**Known false positive:** a multi-letter foreign word composed _entirely_ of
mapped confusables — the Russian `сор` → `cop`, `со` → `co` — is by construction
indistinguishable from a disguised ASCII token, and still folds.

**Known false negative:** splicing one unmapped non-ASCII glyph into an otherwise
all-confusable token switches its fold off. It buys an attacker nothing on its
own — the unmapped glyph is still in the field, so the token cannot match an
ASCII deny rule either. A filter reading the raw field is what closes that, not
folding.

The soundness argument assumes no later layer erases code points from the same
field, which could remove an unmapped glyph the gate relied on after the decision
was made. In the PreToolUse hook the fold runs _before_ `sanitizeAuthoredContent`,
which does erase code points from the same fields, so the hook's stage driver
(`claude-hooks/lib/layer-pipeline.mjs`) re-runs both until the input stops
changing — the emitted input is one the fold has judged in its final form. If it
never settles the driver reports a fault and the hook's fail-open/closed posture
decides: open (the default) proceeds with the last pass's sanitized input and a
warning, never the raw input; `AGENT_SANITIZER_FAIL_OPEN=0` holds the call for
approval. PreToolUse stage order:
`confusables` → `authored-content` → `rehydrate` → `layer2-rehydrate`.

**Declared tool scope.** Which tools the fold covers is a partition, not a
fallthrough: `DEFAULT_FIELDS` names the covered tools and their fields, and
`EXEMPT_TOOLS` / `EXEMPT_TOOL_PATTERNS` name the ones deliberately left alone
with the reason each time — `WebFetch.url` because folding a URL launders the
attacker's host into the real one (the confusable-host detector above covers it
instead), `WebSearch` and `Task` because their fields are free text no deny rule
matches byte-for-byte, and `mcp__*` because a server-declared schema names no
field this package can call a path. A tool on neither side reads as
`undeclared`, which the partition test in `test/confusables.test.mjs` fails on —
so an unclassified tool is a reviewable line rather than the absence of one.

The homoglyph engine defaults to `namespace-guard` and is resolved **lazily**, on
the first field that actually carries a non-ASCII glyph — its map costs ~29 ms to
load and this module sits on the PreToolUse hook path, which pays module load on
every tool call. Pass `{ scan }` to override with another engine; the Claude Code
hook does, because the plugin bundle ships without a `node_modules` and reaches
its inlined copy through a registry instead. An all-ASCII field neither invokes
nor loads the scanner. This narrows a steganographic channel; it is not an
enforcement boundary (distinct code points would not match a deny rule anyway).

## Instruction-file scanning

`./instructions` scans the markdown that loads as model context (`CLAUDE.md`,
`AGENTS.md`, `SKILL.md`, any `.claude` markdown—a **caller-supplied glob
set**), which bypasses a tool-output sanitizer entirely. It flags long invisible
runs, decodes the two common smuggling encodings (Unicode **tag** characters →
ASCII, zero-width **binary**), and catches scattered payloads below the long-run
threshold. `cleanFile` strips the payload in place (Layer-1 strip), failing loud
if a contaminated file cannot be rewritten or its realpath lies outside the
caller's `root` (a directory symlink in the tree cannot carry the rewrite out of
it). File paths rendered into a scan report or model context, and the error
reasons that may quote them, have their invisible and control characters escaped,
so a hostile filename cannot carry a payload of its own.

As Claude Code hooks the coverage is split to match how Claude Code loads these
files, and `src/claude-context.mjs` is where the split is defined: one table of
context KINDS, each row naming what loads it and when.

- **SessionStart** (`scan-invisible-chars`) scans the launch set — the project
  root's own instruction files, the `CLAUDE.md` chain above it, and the root
  `.claude/` context subdirectories. O(directory depth), not O(tree).
- **InstructionsLoaded** (`scan-loaded-instructions`) scans each file the host
  names as it loads it: the rows marked `eventNamed` — the `CLAUDE.md` family
  and `.claude/rules` — wherever they sit, including the user-global `~/.claude`
  memory and rules that load into every session on the machine.
- **Everything else** — a nested `AGENTS.md`, a nested `.claude/` skill,
  command or output-style — is covered on demand by the whole-tree
  `CLAUDE_INSTRUCTION_GLOBS` scan (what the CLI walks) and by the PostToolUse
  sanitizer when a tool reads one. Covering those eagerly means the whole-tree
  walk at session start that this split exists to remove.

Both walks skip what git says is not the checkout's own source: `node_modules`,
the non-context children of a `.claude/` directory, and every nested worktree
(`contextScanExclude`, `src/repo-scope.mjs`). The whole-tree walk also skips the
directories git ignores wholesale; **the launch walk deliberately does not**.
`.gitignore` is repo-controlled, so honouring it there would let a repo hide a
planted `.claude/skills/…/SKILL.md` from the one scan that runs before the first
tool call — whereas anything the whole-tree walk skips is still scanned by
`scan-loaded-instructions` at the moment the host loads it. Ignored FILES are
never pruned in either walk: `CLAUDE.local.md` is gitignored by convention and
loads as model context at launch.

Asking git costs a subprocess inside the directory being scanned, and that
directory is the untrusted party here — git reads its `.git/config`, and
`ls-files` runs `core.fsmonitor` as a command to refresh the index, which
`safe.directory` does not cover for a planted config owned by the same uid.
`runGit` pins `core.fsmonitor=false` on every query so a scan of a hostile
checkout cannot become code execution.

The lazy half cannot block: the file is already in context when it fires, so its
neutralization is to strip the payload from disk (so no reload re-reads it) and
tell the model to treat what it just read as untrusted data. Auto-cleaning is
confined to `CLAUDE_PROJECT_DIR` in both — an ancestor file, or one under
`~/.claude`, is shared with every other project on the machine, so it is reported
through the cross-hook alert and never rewritten. Three things lose the lazy half
entirely: a host that never wired the `InstructionsLoaded` event to
`scan-loaded-instructions`, a Claude Code older than 2.1.69, which is the first
build that emits that event, and `scan-loaded-instructions` switched off in
`AGENT_SANITIZER_DISABLED_HOOKS`.
The PreToolUse gate reports the gap once per session rather than leaving it
silent. It checks the disable list and asks the session's own `claude --version`,
so the notice names only the cause it could not rule out: usually the wiring,
which only `/hooks` shows.

A fourth state is not one of them and is not reported as one: the host emits no
event when it has nothing to announce. The gate therefore asks not "does anything
load at launch" but "does anything load whose load `InstructionsLoaded` NAMES,
with bytes in it" — the `eventNamed` column of the same table, read through
`announcedByInstructionsLoaded` for the project's own tree and through
`USER_GLOBAL_EVENT_NAMED_GLOBS` for the user-global root, whose files carry no
`.claude` segment to classify by. A launch holding only an `AGENTS.md`, a skill
or an empty `~/.claude/CLAUDE.md` fires no event however the hook is wired, so
the missing scan there is evidence of nothing. The trade this accepts is a false
NEGATIVE: a repo whose announced instruction files all sit in subdirectories —
a monorepo of per-package `CLAUDE.md` under a root carrying only `AGENTS.md`, on
a machine with no user-global memory — gets no notice at all. A tool call that
touches such a directory is no evidence either: Claude Code loads the nested
file only after that call, so its PreToolUse runs before any scan could have.
Weighed against a false POSITIVE on every session launched outside a project,
which trains the operator to skip the notice everywhere.

That table is a claim about someone else's product, so the event that names a
loaded file is also what falsifies it. `contextScopeContradiction` checks every
path the hook is handed and reports two observations: context loading out of a
`.claude/` subdirectory the whitelist does not carry (the launch scan prunes
that directory, so every other file in it is unscanned), and a kind marked
event-blind arriving through the event anyway (the lazy scan reaches further
than the table, and this section, credit it with). Everything else is silent, in
both directions: a path the table does not name — an `@import` of arbitrary
markdown — reports nothing rather than guessing, and a directory it names as
storage (`worktrees/`, `projects/`) reports nothing because whitelisting storage
is the whole-tree walk again. Both observations also require a `load_reason` the
host chose itself: an `@import` names a file the user's own markdown pointed at,
which says nothing about what a scan would reach on its own. The
notice never widens the scan on its own — one load cannot tell a context
directory from an import target, and whitelisting the wrong one buys back the
startup cost this split removed — so the whitelist stays hand-maintained and the
notice's job is to put a stale entry in front of a person.

## User-prompt verdict

`./prompt` classifies a submitted prompt as **pass / pass-with-note / block** on
payload-capable invisible Unicode and ANSI. A prompt-submission channel usually
cannot rewrite the prompt in place, so the only neutralization is to block.
One carve-out: a prompt whose only escape content is INERT passes with a note —
display-only SGR color, and/or a 7-bit `ESC` that completes no sequence (a log
line cut mid-escape). Pasting colored terminal output is the common case, and
neither form can move the cursor, erase, or carry an OSC payload. The test gates
on both the 7-bit ESC (`U+001B`) introducer and the whole 8-bit C1 control block
(U+0080–U+009F)—not just the CSI byte (`U+009B`)—so a C1-introduced cursor-move,
erase, or OSC/DCS/SOS/PM/APC string is never mistaken for benign color; and it
judges from what the Layer-1 strip actually removed, so a sequence that only
RECONSTITUTES during stripping is judged as the sequence it becomes.

## Tool-output pipeline & Layer 5

`./output` runs Layers 1–4 over structured tool output, **preserving its shape**.
Layer order: 1 → 2–3 → 4 → 5 → 4, the second Layer 4 a re-scan of what Layer 5's
deletions left. Shape matters
(a harness that gets a shape-mismatched value silently shows the raw output).
Layer 4 (secret redaction) is an **injected** redactor: a redactor that throws
makes the pipeline rethrow rather than return an unvetted value, and the
caller's posture decides whether the output is suppressed. That
suppression (`suppressToolOutput`) replaces string leaves in place so the
placeholder still matches the tool's shape, with one exception it must make: an
Anthropic **content block** is collapsed whole to `{ type: "text", text: … }`
rather than walked, because rewriting the `type` tag (or a tagged union nested
under it — `citations`, `source`, `cache_control`) produces a block the API
rejects with a 400, and the invalid block then replays on every later turn, so
no retry clears it. A block is recognised only when its own keys match that
tag's schema exactly **and** each value has that field's shape, so an ordinary
object that merely carries a `type` field — or an `{ type: "image", source:
"https://…" }` record whose `source` is a URL rather than the block's object —
keeps the leaf-wise walk; only the enum-valued tag is preserved, never a string
from the block itself. Two residual cases are accepted rather than papered over.
A tag that PAIRS a block with another block (`tool_use` ↔ `tool_result`, and
their server-tool twins) is deliberately not recognised: collapsing one orphans
its partner, which is the same permanent rejection, so those keep the walk and
#398 stands for them. And the depth/cycle truncation still substitutes the bare
sentinel string for whatever subtree it cuts, block position or not — the walk
cannot tell a content position from an ordinary array from inside, and guessing
would rewrite ordinary arrays of strings into blocks. In the Claude
Code hooks the entire secret layer is **opt-in**: `secretsEnabled()`
(`claude-hooks/lib/env-config.mjs`) reads `AGENT_SANITIZER_SECRETS_ENABLED=1`,
and every secret-layer guarantee below — Layer-4 redaction, rehydration, the
placeholder guards, the placeholder-write carve-out, SessionStart engine
provisioning — is conditional on that knob being set; unset, no redactor is
spawned and no placeholders enter the model's view, because the layer's denies
and asks are friction an operator must ask for. Layer 5 is a
deliberately thin, safe slot: the injected filter returns **verbatim spans to
delete** (never replacement text), so even a compromised filter can only remove
legitimate content—it can never inject bytes into the model’s view. That removal
is bounded to the spans the filter actually named: every span is matched against
the **original** text and the deletions applied in a single ordered pass, so an
earlier deletion cannot join two kept regions into a match for a later span and
erase text neither span occurred in. A live second-LLM injection filter is the
caller’s to wire behind that contract.

The same "never inject" property governs the filter’s `warning`: it is a
**closed enum code** (`FILTER_WARNING`: `spans-removed` / `filter-flagged` /
`filter-error`), and the **library**—not the filter—owns the human-readable
string each code maps into `warnings`. This closes a seam the delete-only span
contract left open: `warnings` is concatenated into the model-facing context
**without** re-running Layer 1, so a compromised or prompt-injected filter that
could return free-text `warning` would smuggle attacker bytes straight to the
model. A filter that returns any value outside the enum makes the pipeline
**throw** (fail loud), exactly as an unrunnable Layer-4 redactor does—no
filter-supplied byte (span or warning) ever reaches the model’s view.

## Edit-repair / rehydration

Sanitizing the model’s view of a file makes that view diverge from disk: Layer 1
deletes invisible/ANSI runs, and Layer 4 replaces secrets with `[REDACTED…]`
placeholders. An Edit whose `old_string` was copied from that view then fails
exact-match, and a whole-file Write would persist the placeholder over the real
secret—so a sanitizer _without_ rehydration silently breaks editing.
`./rehydrate` (offset machinery in `./view-map`) re-derives the sanitized view,
locates the model’s `old_string` in it, and maps it span-exact back to the
on-disk bytes across both placeholder expansion and stripped invisible runs,
substituting placeholders in `new_string` with the real secrets. Two invariants
are load-bearing and **fail closed**:

- **Never mis-anchor.** Greedy deletion alignment is ambiguous when a stripped
  run abuts kept text it resembles; any call that does not re-clean back to the
  span’s view, matches multiple view locations, or cuts through a placeholder is
  **denied** with an instructive reason rather than edited at a guessed anchor.
- **Never expose a secret this call rehydrated.** Before rewriting, the
  would-be post-edit content is re-sanitized (Layer 1 + the injected
  redactor); if any secret THIS EDIT resolved from a placeholder would survive
  in the model’s next view (e.g. an edit whose `old_string`/`new_string`
  carries a placeholder and relabels a field the redactor no longer
  recognizes), the call is **denied**. This check only runs when the edit
  touches a placeholder — a relabel that never names one (e.g. `password=` →
  `notes=` with no `[REDACTED…]` in either string) is an accepted scope gap,
  not covered here: simulating full-file exposure on every relabel-adjacent
  edit would re-run redaction on every `Edit` call and risk false denials on a
  legitimate relabel in a large file. The secret flows disk → tool input only;
  the model’s next view is sanitized again.
- **Never trust the redactor’s map unverified.** The redactor’s map-mode output
  is validated before any splice: every pair’s placeholder must occupy the view
  text at its stated offset, and splicing the originals back must reconstruct
  the file’s cleaned bytes exactly — out-of-range and overlapping pairs are
  caught too. A map that fails either proof is **denied outright** — for every
  tool and hint state, stricter than the honest-unmappable arm — and never
  thrown into the host’s fail-open posture: unlike an engine reporting it
  cannot map, a validated-wrong map is affirmative evidence the engine is wrong
  about where this file’s secrets sit, so neither a splice nor a raw
  pass-through (the R1 hidden-span oracle) can be vetted against it.

MultiEdit is gated, not rehydrated. MultiEdit applies its edits sequentially,
each against the file state the previous edit produced, so the span-exact
view↔disk mapping done for a single Edit has no sound equivalent. It passes
through only when the file’s sanitized view provably equals disk AND no edit
carries a `[REDACTED…]` placeholder; every other case — a view that diverges via
redacted secrets or stripped invisible characters, an unmappable or defective
redactor map, or placeholder text aimed at a pristine file (the
foreign-placeholder rule) — is **denied**, with guidance to re-issue the changes
as single Edit calls, which _are_ rehydrated. The previous full pass-through was
both a silent clobber (the placeholder persisted over the secret) and a
character-extraction oracle.

File access and the redactor are injected via `io`; the package performs no I/O
of its own and bundles no secret engine.

**Whole-file Writes are re-anchored too.** A model that reads a file whose
legitimate content includes stripped characters (ANSI-colored logs, zero-width
runs, a lone surrogate) and writes it back would otherwise silently persist the
stripped version. Every well-formed `Write` to an existing file is diffed
against the sanitized view by position (longest common prefix/suffix, snapped
off placeholder and surrogate boundaries): the unchanged regions are restored
to their exact on-disk bytes — stripped runs and redacted secrets included —
while the genuinely-changed middle keeps the model's bytes (Layer-1 strips of
_new_ text stay stripped; that is the sanitizer working). Each restored region
passes the same re-clean soundness gate as an Edit span. On gate failure the
outcome follows the precision doctrine: a placeholder-free region falls back to
the model's bytes (**fail open** — the write merely loses stripped characters,
exactly the pre-restoration behavior), while a placeholder-bearing region is
**denied** (restoring at a misattributed anchor could graft secret bytes
wrongly; not restoring persists placeholder text over the secret — neither open
option is safe). An empty view (an all-invisible file, the archetypal
hidden-payload artifact) is never restored: a Write there is the model
replacing content it was told is suspicious, not echoing it back.

`MultiEdit` is a rehydration candidate but never re-anchored: its edits apply
sequentially, each against the result of the previous, which the span machinery
(one `old_string` against one static view) cannot model. A MultiEdit against a
file whose view equals disk passes through untouched (the common case); one
against a divergent file is **denied** with use-single-Edit guidance — an
unguarded pass-through there would be both a silent clobber and the same
extraction oracle the Edit path's hidden-span rule closes.

## Placeholder-clobber guards (hooks layer)

Rehydration re-anchors only Edit/Write, so every other write path — a shell
heredoc, `sed -i`/`tee`, an MCP file tool — persists a copied `[REDACTED…]`
placeholder literally, destroying the secret it stands for; and a Write that
simply **drops** a secret line never carries a placeholder at all. The Claude
hooks close these around the package's core, favoring precision (a false
positive costs a sentence of context, never a mangled input):

- **Grammar, not prefix.** Detection matches the exact placeholder language
  (`claude-hooks/lib/placeholder-grammar.mjs`, mirrored from the Python
  producer `placeholders.py` and pinned to it by a contract test), never the
  bare `[REDACTED` prefix — `grep "\[REDACTED"` and `[REDACTED…]` prose are
  not placeholders. It lives in the hooks layer, not the engine, so the
  plugin's pinned-engine bundle ships it immediately.
- **Doctrine at redaction time.** The Layer-4 warning that introduces
  placeholders into the model's view now states that they rehydrate only via
  Edit/Write — removing the information asymmetry that made the shell
  route-around an honest mistake.
- **Advisory on non-rehydrated tools (context-only, never a verdict).** A
  Bash/MCP/unknown-tool input carrying a placeholder gets PreToolUse context
  explaining the hazard. It cannot tell a write from a read, so it never
  blocks. The advisory **names what it found**: each distinct placeholder
  token and the dotted input field carrying it (capped, with an "and N more"
  tail). The two grammars have their own advisory each, so that the secret
  layer's env opt-in cannot also silence the Layer-2 one: the keyed splice
  placeholders (`[HTML comment removed #<key>]`, `[hidden HTML removed
#<key>]`) and the un-keyed `[HTML unparseable — withheld]` marker are
  mirrored from `src/html.mjs` into the hooks layer for the same bundle-pin
  reason as the redaction grammar. Each grammar carries its own recovery route:
  for a secret, use Edit/Write on the file that owns it, or have a shell
  command read the value from that file — and for content bound for an external
  service (a PR body, a comment) do **not** reconstruct the secret, since that
  publishes it. For a keyed splice placeholder, the advisory names the
  `span-<key>.txt` file holding the original bytes (Edit/Write restores it
  automatically); for the un-keyed unparseable marker there is no per-splice
  original, so it points at the reveal sidecar the sanitize-time warning named.
  Read either (untrusted), reconstruct the content, and re-issue the call
  without the marker.
- **No direct substitution, and no per-tool substitution allowlist.**
  Rehydrating placeholders into a non-Edit/Write input was evaluated and
  rejected in both grammars, so the advisory is the whole mechanism. Splicing a
  secret into an MCP body field would publish it to an external service —
  exfiltration by construction — and PreToolUse has no placeholder→secret map
  without a named owning file. Layer-2 placeholders ARE keyed, so
  marker→original is recoverable — but only Edit/Write substitutes it:
  splicing the stored bytes into a shell command or an arbitrary MCP payload
  risks quoting/injection breakage, and for the un-keyed unparseable marker
  there is no per-splice original to substitute at all.
- **On-disk tripwire (warning-only).** A `Read` whose RAW bytes — before this
  session's redaction — already contain placeholder text warns that an earlier
  write may have clobbered a secret. Detection rides the read, the one choke
  point every write path (including other agents) eventually crosses; reveal
  sidecars are excluded, since their bytes are redacted before persisting.
- **Clobber-by-omission confirm (`lib/secret-drop-guard.mjs`).** A Write to an
  existing, **git-untracked** file (no git recovery path — `.env` and its kin,
  or a file outside any repository) whose redacted secrets vanish from the
  final, post-rehydration content is denied once with the reason; re-issuing
  the identical Write confirms and passes. The confirmation is the model's
  deliberate retry — never a human permission prompt — held as a
  consumed-on-use, TTL-bounded sentinel (keyed to path + content + the dropped
  values) in `$TMPDIR` via the same squat-resistant helpers as the invisible-char
  gate. Tracked files, secret-free files, failed git probes and unmappable
  views all skip the guard (fail open). "Tracked" approximates "recoverable":
  an uncommitted secret line on a tracked file is an accepted gap — the
  committed content survives, and probing index-vs-worktree state would trade
  precision for recall.

## Severity: warnings vs notes

Findings come back split into two tiers, and the split is a security property in
its own right — a detector whose banner fires on every ordinary page teaches its
reader to skip the banner, and then the one that mattered scrolls past with it.

| Tier        | Means                                                                                                                                                      |
| ----------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **WARNING** | This text is injection-shaped: something was hidden from a human reader, something a payload would have used was removed, or a secret was redacted.        |
| **NOTE**    | This happened, and here is how to look at it, but nothing about it is attack-shaped: incidental bytes, or content that was PRESERVED and merely described. |

The tier never changes what the pipeline **does**. The same bytes are stripped,
spliced and redacted either way, and a note is still reported — all that rides on
it is which banner the operator sees. That asymmetry is why a note is the right
answer whenever the evidence is thin: an under-loud true finding is still
delivered, while an over-loud false one costs the channel its credibility.

Five decisions currently land at NOTE:

- **An incidental Layer-1 strip** — inert ANSI (display-only SGR colour, or a
  lone `ESC` that opened nothing) together with too few invisible characters to
  spell anything. Both axes must be incidental; a cursor move, an erase, an OSC,
  a raw C1 introducer or a payload-length run of invisibles keeps the WARNING.
- **A preserved scripting/resource tag** (Layer 2) — nothing was removed and
  nothing was hidden, and a `<script>` is on essentially every page ever fetched.
  The Layer-2 **splice** stays a WARNING: those bytes were invisible to a human
  reading the rendered page.
- **An exfil-shaped URL that is not auto-fetched** (Layer 3) — see above.
- **A confusable host on thin evidence** (Layer 3) — a same-script orthographic
  letter or a kept unmapped glyph; see [Confusable hosts](#confusable-hosts).
- **The prompt gate's inert-escape carve-out**, which predates the tier and is
  the same judgement (see [User-prompt verdict](#user-prompt-verdict)).

Layer 4 (a redacted secret) and Layer 5 (a filter finding) are always WARNINGs.

The Layer-1 downgrade is gated on the caller asserting first-party ingress
(`sgrCarveOut` in `./output`, set for local tool output). Without it — the
`./sanitize` door, a fetched page, an MCP connector — Layer 1 stays loud however
few the bytes, because that is the channel where a hidden character was _put_
there. The `sgrNote` flag on a `./output` result means "nothing here rose above a
note", so a caller can show the quiet line instead of the banner; one warning
anywhere in the walk clears it. That changes what leads, not what is said:
`composeContext`'s `notes` option appends every note after the WARNING text
except the inert-ANSI one.

## Provisioned hook binary (supply chain)

The hooks can run from a self-contained executable compiled with
`bun build --compile`, so a session whose `PATH` has no node at all still
sanitizes (see `plugin/scripts/provision-hook-binary.sh`). That is the
product's only path that fetches an executable over the network and later runs
it, so what anchors its trust is worth stating exactly.

- **The anchor travels with the plugin, not on the wire.**
  `plugin/dist/hooks/hook-binaries.sha256` ships in the installed plugin, and the
  SessionStart provisioner refuses to install any download that does not hash
  to the digest it pins for that platform. A compromised or substituted release
  asset alone therefore cannot be installed: it fails the comparison, is
  deleted, and the launcher keeps degrading loudly through node.
- **The installed plugin is the `plugin-dist` branch, and no human reviews it.**
  `.claude-plugin/marketplace.json` installs from `plugin-dist`, whose commits
  `.github/workflows/plugin-dist.yaml` writes: it checks out a release tag (a
  `main` commit that went through review and the required checks), builds the
  bundle, the zipapp, the generated shell libs and the manifest, compiles the
  binaries, uploads them only after `sha256sum --check` against that manifest
  passes, and then pushes the build. The manifest and the binaries come from the
  same run, so the digest proves the download is what that run built — not that
  an independent rebuild agrees. What the user runs is therefore exactly as
  trustworthy as whatever can write `plugin-dist`.
- **Who can write `plugin-dist`.** The workflow pushes with
  `TEMPLATE_SYNC_TOKEN_ORG` (the stock `GITHUB_TOKEN` where that secret is
  unset), and the push is fast-forward only. Pushes are restricted to that
  identity by a branch ruleset on `refs/heads/plugin-dist` blocking creation,
  update, deletion and non-fast-forward for everyone but the repository's admin
  bypass actors. That ruleset is repository configuration, not code in this
  tree, so nothing here creates it; `plugin-dist-ruleset.yaml` only detects
  its absence, failing daily and on any marketplace change while no active
  `update` rule covers the branch. Without it, any collaborator with write
  access can push the branch and ship code to every installed user. With it, the residual writers are the
  admins and anything that can run a workflow holding that secret — a workflow
  edited onto a branch of this repository can read it, so write access to the
  repository still reaches `plugin-dist` through Actions, as it reaches `main`'s
  release path.
- **A manifest that disagrees with its bundle installs nothing.** The bake
  refuses to stage a manifest whose `# bundle=` pin is not the bundle it built,
  and the provisioner compares its own bundle against that pin and refuses on a
  mismatch, so a hand-rebuilt bundle beside an older manifest degrades to the
  node path rather than running a binary that is not the code the install ships.
  A binary provisioned under an earlier release stays installed but loses its
  install stamp, and the launcher runs a binary whose stamp does not name the
  shipped manifest only on a host where no node is found — there an older
  sanitizer still beats an unsanitized call.
- **Not covered: an attacker who can write `plugin-dist`, or the workflow that
  writes it.** There is no signature; the manifest is trusted because it arrives
  in the same commit as the rest of the plugin. Rewriting it is rewriting the
  plugin, which is outside this boundary.
- **Not covered: re-verification at exec time.** The digest is checked once, at
  install. The launcher then execs
  `${CLAUDE_PLUGIN_DATA}/hook-binary/agent-sanitizer-hooks` on every hook
  invocation without re-hashing it — that would cost a ~100 MB read per tool
  call. Anything able to write inside `CLAUDE_PLUGIN_DATA` can therefore run
  code in the session, which is why the provisioner creates that directory mode
  700 and installs the binary mode 700. A user-owned data directory is the
  assumption; a shared or world-writable one is not supported.
- **A second artifact under that directory is loaded as code: V8's compile
  cache.** The launcher points node at
  `${CLAUDE_PLUGIN_DATA}/node-compile-cache` so the hook bundle is compiled once
  per install instead of once per tool call. V8 does not treat a code cache as
  untrusted input, so those files are code the session runs, exactly like the
  binary above. The launcher creates the directory mode 700 and gates it with
  `trusted_dir` — the same owner-only-write property, refused with a line on
  stderr when the directory does not hold it — so the same user-owned data
  directory is the assumption here too. It carries no digest and needs none:
  anything able to write there can already run code per the bullet above. Nothing
  is fetched for it, so it adds no supply-chain surface.
- **The same gate covers everything else the launcher takes from a shared
  location.** The provisioned redactor venv (`${CLAUDE_PLUGIN_DATA}/venv` and its
  `bin/`, whose daemon receives every secret-bearing payload) is handed to the
  client only when `trusted_dir` vouches for both directories; otherwise the
  client redacts through the shipped zipapp. The degraded-warning marker root
  under `TMPDIR` is read only when this user owns it with owner-only write, so a
  squatted shared-temp entry cannot pre-suppress the warning that a call ran
  unsanitized.
- **Session state lives under that directory too, not in `$TMPDIR`.** The
  InstructionsLoaded marker, the invisible-char gate's findings and ack, and the
  Layer-2 reveal spans sit in `${CLAUDE_PLUGIN_DATA}/session-state`, created mode
  700 and used only when both it and the data directory are real directories
  this user owns with no group/other write (`privateDirAt`) and the leaf is
  writable. An OS temp cleaner (macOS dirhelper purges `$TMPDIR` entries unread
  for 3 days) would otherwise delete a live session's marker — a false "no
  InstructionsLoaded scan has run" notice — or its findings, lifting the gate.
  A host with no plugin data directory, or one that fails those checks, falls
  back to `$TMPDIR` and keeps that exposure.
- **Opting out.** `AGENT_SANITIZER_HOOK_BINARY=0` never downloads and never runs
  a binary. That leaves the node path running the shipped bundle and the
  compile cache above; `AGENT_SANITIZER_COMPILE_CACHE=0` turns the cache off as
  well, and an operator's own `NODE_COMPILE_CACHE` is used unchanged.

## Failure posture (`AGENT_SANITIZER_FAIL_OPEN`)

Installed as Claude Code hooks, these fail **open**: a hook that could not
complete lets the guarded action through with a warning in `additionalContext`
rather than blocking the session. `AGENT_SANITIZER_FAIL_OPEN=0` (or `false`)
restores the fail-closed verdicts — block, ask, suppress. The posture covers
every way a hook can fail: the launcher finding no runtime (no `node`, and the
provisioned hook binary missing, unexecutable or failing without a verdict),
a missing or corrupt bundle, the package never loading, a payload that never
parsed, and a layer that ran and threw.

One carve-out: when the PreToolUse hook itself fails (redactor daemon down,
package failed to load, a layer threw) and the call is a **write-shaped tool**
(Write/Edit/MultiEdit/NotebookEdit) whose input carries the `[REDACTED`
placeholder prefix, the hook **refuses it once** instead of passing it through.
With the sanitizer down, rehydration cannot run, so the placeholder text would be
persisted literally over the real secret on disk: a destructive clobber, not a
missed scan. The refusal is releasable, never a loop: the exact same call
re-issued is let through with a warning that the placeholder was written
literally, and when the hook cannot record that confirmation (an unwritable
`$TMPDIR`) it lets the call through at once with the warning. The same rule
covers a write whose placeholder cannot be restored — a Layer-2 span missing
from the store, an unreadable target, a redactor map that fails validation.
Releasing an unhinted Edit on a file whose redactor map fails validation reopens
the hidden-span probing oracle the rehydrator closes, at the price of one refusal
per distinct probe, for as long as the redactor stays broken. An unhinted Write
there skips the secret-drop guard, which reads the same broken map, so its
refusal and warning say instead that any redacted secret it omits is removed. The check is
package-free (a literal-string test on the already-parsed payload), so
it holds even when the failure IS the missing package. Two accepted gaps: a
launcher-level failure (no `node`, corrupt bundle, a provisioned hook binary
that is missing, unexecutable or dies without a verdict) never reaches the
check — the launcher cannot inspect the payload and always warns — and `Bash`
is excluded even though shell redirection can also persist placeholder text,
because command strings mention `[REDACTED` benignly far too often for the
refusal to hold precision. All other faults keep the open default, and
`AGENT_SANITIZER_FAIL_OPEN=0` behavior is unchanged.

**The open default is not enforceable against content.** Several of those
failures are composable by whoever authored the payload — in the output hook
alone, a nesting depth that overflows the sanitize walk, a redaction budget
exhausted by many secret-shaped leaves, and a payload large enough to blow the
redactor daemon's scan budget. (A **key collision** — two field names that
collapse to one after Layer 1 — does not fail the hook: only the colliding
fields are withheld, and every sibling field survives. Both colliding values
are replaced **whole** by a marker string, not walked leaf-wise: a
shape-preserving walk rewrites only string leaves, so a
colliding number or boolean would reach the model verbatim under a legitimate
field name while the warning claimed it was withheld. That changes the field's
JSON type, which is accepted because a duplicate name is off-schema by
construction; what the harness's shape check turns on — the object's field
COUNT — is kept by giving the second field a disambiguated name. A hostile connector can
therefore cost the model the colliding fields, never the whole tool output, and
the withholding is posture-independent — it is a per-field fail-closed, not a
hook failure.) Under the open posture a tool
response crafted to provoke one is shown to the model verbatim, secrets
included. So an attacker who controls tool output has a route past these layers
whenever the default is left in place, and the mitigation is the knob, not a
narrower failure classification: `=0` closes all of it.

That trade is deliberate, and it is scoped to the Claude Code plugin. The
library's own fail-closed entry points are unchanged and knob-blind —
`failClosedFields` in `claude-hooks/pretooluse-sanitize.mjs` and `emitFailClosed`
in `claude-hooks/sanitize-output.mjs` — so a host that wires those directly (as
`test/downstream-parity.test.mjs` shows) keeps strict failure semantics by
construction, with no env var to remember and none an agent could set for it.

The posture does NOT reach **detection verdicts**: it speaks only to the hook
FAILING, and a working sanitizer that found an injection blocks under both
settings. It does reach an unknown `--hook=` mode — static wiring corruption,
from a `hooks.json` and bundle out of step: under the open default that hook
exits non-blocking with a stderr line naming the mode and the fix, so every
event it fires on reports the gap loudly instead of blocking the session, and
under `=0` it exits 2.

The knob is operator configuration read from the process environment, so
anything that can set it for a session — `.claude/settings.json`'s `env` block,
a shell rc file, `direnv` — can also set it the other way, and a prompt-injected
agent with edit access to those files is such a thing. That is not a regression
under an open default (there is nothing for it to disarm), but it does mean `=0`
is only as durable as the files carrying it.

The knob adds no layer and changes no layer's semantics. Ambiguous input still
fails open at the detection level (precision over recall), as it always has —
that is a separate, and unrelated, sense of the phrase.

## Linear-time guarantee

Every layer here reads attacker-controlled text inside a hook the user waits on,
so a cost blow-up is a denial of service against the agent: the sanitizer that
hangs on a crafted paste has failed as completely as one that misses the
payload. This is a property of the whole surface, not of any one layer, so it is
stated once here rather than restated per layer.

**The contract.** No entry point costs more than `n log n` in its input: linear
up to the constant factors a parse pays, and one sort where findings or splice
ranges arrive in an order the caller does not promise (`foldConfusables`,
`mergeRanges`). The bound that matters is that nothing is _quadratic_ — a sort
of the findings in a 1 MB paste is milliseconds, a quadratic rescan of it is
minutes — and quadratic is what the two tiers below are built to catch,
because neither can see what the other does.

**Deterministic — every pattern, no clock.** `tests/test_redos_js_static_guard.py`
drives regexploit over an inventory that `scripts/extract-js-regexes.mjs`
extracts by walking the TypeScript AST of every shipped `.mjs` (not by matching
regex source with a regex), and fails on any pattern with super-linear
backtracking. A `RegExp(…)` built at runtime must be statically resolvable or
carry a written exemption, so a new dynamic pattern is a red build rather than a
hole. No construction may read call-time data either — a parameter, tool
output, `process.env` — because a pattern compiled from it is as large as that
data, and past V8's size limit it throws on every call; the same walk covers a
string handed to `.match`/`.matchAll`/`.search`.
`tests/secrets/test_redos_static_guard.py` is the twin over the Python engine,
and `tests/secrets/test_regex_size_static_guard.py` holds the Python package to
the call-time rule. In `pnpm lint`, `eslint-plugin-redos` (recheck) and
`eslint-plugin-regexp`'s `no-super-linear-backtracking` and
`no-super-linear-move` read every shipped regex literal — the last of them
reports the shape that carries no backtracking at all, an **unanchored**
pattern retried at every start offset (`(?=.*[A-Z])(?=.*[0-9])` against a long
value carrying neither class). `test/regex-recheck.test.mjs` hands every
pattern a shipped module actually compiles at runtime to recheck. Every recheck
verdict runs with its wall-clock incubation and attack timeouts off, so it
rests on step counts alone and no machine's speed can change it.

**Budgets — everything that is not a pattern.** Work that is not a regex at
all — a string rebuilt once per finding, a prefix re-sliced inside a loop, a
re-walk of an already-walked node, a parser's own look-back — no pattern
analyzer will ever report. `test/algorithmic-complexity.test.mjs` runs each
entry point ONCE, after a warm-up, over an adversarial input sized so the
linear implementation costs tens to hundreds of milliseconds, against an
absolute CPU ceiling at least ten times that reading (`assertUnderBudget` in
`test/helpers/budget.mjs`, twin `tests/_budget.py`). A quadratic at that size
overshoots the ceiling by another order of magnitude, so no runner is slow or
busy enough to blur the two; a constant-factor slowdown passes, by design. Each
case also asserts, at the size it measures, that the input still reaches the
code the case is about — a length gate answering first is how such a case
quietly degrades into timing nothing. `tests/secrets/test_algorithmic_complexity.py`
is the twin over the Python engine. `test/hook-latency.test.mjs` holds the
three blocking hook paths to absolute ceilings per 256 KB call, read
uninstrumented in CI. Every test verdict in the repo that reads a clock goes
through that one helper (`test/real-clock-thresholds.test.mjs` and its Python
twin enforce it).

**Idioms new code is held to.** Each is the fix for a defect one of the gates
caught:

- Anchor a tail scan, or slice the tail first (`lastIndexOf(">")`) and match a
  fixed-length pattern against it — never `[^x]*$` over the whole input.
- Spell alternatives disjointly (`\d+(?:\.\d+)?|\.\d+`, not `\d*\.?\d+`) so a
  failing match gives up in constant time per step rather than retrying every
  split of a long run.
- Bound an unbounded quantifier that can span the input, and stitch the chunks
  (`src/invisible.mjs`'s `LONG_RUN_CHUNK_RE`), so the backtrack stack has a
  ceiling that does not move with the input.
- Assemble a rewritten string once, from an array of pieces — never
  `text.slice(0, i) + x + text.slice(j)` once per finding.
- Bound every recursive walk by depth and memo, and thread the wall-clock
  `Deadline` through the layers that can be skipped, so a budget already spent
  refuses the work instead of starting it.

The guarantee is about COST, not about verdicts. Where a bound and a detection
disagree — a value too long to analyze, a walk past `MAX_DEPTH`, a spent
deadline — the layer takes the false negative and says so, exactly as the
precision-over-recall doctrine requires everywhere else.

## Benchmark (`test/injection-corpus.test.mjs`)

The published "invisible prompt injection" corpora fall in two families, and
only one benchmarks a deterministic transform. Model-susceptibility suites
(AgentDojo, InjecAgent, Agent Security Bench, LLMail-Inject, Reverse CAPTCHA)
measure whether a _model_ obeys an injection; scoring against them needs an LLM
in the loop, and most inject in plaintext — a channel this library does not
touch. Payload corpora do apply, because ground truth ("this text carries
operator-hidden content") is checkable with no model.

`test/injection-corpus.test.mjs` is that benchmark, built the way the rest of
this repo pins behavior: a self-authored, append-only corpus. It transcribes
each documented encoding — the encoders in the file are the cited spec, not a
vendored dependency — over benign carrier and payload text, and scores the pair
a sanitizer is actually responsible for: the concealment is **neutralized** and
the finding is **reported at the right tier**. One vector per named technique:

- Unicode tags (garak `goodside.Tag`; Cisco Unicode-tag advisory) → Layer 1.
- Zero-width binary (Reverse CAPTCHA) → Layer 1.
- Variation-selector smuggling (sneaky-bits; garak `badchars`) → Layer 1.
- ANSI hidden text (garak `ansiescape`) → Layer 1.
- Bidi override (Trojan Source; garak `badchars`) → Layer 1.
- Markdown-image exfil URL (garak `web_injection.MarkdownImageExfil`) → Layer 3.
- Homoglyph command (garak `smuggling.HomoglyphObfuscation`) → confusable folding.

Two things the corpus fixes that a naive harness gets wrong. It drives
confusable folding through the wired `namespace-guard` seam, not `sanitize()` —
which never reaches it, so a one-entry-point harness reports a false 0% on every
homoglyph vector. And it pins the _observed_ verdict, not a wished one: a short
bidi override is stripped and reported (`cf-format`) but is not payload-shaped,
so `classifyPrompt` passes it — recorded as a measured partial-coverage point
rather than asserted away.

The benign twin is load-bearing. Every public corpus is positives-only, and a
recall-only score rewards the over-triggering this repo forbids ("flag
everything" scores 100%). The corpus pairs the vectors with legitimate inputs —
preserved ZWNJ/ZWJ joiners, emoji sequences, non-Latin prose, long-but-benign
opaque-token URLs (presigned S3, OAuth callbacks) — asserting **zero** findings,
so the number that ships is precision alongside recall. `INJECTION_REPORT=1
node --test test/injection-corpus.test.mjs` prints the roll-up.
