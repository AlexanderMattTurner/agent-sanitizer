# agent-sanitizer — Claude Code plugin

Sanitizes tool inputs, tool outputs and user prompts in a Claude Code session.

## Install

```
/plugin marketplace add AlexanderMattTurner/agent-sanitizer
/plugin install agent-sanitizer@agent-sanitizer
/agent-sanitizer:enable-auto-update
```

- The hooks run on any node >=22 the launcher can find. If none exists, a SessionStart hook provisions a self-contained binary on darwin-arm64, darwin-x64, linux-x64 and linux-arm64 (see [Launcher](#launcher)).
- With `AGENT_SANITIZER_SECRETS_ENABLED=1` (off by default), the first session provisions the Python redaction engine (`agent-sanitizer[secrets]`) into the plugin data directory. This needs `uv` or `python3` on PATH. Without either, provisioning fails loudly and tool output reaches the model **unredacted**; set `AGENT_SANITIZER_FAIL_OPEN=0` to suppress it instead.
- Both provisioners read the data directory from `CLAUDE_PLUGIN_DATA`, which Claude Code sets only for hooks loaded from a plugin. If it is unset, they skip: the redactor runs from the shipped `dist/redactor/daemon.pyz` and the hooks run on node.

### Auto-update

Claude Code auto-updates only Anthropic's marketplaces by default. `/agent-sanitizer:enable-auto-update` sets `autoUpdate` on this marketplace's existing registry entry and prints the file it touched. It never creates the entry: if the marketplace is not added, or the registry shape changed, it exits non-zero. `--disable` reverts it. The `/plugin` → **Marketplaces** → `agent-sanitizer` → **Enable auto-update** picker does the same.

Updates are fetched in the background after session start and load on `/reload-plugins` or next launch. Manual update:

```
/plugin marketplace update agent-sanitizer
/plugin update agent-sanitizer@agent-sanitizer
```

Administrators can enable it fleet-wide in managed settings:

```json
{
  "extraKnownMarketplaces": {
    "agent-sanitizer": {
      "source": {
        "source": "github",
        "repo": "AlexanderMattTurner/agent-sanitizer"
      },
      "autoUpdate": true
    }
  }
}
```

## Hooks

| Hook                       | Event              | Protection                                                                                                                                                                                                                                                                                                                                                                               |
| -------------------------- | ------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `scan-invisible-chars`     | SessionStart       | Scans launch-time instruction files (project-root `CLAUDE.md`/`CLAUDE.local.md`/`AGENTS.md`, the `CLAUDE.md` chain above it, context markdown under root `.claude/`) for hidden Unicode; auto-cleans inside the project only                                                                                                                                                             |
| `scan-loaded-instructions` | InstructionsLoaded | Scans each instruction file as Claude Code loads it (subdirectory `CLAUDE.md`, path-scoped rules, `@import`s, post-compaction reloads, `~/.claude/CLAUDE.md` and global rules); auto-cleans in-project findings, tells the model the file is untrusted, reports `.claude/` loaded as context                                                                                             |
| `sanitize-user-prompt`     | UserPromptSubmit   | Blocks prompts with payload-capable invisible Unicode or ANSI escapes; inert escapes (pasted SGR colour, a stray `ESC`) pass with a note                                                                                                                                                                                                                                                 |
| `pretooluse-sanitize`      | PreToolUse         | Normalizes confusable/homoglyph paths and commands; strips stego and terminal-control sequences from model-authored content (keeps display-only colour); re-anchors redacted Edit/Write inputs onto on-disk bytes; names `[REDACTED…]` placeholders and splice markers it cannot re-anchor; requires a confirming retry before a Write drops a redacted secret from a git-untracked file |
| `sanitize-output`          | PostToolUse        | Strips invisibles and ANSI; splices hidden HTML out of web/MCP ingress; flags exfil-shaped URLs; redacts secrets via detect-secrets; warns when a Read's raw bytes already contain literal `[REDACTED…]` text                                                                                                                                                                            |

Findings come at two volumes. A **warning** means the text was injection-shaped (something hidden, something payload-capable removed, or a secret redacted). A **note** means it happened but is likely benign (inert pasted colour, one soft hyphen, a preserved `<script>` tag on a fetched page, a plain link that merely looks exfil-shaped). Both are stripped, spliced or redacted identically; the split only keeps warnings meaningful.

### Timing

Every hook and SessionStart shell entry point times itself. A run over budget (1 second for a hook, 1 minute for a one-time install) reports the step and timing in the model's context and on stderr. Node hooks count only time attributable to themselves (own CPU, redactor round trips, host extensions). Time spent waiting on an install is not charged: a cold-start wait is excluded, and the two instruction scans are discounted only while a setup process is demonstrably running for their whole duration, as shown by the cold-start marker and its lock. A host whose setup script writes such a marker points the hooks at it with `configureHookgateMarker(path)`; without one nothing is discounted. A healthy run says nothing.

### Failure behavior

A hook that cannot run fails **open** by default: the action proceeds, and `additionalContext` tells the model that what it reads was never sanitized (including output a dead redactor could not check for secrets). The launcher (`scripts/safe-launch.sh`) never fails silently, even when node is missing or the bundle is corrupt. A watchdog kills a hook that exceeds its per-event budget (2 minutes; 3 for PostToolUse, 5 for SessionStart) and answers the same way.

Exception, with secrets enabled and the hook process running but its machinery failing: a write-shaped call (Write/Edit/MultiEdit/NotebookEdit) whose input carries `[REDACTED` placeholder text is **refused once**, because passing it through would overwrite the real secret on disk. Re-issuing the identical call writes it literally with a warning; if the hook cannot record the confirmation, the call proceeds at once with the warning. The same rule covers an Edit/Write whose placeholder the hook cannot restore (missing span, unreadable target, invalid redactor map). A missing `node` or corrupt bundle is handled earlier by the launcher, which cannot inspect the payload and always warns.

Some open-posture failures are reachable by whoever authored the inspected content: colliding field names, a tool response nested deep enough to overflow the sanitize walk, enough secret-shaped leaves to exhaust the redaction budget. Under the open posture such a response is shown to the model verbatim. `AGENT_SANITIZER_FAIL_OPEN=0` is the setting for deployments where that matters more than staying unblocked. Neither posture affects a sanitizer that ran: content the layers flagged is blocked or rewritten either way.

## Configuration

`=1` switches are set only by exactly `1` (cleared by `0` or unset). Any other value (`true`, `yes`) leaves the default and is reported once per process on stderr. The same applies to an `AGENT_SANITIZER_FAIL_OPEN` value other than `0`, `false`, `1` or `true`.

| Variable                                    | Effect                                                                                                                                                                                                                                                                                   |
| ------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `AGENT_SANITIZER_INVISIBLE_DISABLED=1`      | Keep invisible characters in model-authored content (i18n joiners)                                                                                                                                                                                                                       |
| `AGENT_SANITIZER_TERMINAL_DISABLED=1`       | Keep every raw escape sequence, not just colour (escape fixtures)                                                                                                                                                                                                                        |
| `AGENT_SANITIZER_OUTPUT_DISABLED=1`         | Both of the above                                                                                                                                                                                                                                                                        |
| `AGENT_SANITIZER_FLAG_DIGEST_VALUES=1`      | Report a hex value one digest wide under a generic query or fragment parameter name. Exempt by default (a commit or blob id in a link is ordinary); names that say credential (`token`, `key`) are always flagged, and path segments are never exempt                                    |
| `AGENT_SANITIZER_SECRETS_ENABLED=1`         | Enable the secret layer: Layer-4 redaction of tool output, placeholder rehydration on Edit/Write, the placeholder-write hold on hook failure, and SessionStart provisioning of the Python engine (default: **off**)                                                                      |
| `AGENT_SANITIZER_DISABLED_HOOKS=`           | Comma-separated hooks to stand down: `scan-invisible-chars`, `scan-loaded-instructions`, `sanitize-user-prompt`, `pretooluse-sanitize`, `sanitize-output`. Each still answers with an empty verdict, so the event is simply unguarded. An unknown name is reported on stderr and ignored |
| `AGENT_SANITIZER_NODE=`                     | Absolute path to the node the hooks run on, skipping the search. A node below 22 is named as the fault                                                                                                                                                                                   |
| `AGENT_SANITIZER_HOOK_BINARY=`              | `0` never provisions or runs the compiled hook binary; `1` provisions it even when a usable node exists. Unset is auto: provision only when no node at or above the floor is found, and prefer a provisioned binary once present                                                         |
| `AGENT_SANITIZER_COMPILE_CACHE=0`           | Disable V8 code caching for the hook bundle. By default it is cached in `$CLAUDE_PLUGIN_DATA/node-compile-cache` (created owner-only, skipped if not). An operator's own `NODE_COMPILE_CACHE` is used unchanged                                                                          |
| `AGENT_SANITIZER_REPEAT_DEGRADED_CONTEXT=1` | Attach the fail-open warning to every affected call instead of once per session. The stderr warning and fail-closed verdicts are unaffected, and repeat either way when the host exports no session id                                                                                   |
| `AGENT_SANITIZER_FAIL_OPEN=0`               | A failed hook blocks/asks/suppresses instead of passing through (default: fail **open**). Covers a missing `node`, corrupt bundle, uninstalled package, unreachable redaction daemon, or a layer that threw. `0` or `false` selects closed; every other value, including `1`, is open    |

Variables prefixed `_AGENT_SANITIZER_` are internal and may change between releases.

### Launcher

Sessions started outside an interactive shell (launchd, cron, CI, GUI) lack shell-rc `PATH` entries. A node not on `PATH` is looked for in fnm, nvm, mise, volta, asdf and Homebrew installs (newest version wins) before the launcher degrades.

If no node exists, a SessionStart hook (`scripts/provision-hook-binary.sh`) downloads the platform's hook binary from this repository's GitHub release for the installed version, verifies its SHA-256 against `dist/hooks/hook-binaries.sha256`, and installs it at `${CLAUDE_PLUGIN_DATA}/hook-binary/agent-sanitizer-hooks`. The launcher then runs it directly. A binary that fails to produce a verdict is named on stderr and the launcher falls back to the node search in the same invocation. Provisioning needs `curl` or `wget` plus `sha256sum` or `shasum`, and one network reach to github.com. A failure is loud but advisory; an unsupported platform skips silently.

## Not included

No second-model semantic prompt-injection filtering: no inference key is read and no request leaves the machine. All layers are local and deterministic except the redaction daemon, which listens on a private Unix socket.

## Contents

```
.claude-plugin/plugin.json          plugin manifest
hooks/hooks.json                    the five hook registrations
skills/enable-auto-update/          /agent-sanitizer:enable-auto-update
scripts/safe-launch.sh              launcher (answers even when node is missing)
scripts/enable-auto-update.mjs      flips autoUpdate on the marketplace registry entry
scripts/provision-redactor.sh       SessionStart: provision the Python redactor
scripts/provision-hook-binary.sh    SessionStart: provision the compiled hook binary
scripts/build-plugin.mjs            builds dist/ from claude-hooks/ against src/
scripts/build-hook-binaries.mjs     compiles the bundle into per-platform release binaries
scripts/lib/provision-common.sh     scaffolding shared by both provisioners
scripts/lib/hook-timing.sh          shell port of the hook timer
scripts/lib/node-resolve.sh         node search for hosts whose PATH never saw a shell rc
scripts/lock-redactor-deps.mjs      compiles requirements.in into hash-pinned requirements.txt
scripts/baked-artifacts.mjs         the one list of build outputs below
requirements.txt                    hash-pinned dependency lock (generated; do not edit)
```

Built, not committed to `main` (the release bake commits them to `plugin-dist`, which the marketplace installs):

```
dist/hooks/*.bundle.mjs             self-contained hook bundle
dist/hooks/hook-binaries.sha256     SHA-256 manifest of the release binaries
dist/redactor/daemon.pyz            redaction engine zipapp
dist/redactor/*.whl                 engine wheel used by the zipapp and the venv
requirements.in                     the engine's direct third-party dependencies
scripts/lib/node-floor.sh           node version floor, from engines.node
scripts/lib/fail-open.sh            shared posture-knob reader
```

### Build and release

`.claude-plugin/marketplace.json` points at the `plugin-dist` branch (`git-subdir` source, path `plugin`). Each commit there is the repository tree at a release tag plus build output, with two parents (previous tip and the tagged `main` commit); the branch only fast-forwards. After `auto-version.yaml` cuts a release, `.github/workflows/plugin-dist.yaml` checks out the tag, stamps `plugin.json`, builds, compiles and attaches the hook binaries to the GitHub release, and commits to `plugin-dist`. Re-baking an existing tag is a no-op; recover a lost run by dispatching the workflow with the tag.

The JS comes from `src/` and the Python wheel from `python/`, so hooks, zipapp and provisioned venv are one commit. Build locally:

```bash
pnpm build:plugin     # bundle, requirements.in, node-floor.sh, fail-open.sh (offline; `pnpm install` runs it)
pnpm build:redactor   # wheel and zipapp (resolves from PyPI)
```

Hook binaries (~100 MB each) ship on no branch. They are attached to release `v<version>` as `agent-sanitizer-hooks-<platform>`, compiled with the pnpm-pinned bun (`bun build --compile`) by `plugin/scripts/build-hook-binaries.mjs`. The same bake writes the SHA-256 manifest, which also pins the bundle (`# bundle=`); the release step checks every binary against it, and a provisioner whose bundle differs declines to install.

`requirements.txt` pins every transitive version and artifact hash, so the zipapp is reproducible and matches what `scripts/provision-redactor.sh` installs. Refresh it deliberately (reaches PyPI):

```bash
node plugin/scripts/lock-redactor-deps.mjs
```

`plugin/test/lock-redactor-deps.test.mjs` fails when the lock was not compiled from the current `secrets` extra.
