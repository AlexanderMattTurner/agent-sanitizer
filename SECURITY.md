# Security

This file describes the repository's dependency supply-chain controls.

## Dependency supply chain

`pnpm-workspace.yaml` sets `minimumReleaseAge` to 4320 minutes (3 days), so a package published minutes ago cannot enter the lockfile. It gates resolution only (`pnpm add`, `pnpm update`); `pnpm install --frozen-lockfile` installs what the lockfile names.

`minimumReleaseAgeExclude` exempts only `agent-sanitizer` itself, which this repository publishes with npm provenance. `tests/test_minimum_release_age.py` fails if the window is removed or shortened, if an exemption names a version nothing pins, or if a third-party package is exempted.
