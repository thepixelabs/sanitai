# Changelog

All notable changes to SanitAI are listed here. Versions follow [SemVer](https://semver.org);
entries are generated from conventional commit subjects on each release.

<!-- version list -->

## v0.6.1 (2026-12-07)

### Bug Fixes

- **deps**: Upgrade rusqlite, zip, serde_json, and pin-project-lite (MSRV 1.89)
  ([`bff5e28`](https://github.com/thepixelabs/sanitai/commit/bff5e2809ddd26e6dfa9ac22cab3be708e2cac51))


## v0.6.0 (2026-12-07)

### Documentation

- Update README, landing page, security, compliance & formula for v0.6.0
  ([`fd00f0f`](https://github.com/thepixelabs/sanitai/commit/fd00f0fcf007a0b7f266abf977e50d0d492f8c7b))

- **landing**: Add unmaintained notice box to hero
  ([`049986b`](https://github.com/thepixelabs/sanitai/commit/049986b06efba55140f9bd85512119c445f13a33))

- **landing**: Mark project as unmaintained
  ([`1043b7f`](https://github.com/thepixelabs/sanitai/commit/1043b7f6be23a494500a96977c8d04af2e54db39))

- **landing**: Showcase multi-tool AI coverage, tabbed CLI/TUI demo, and v0.5.1 capabilities
  ([`5c74e2f`](https://github.com/thepixelabs/sanitai/commit/5c74e2f0cf16a0b5a16ac2cc079241eacd7d8559))

### Features

- 139 detectors, multi-core AI-only engine, universal vault checks, stateless sandbox & TUI
  ([`39018ff`](https://github.com/thepixelabs/sanitai/commit/39018ff0ab55761c5f45459ea2d7cfc5581f7fb2))


## v0.5.1 (2026-09-18)

### Bug Fixes

- **tui**: Stop the scan sandbox from breaking later actions
  ([`20b60d2`](https://github.com/thepixelabs/sanitai/commit/20b60d2f3be0d5b04c139fadcee96345c6abd0af))


## v0.5.0 (2026-09-16)

### Features

- **scan**: Ignore patterns via config, --ignore, and the TUI
  ([`e036d18`](https://github.com/thepixelabs/sanitai/commit/e036d188621cc0a4a26a74282da6870a3a8b3ae4))


## v0.4.3 (2026-09-15)

### Bug Fixes

- **scanner**: Hide vendor test values, mask matches, explain findings
  ([`daa8aa7`](https://github.com/thepixelabs/sanitai/commit/daa8aa7f51fc56149abdf14ac73d69728439293b))


## v0.4.2 (2026-09-15)

### Bug Fixes

- **detectors**: Cut false positives and group repeated findings
  ([`059119b`](https://github.com/thepixelabs/sanitai/commit/059119b805aba733eec37bfb37d29cb87219cdf6))


## v0.4.1 (2026-09-14)

- Baseline of the current codebase: offline scanner for Claude Code, Claude Desktop and Cursor
  histories with 90+ detectors, interactive TUI, redaction, signed multi-platform binaries and a
  Homebrew tap. Earlier 0.x versions were internal iterations.
