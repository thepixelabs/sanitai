# [SanitAI](https://sanitai.pixelabs.net)

<a href="https://sanitai.pixelabs.net"><img src="docs/nix-float.svg" align="right" width="200" alt="Nix the Raccoon — SanitAI mascot"/></a>

**Find and redact leaked secrets in your local AI chat history before someone else does.**

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Platform: Linux macOS](https://img.shields.io/badge/platform-Linux%20%7C%20macOS-lightgrey.svg)](#install)
[![CI](https://github.com/thepixelabs/sanitai/actions/workflows/ci.yml/badge.svg)](https://github.com/thepixelabs/sanitai/actions)

SanitAI strictly scans your local AI coding assistants, chat histories, MCP configs, and AI web exports for leaked API keys, passwords, certificates, credit cards, and password-manager vault secrets — **100% offline, multi-core, OS-sandboxed, zero network calls, zero telemetry.** Regular source code and project files are always skipped.

---

## Why SanitAI

You paste a `.env` file into Claude Code to debug an auth issue. You share a database URL in Cursor, a PEM key in ChatGPT, or an `op://` reference in Copilot Chat. Months later, those credentials are still sitting in plaintext inside JSONL logs, SQLite databases, MCP configs, and backup archives on your laptop.

- **Strictly AI conversations & exports — zero repo noise.** Auto-discovers 12+ AI tools locally (`sanitai scan` or `sanitai tui`), or parses exported folders/`.zip` archives while automatically skipping regular source code, `.env` files, and binaries.
- **Blazing multi-core scanning.** Streams huge 300 MB+ transcripts in bounded memory across all CPU cores with live progress, plus `--since 7d` and `--source claude,opencode` filters.
- **Offline & OS-sandboxed.** Never opens a socket. Before reading untrusted input, SanitAI locks itself inside macOS Seatbelt (denying IP networking) or Linux seccomp-bpf.
- **Universal password-manager vault checks.** Catch exact leaked passwords, cards, and private keys from 1Password (`.1pux`, CLI JSON, `--op-items`), LastPass, Bitwarden, Apple Passwords, KeePassXC, Chrome/Firefox CSV, and Proton Pass — either zero-disk in RAM (`--vault -`) or via an opt-in one-way `0o600` HMAC-SHA256 index (`sanitai vault index`).
- **Format-safe redaction.** `sanitai redact` cleans AI conversation JSONL, JSON, and ZIP exports without corrupting structure, writing a `.sanitized` copy by default.

---

## Install

**Homebrew (macOS & Linux)**

```sh
brew install thepixelabs/tap/sanitai
```

**GitHub Releases (pre-built signed tarballs)**

Download macOS (`aarch64`/`x86_64`) and Linux (`x86_64`/`aarch64` glibc, `x86_64` musl) archives with cosign signatures, SHA-256 checksums, and CycloneDX SBOM from [GitHub Releases](https://github.com/thepixelabs/sanitai/releases).

**Build from source (Rust 1.87+)**

```sh
cargo install --git https://github.com/thepixelabs/sanitai sanitai-cli
```

---

## Quick start

```sh
sanitai                           # ANSI Nix welcome banner + quick-start commands
sanitai tui                       # Interactive TUI: scan all AI tools, inspect, reveal (`v`), suppress, redact
sanitai scan                      # Auto-discover & parallel-scan all local AI histories & MCP configs
sanitai scan --since 7d           # Only scan AI conversations modified in the last 7 days
sanitai scan --source claude,codex # Restrict auto-discovery to specific AI providers
```

Example `sanitai scan` output:

```text
◉‿◉ SanitAI v0.6.0 · 18 file(s), 2,140 turn(s) scanned

[HIGH  ] AWS Access Key  AKIA••••••••MPLE  [a1b2c3d4]  ×2 in 2 files
         why: matches the provider's documented key format
         ctx: export AWS_ACCESS_KEY_ID=[FP:a1b2c3d4]
         ~/.claude/projects/app/session.jsonl  L47  bytes=312..332

[HIGH  ] OpenAI Project Key  sk-pro••••••••9kQz  [8f3e12a9]
         why: matches the provider's documented key format
         ctx: "OPENAI_API_KEY": "[FP:8f3e12a9]"
         ~/.cursor/mcp.json  L12  bytes=88..144

[MEDIUM] Password Assignment  hunter••••••••2026  [7d1b6f02]
         why: password assigned in config or shell snippet
         ctx: SMTP_PASSWORD="[FP:7d1b6f02]"
         ~/.codex/sessions/2026-12-01.jsonl  L12  bytes=201..234

[HIGH  ] Credit Card (Visa)  4532••••••••0366  [2e5a9c18]
         why: Luhn-validated payment card number
         ctx: card number for invoice: [FP:2e5a9c18]
         ~/Downloads/chatgpt_export.zip  msg 8  bytes=410..429

4 distinct secret(s), 5 finding(s) across 18 file(s).
```

### Interactive TUI

`sanitai tui [PATH]` opens a terminal UI with Nix the Raccoon to scan all auto-discovered AI tools or a custom AI chat path, browse findings grouped by AI tool and project with a live split detail pane, filter by AI provider (`a`), toggle in-place secret reveal (`v`), perform format-safe redaction, manage suppressions and ignore patterns, export JSON reports on demand, and edit settings. All scan results live strictly in RAM and vanish when you exit.

### Format-safe redaction

```sh
sanitai redact ~/.claude/projects/app/session.jsonl                 # writes session.jsonl.sanitized
sanitai redact --mode mask-with-type -o clean.zip export.zip        # replaces with [AWS_ACCESS_KEY_ID]
sanitai redact --in-place ~/.claude/projects/app/session.jsonl      # atomic in-place replacement
```

Supports AI conversation JSONL, JSON, and ZIP exports (`--mode mask|mask-with-type|hash|partial|vault-ref`, `--mask <STR>`, `--stdout`, optional `--findings <FILE>`). Safely refuses binary SQLite databases so IDE state is never corrupted.

### Universal password-manager vault checks

Catch context-free leaked passwords, payment cards, and private keys stored in **1Password** (`.1pux`, CLI JSON, or item names), **LastPass**, **Bitwarden**, **Apple Passwords**, **KeePassXC**, **Chrome/Edge/Brave/Firefox CSV**, **Proton Pass**, **Dashlane**, and **Keeper** — 100% offline:

**Option A — Zero-disk piped check (secrets stay in RAM only, zeroized on exit):**

```sh
# 1Password CLI (actual secret values + item titles)
op item list --format json | op item get - --reveal --format json | sanitai scan --vault -

# LastPass CLI / Bitwarden CLI / exported CSV or .1pux
lpass export | sanitai scan --vault -
bw list items | sanitai scan --vault -
sanitai scan --vault ~/Downloads/passwords-export.csv
```

**Option B — Opt-in one-way HMAC-SHA256 vault index (zero plaintext on disk):**

```sh
sanitai vault index ~/Downloads/1password-backup.1pux   # or pipe from CLI with `-`
sanitai scan                                            # automatically checks vault.idx
sanitai vault status                                    # inspect entry count & path
sanitai vault clear                                     # securely wipe vault.key & vault.idx
```

`vault.idx` and `vault.key` are written with mode `0o600` using a per-machine random key and truncated HMAC-SHA256 digests (minimum secret length 8). Pass `--no-vault-index` to skip auto-loading on any scan.

**Option C — Item-name-only check (never reveals secret values):**

```sh
op item list --format json | sanitai scan --op-items -
```

You can also pass a saved JSON dump (`--op-items items.json`) or a newline-delimited watchlist (`--watchlist terms.txt`).

---

## Supported sources

Auto-discovered by `sanitai discover` / `sanitai scan` / `sanitai tui`, or passed directly as explicit paths:

| Source | Discovered / supported paths & formats |
|---|---|
| **Claude Code** | `~/.claude/projects/**/*.jsonl` (incl. subagents, `thinking`, `tool_use`, `tool_result`, `system`, `progress`, `toolUseResult`) & `~/.claude/history.jsonl` |
| **Claude Desktop & MCP** | `claude_desktop_config.json`, `Logs/Claude/mcp*.log`, `~/.claude.json`, `~/.cursor/mcp.json`, `~/.mcp.json` |
| **Claude Web exports** | `conversations.json` and `.zip` exports |
| **ChatGPT exports** | `conversations.json` and `.zip` exports (incl. code, execution output, reasoning thoughts) |
| **Cursor** | `workspaceStorage/**/state.vscdb` & `globalStorage/state.vscdb` (`ItemTable` + `cursorDiskKV` `composerData`/`bubbleId`) |
| **VS Code Copilot Chat** | `workspaceStorage/*/chatSessions/*.{json,jsonl}`, `emptyWindowChatSessions`, Copilot Chat logs (`Code`, `Code - Insiders`, `VSCodium`) |
| **Gemini CLI, Antigravity & Takeout** | `~/.gemini/tmp/*/chats/session-*.json`, `logs.json`, `~/.gemini/antigravity-cli/brain/*/transcript.jsonl`, `Takeout/My Activity/Gemini Apps/MyActivity.json` |
| **Codex CLI** | `~/.codex/sessions/**/*.jsonl` & `~/.codex/history.jsonl` |
| **OpenCode** | `~/.local/share/opencode/opencode.db`, `storage/**/*.json`, `tool-output/*` |
| **Cline / Roo / Kilo Code** | `tasks/*/{api_conversation_history,ui_messages}.json` |
| **Aider** | `.aider.chat.history.md`, `.aider.input.history`, `.aider.llm.history` |
| **Piped stdin** | `sanitai scan -` or `sanitai scan --stdin` for one-off pasted text |

> **Strictly AI conversations & exports:** Passing a directory to `sanitai scan <dir>` or `sanitai tui <dir>` only scans recognized AI conversation files, MCP configs, and `.zip` conversation exports — regular source code, `.env` files, and binaries are always skipped.

---

## Detection capabilities

139 built-in rules plus universal password-manager vault matching, custom TOML/YAML rules, and offline watchlists:

- **Passwords & Auth:** JSON/YAML/TOML/`.env` password & secret assignments (incl. quoted passphrases), HTTP `Authorization: Bearer` / `Basic`, `https://user:pass@host`, CLI flags (`curl -u`, `sshpass -p`, `openssl -passin`, `keytool -storepass`, `docker login -p`, `mysql -p`, macOS `security`), natural-language password disclosures, database URLs (`postgres`, `mysql`, `mongodb`, `redis`, `amqp`, `jdbc`).
- **1Password Data:** Service Account tokens (`ops_eyJ...`), Secret Keys (`A3-XXXXXX-...`), `op://vault/item/field` references, `OP_*` env tokens, `op item/document/read` CLI commands, plus offline `--op-items` watchlist matching.
- **Credit Cards & Financial:** Visa, Mastercard, Amex, Discover, JCB, Diners Club (spaced, dashed, or contiguous; Luhn-validated; vendor test cards classified as `TestValue`) and spaced/unspaced IBANs (SWIFT length + mod-97).
- **Certificates & Cryptographic Keys:** Full-block PEM private keys (RSA/EC/DSA/OpenSSH/PKCS8/PGP, raw or JSON-escaped `\n`), X.509 certificates, CSRs, PKCS#7/12, Age secret keys, PuTTY `.ppk`, WireGuard private keys, Apple signing identities (`Developer ID Application`, `Apple Distribution`), and `.p12`/`.pfx`/`.jks` passphrases.
- **Cloud, AI & SaaS Tokens:** AWS (Access/STS/Secret/Session), GCP (API keys, OAuth, Service Account), Azure (Storage/SAS), GitHub (6 types), GitLab (13 types), OpenAI (`sk-`, `sk-proj-`, `sk-svcacct-`, `sk-admin-`), Anthropic (`sk-ant-`), Hugging Face, Replicate, Groq, xAI, Perplexity, OpenRouter, Stripe, Square, Supabase, Resend, Tailscale, Cloudflare, Vercel, Fly.io, DigitalOcean, Heroku, PlanetScale, Neon, Render, Netlify, HashiCorp Vault, Doppler, Slack, Discord, Telegram, SendGrid, Mailgun, Mailchimp, Brevo, Twilio, Linear, Notion, Airtable, Asana, Shopify, Atlassian, Datadog, New Relic, PagerDuty, Sentry, Grafana, PostHog, Postman, Docker Hub, npm, PyPI, RubyGems, crates.io, JWTs, Bitcoin WIF/addresses, Ethereum addresses.
- **Layered Intelligence:** Base64/base64url/hex/URL/gzip/JSON-escape transform decoding, per-file cross-turn reassembly, span reconciliation (specific rules supersede generic), vendor test-value suppression, and conversation context classification.
- **Custom Rules:** TOML and YAML rules in `~/.config/sanitai/rules/` (or `--rules-dir <DIR>`). See [docs/custom-rules.md](docs/custom-rules.md).

---

## Commands

| Command | Description |
|---|---|
| `sanitai` | Show ANSI Nix welcome banner & quick-start commands (plain text when piped) |
| `sanitai tui [PATH]` | Launch interactive TUI for scanning, inspecting, suppressing, and redacting |
| `sanitai scan [PATH]...` | Parallel-scan auto-discovered AI sources, explicit AI paths, or stdin (`--since <DUR>`, `--source <PROVIDER>`, `--vault <FILE\|->`, `--no-vault-index`, `--stdin`, `-f human\|json\|sarif`, `--confidence high\|medium\|low`, `--ignore <GLOB>`, `--rules-dir <DIR>`, `--op-items <PATH\|->`, `--watchlist <PATH>`, `--list-detectors`, `--show-all`, `--exit-zero`, `--include-synthetic`) |
| `sanitai vault index\|status\|clear` | Build, inspect, or securely wipe the opt-in one-way HMAC-SHA256 vault index (`0o600` `vault.idx` + `vault.key`) |
| `sanitai redact <FILE>` | Format-safe redaction for AI conversation JSONL/JSON/ZIP (`--findings`, `--vault`, `--no-vault-index`, `--mode`, `--mask`, `--mask-with-type`, `-o/--output`, `--in-place`, `--stdout`) |
| `sanitai discover [--files] [--absolute] [--source <P>]` | Show a grouped summary table of local AI providers (pass `--files` for every path) |
| `sanitai config validate [--rules-dir <DIR>]` | Validate `config.toml` and custom TOML/YAML rules |
| `sanitai config show` | Print the resolved effective configuration |
| `sanitai verify [--no-sandbox]` | Self-test OS sandbox and built-in detectors |

---

## Configuration

SanitAI reads `~/.config/sanitai/config.toml` (XDG-compliant, with optional `./sanitai.toml` and `SANITAI_*` env overrides). All fields are optional:

```toml
schema_version = 1

[scan]
confidence_threshold = 0.50   # >=0.85 high, >=0.50 medium, <0.50 low
profile = "dev"               # "dev" | "compliance"
detectors = []                # empty = all enabled

[redact]
mode = "mask"                 # "mask" | "mask_with_type" | "hash" | "partial" | "vault_ref"
preserve_structure = true

[policy]
ignore_patterns = []
disable_detectors = []
extra_rules_dirs = ["~/.config/sanitai/rules"]
watchlist_files = []

[runtime]
sandbox = true

[tui]
reveal_secrets = false
```

Validate your config and custom rules with `sanitai config validate`.

---

## Trust model & local storage

**Offline & OS-sandboxed.** SanitAI makes zero network connections and collects zero telemetry. Before reading untrusted files, it enforces a macOS Seatbelt profile (denying IP networking) or Linux seccomp-bpf filter. Verify yourself:

```sh
sanitai verify                                       # built-in sandbox & detector self-test
strace -e trace=network sanitai scan ./export.zip    # Linux — zero network syscalls
sudo fs_usage -w -f network sanitai                  # macOS — zero network activity
```

**Stateless scans — zero "treasure map" on disk.** SanitAI never persists scan results, file paths, byte offsets, excerpts, or secrets to a history database — everything stays in RAM during your session and disappears on exit (and the OS scan sandbox prohibits writing to user directories). On disk, SanitAI only stores your `config.toml`, optional TUI suppressions (`suppressions.json` containing opaque 8-char fingerprints only — no file paths or secrets), and — only if you explicitly opt in via `sanitai vault index` — truncated keyed HMAC-SHA256 digests (`vault.idx`) and a random 32-byte key (`vault.key`), both mode `0o600`, with zero plaintext passwords on disk (wipe anytime via `sanitai vault clear`). See [docs/compliance.md](docs/compliance.md) for GDPR and SOC 2 notes.

**Signed releases.** Every GitHub Release tarball is signed keyless with [cosign](https://docs.sigstore.dev/cosign/overview/) via GitHub Actions OIDC and ships with a CycloneDX SBOM:

```sh
cosign verify-blob \
  --certificate sanitai-0.6.0-x86_64-unknown-linux-gnu.tar.gz.cert \
  --signature sanitai-0.6.0-x86_64-unknown-linux-gnu.tar.gz.sig \
  --certificate-identity \
    "https://github.com/thepixelabs/sanitai/.github/workflows/build-release.yml@refs/tags/v0.6.0" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  sanitai-0.6.0-x86_64-unknown-linux-gnu.tar.gz
```

---

## Documentation & contributing

- [Custom Rules Reference](docs/custom-rules.md) · [Compliance Reference](docs/compliance.md) · [Security Policy](SECURITY.md) · [Contributing](CONTRIBUTING.md)
- MIT License — see [LICENSE](LICENSE).

## Acknowledgments

SanitAI's detection rules were written from scratch, with the [gitleaks](https://github.com/gitleaks/gitleaks) project (MIT license) serving as a reference for credential format coverage and keyword-gated, entropy-filtered rule design. Where a pattern in `crates/sanitai-detectors/src/regex_detector.rs` was informed by a gitleaks rule, it is noted inline.

---

> [sanitai.pixelabs.net](https://sanitai.pixelabs.net) · [thepixelabs/sanitai](https://github.com/thepixelabs/sanitai) · an independent project by [Pixelabs](https://pixelabs.net)
