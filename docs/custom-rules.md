# Custom Detection Rules

Version: v0.6.0  
Last reviewed: 2026-12-07

---

## Overview

SanitAI ships with 139 built-in detectors covering cloud/AI/SaaS tokens, passwords, certificates, credit cards, IBANs, and 1Password secrets (plus universal password-manager vault matching). For internal secret formats, organisation-specific prefixes, or custom identifiers, write custom rules in **TOML (`.toml`) or YAML (`.yaml` / `.yml`)** and place them in a rules directory SanitAI loads at startup.

---

## Configuring the rules directory

Add directories under `[policy]` in `~/.config/sanitai/config.toml`:

```toml
# ~/.config/sanitai/config.toml
schema_version = 1

[policy]
extra_rules_dirs = ["~/.config/sanitai/rules", "/etc/sanitai/rules"]
```

Or pass one or more directories directly on the CLI:

```sh
sanitai scan --rules-dir ./my-rules ~/Downloads/export.zip
```

Rule directories are walked recursively (without following symlinks) in deterministic path order; every `.toml`, `.yaml`, and `.yml` file is loaded as one rule.

---

## Rule schema

Every custom rule file defines a single rule with the same schema in either TOML or YAML:

```toml
# Required
id = "snake_case_id"           # unique across all built-in and custom rules
name = "Human-readable name"   # display name shown in reports and TUI
severity = "high"              # "low" | "medium" | "high"
pattern = 'regex_pattern'      # Rust `regex` crate syntax

# Optional
min_entropy = 3.5              # Shannon entropy floor (0.0..=8.0 bits/byte)
context_keywords = ["token"]   # match only if one appears within 200 chars
description = "Why it matters" # rationale shown in findings
references = ["https://..."]   # informational URLs
category = "secret"            # "secret" | "credential" | "pii" | "pci" | "high_entropy"
```

Unknown top-level fields and duplicate `id` values (colliding with either a built-in detector or another custom rule) are **hard errors** at startup.

**Regex escape note:**
- In **TOML literal strings** (`'...'`), backslashes are literal: `pattern = 'vault:v\d+:[A-Za-z0-9+/]+=*'`.
- In **TOML basic strings** (`"..."`) and **YAML double-quoted strings** (`"..."`), double-escape backslash sequences: `\\d`, `\\w`, `\\s`.

---

## Example 1 (TOML) — Custom API key format

```toml
# ~/.config/sanitai/rules/acme-api-key.toml
id = "acme_api_key"
name = "ACME Platform API Key"
severity = "high"
category = "secret"
description = "ACME internal platform keys. Rotate at https://developer.acme.internal/keys"
pattern = 'acmk_(?:live|test)_[0-9a-f]{32}'
min_entropy = 3.5
references = ["https://developer.acme.internal/docs/authentication"]
```

Test before deploying:

```sh
# Should report a finding
echo 'key: acmk_live_a3f1c9e2b8d047f6a1e3c5b7d9f02e4a' \
  | sanitai scan --rules-dir ./rules --stdin

# Should NOT report (entropy below 3.5)
echo 'key: acmk_live_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' \
  | sanitai scan --rules-dir ./rules --stdin
```

---

## Example 2 (YAML) — Internal transit-encrypted secret prefix

```yaml
# ~/.config/sanitai/rules/vault-transit.yaml
id: vault_encrypted_secret
name: "HashiCorp Vault Transit Ciphertext"
severity: medium
category: credential
description: >
  Vault transit-encrypted values. Their presence in an LLM transcript indicates
  protected payloads are being pasted into prompts.
pattern: "vault:v\\d+:[A-Za-z0-9+/]+=*"
references:
  - "https://developer.hashicorp.com/vault/docs/secrets/transit"
```

---

## Example 3 (YAML) — Organisation-specific identifier

```yaml
# ~/.config/sanitai/rules/internal-user-id.yaml
id: internal_user_id
name: "Internal User ID"
severity: low
category: pii
description: >
  Internal customer identifiers — flag for review before sharing transcripts externally.
pattern: "usr_(?:prod|stg|dev)_[0-9A-Z]{26}"
context_keywords: ["user_id", "userid", "uid", "account", "profile"]
```

---

## Rule loading order, listing, and disabling

Rules load in deterministic order:

1. Built-in detectors (compiled into the binary)
2. `[policy].extra_rules_dirs` (config file order)
3. `--rules-dir` (CLI flag order)

Duplicate `id` values fail fast at startup.

To disable specific built-in detectors in `~/.config/sanitai/config.toml`, list their IDs under `[policy]`:

```toml
# ~/.config/sanitai/config.toml
schema_version = 1

[policy]
disable_detectors = ["jwt", "generic_password_assignment"]
```

List all active detector IDs (built-in and custom):

```sh
sanitai scan --list-detectors
```

---

## Validating config and rules

```sh
sanitai config validate --rules-dir ./my-rules
```

Validates `config.toml` and every `.toml` / `.yaml` / `.yml` rule file in the configured and passed directories, reporting all schema, regex, and duplicate-ID errors without scanning any conversation files.

---

## Regex reference

SanitAI compiles custom rule patterns with the Rust [`regex`](https://docs.rs/regex/latest/regex/#syntax) crate (guaranteed linear-time matching, immune to catastrophic backtracking):

- No lookahead or lookbehind assertions
- No backreferences
- `\b`, `\d`, `\w`, `\s` supported (use `'...'` in TOML or double-escape `\\d` in YAML/TOML double quotes)
- Unicode character classes supported: `\p{Lu}`, `\p{Letter}`
