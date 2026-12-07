# Compliance Reference

Version: v0.6.0  
Last reviewed: 2026-12-07  
Audience: Security engineers, DPOs, and compliance teams evaluating SanitAI in regulated environments.

---

## What SanitAI does and does not do

SanitAI is a 100% offline, OS-sandboxed (macOS Seatbelt denying IP networking; Linux seccomp-bpf) command-line and interactive TUI tool that strictly scans local AI conversation histories, MCP configs, and AI web exports (plus piped stdin) for leaked credentials, passwords, certificates, payment card numbers (Luhn-validated), IBANs, password-manager vault secrets, and custom-rule patterns — and can produce format-safe redacted copies. Regular project source files are skipped automatically.

### Local state stored on disk

SanitAI does **not** transmit anything over a network, send telemetry, or connect to any remote service. Scans are **100% stateless**: SanitAI never writes scan results, matched file paths, byte offsets, excerpts, or raw secrets to disk — preventing a local "treasure map" attack surface. On the local device, SanitAI persists only:

- **Configuration (`config.toml`):** User-edited scan/redaction preferences and ignore globs.
- **TUI suppressions (`suppressions.json`):** Stores only opaque 8-char hex fingerprints for user-acknowledged false positives — **no file paths, no excerpts, and no secret values**.
- **Opt-in vault index (`0o600`, only if `sanitai vault index` is run):** `vault.idx` (16-byte truncated keyed HMAC-SHA256 digests + safe item labels, minimum secret length 8) and `vault.key` (32-byte CSPRNG key). Zero plaintext passwords are stored on disk, and `sanitai vault clear` securely overwrites and deletes both files. For zero-disk checks, use `sanitai scan --vault -` (RAM-only, zeroized on exit).

### What SanitAI does not provide

SanitAI is a local developer and security-engineering tool, not a centralised compliance platform. It does **not** provide fleet management, central policy enforcement, RBAC, remote reporting, or tamper-evident centralised audit logging.

---

## GDPR — Article 32: Security of processing

### How SanitAI supports Article 32 & Article 5(1)(c)

- **Regular testing and evaluation (Art. 32(1)(d)):** Built-in detectors focus on credentials, payment card data, IBANs, certificates, and secrets; teams can add custom TOML/YAML rules (`docs/custom-rules.md`) for organisation-specific personal identifiers. Running `sanitai scan` periodically against developer AI histories and exports provides repeatable evidence that unintended data accumulation is actively monitored.
- **Data minimisation (Art. 5(1)(c)):** `sanitai redact` produces a format-safe `.sanitized` copy of AI conversation JSONL, JSON, or ZIP exports alongside the original (or atomically with `--in-place`), removing sensitive matches before files are retained or shared.
- **Local processing — no third-party transfer:** Because SanitAI processes all data exclusively on the local machine with zero network calls (enforced by OS sandboxing), running it does not transfer personal data to a third party or establish a sub-processor relationship. No Article 28 Data Processing Agreement is required for SanitAI itself.

### What SanitAI does NOT provide for GDPR

- No built-in general-purpose PII named-entity, email address, or phone number detectors (add custom TOML/YAML rules if needed for domain-specific identifiers)
- No Article 30 Record of Processing Activities (ROPA)
- No automated retention or deletion enforcement
- No Subject Access Request (SAR) workflow
- No detection of Article 9 special-category data
- No substitute for a DPIA

---

## SOC 2 — Common Criteria mapping

### CC6.1 — Logical and physical access controls

Local LLM conversation histories, IDE databases, and MCP configs containing credentials represent a logical access risk on developer endpoints. SanitAI supports CC6.1 evidence by:

- Auto-discovering local AI tool histories (`sanitai discover` / `sanitai scan`) and scanning AI exports, MCP configs, or piped stdin for 139 credential classes
- Enabling developers to inspect findings interactively (`sanitai tui`) and produce format-safe redacted copies (`sanitai redact`) before files are backed up, shared, or archived

**Evidence artefacts:** Export machine-readable scan results with `sanitai scan --format json` or `sanitai scan --format sarif` (SARIF 2.1.0) and ingest them into your CI archive, SIEM, or GRC platform.

### CC6.6 — Logical access — external threats

Credentials in AI chat histories create silent secret-sprawl risk. SanitAI supports CC6.6 by:

- Reducing the blast radius of endpoint compromise or accidental export sharing
- Catching leaked password-manager secrets offline via zero-disk `--vault -` or one-way HMAC `sanitai vault index` (1Password, LastPass, Bitwarden, Apple Passwords, KeePassXC, Proton Pass, CSV, `.1pux`) and 1Password item names (`--op-items -`)
- Blocking accidental commits of real secrets via `.githooks/pre-push`
- Feeding credential-rotation workflows: **detect → rotate → redact → re-scan**

### What SanitAI does NOT provide for SOC 2

- **No built-in persistent audit log (CC7.2):** By design, SanitAI is stateless and does not persist scan findings on disk (avoiding creating a local pointer index to unrotated secrets). If CC7.2 requires centralised, immutable logging, capture `--format json` or `--format sarif` output in your CI/SIEM pipeline.
- **No centralised fleet control:** No management console, remote policy enforcement, or org-wide dashboard.
- **Not a substitute for secrets management:** SanitAI is a detective and remediation control. The primary preventive control remains a secrets manager and developer workflow that keeps secrets out of prompts.

---

## Using SanitAI as a compensating control

```
Primary control:    Secrets manager — prevent secrets entering AI prompts
Detective control:  SanitAI — scan local AI histories, MCP configs & exports
Response control:   Rotate any exposed credentials immediately
Corrective control: Format-safe redaction (`sanitai redact`), update guardrails
```

---

## Version note

This document describes **v0.6.x** behaviour. Re-assess mappings after each minor version upgrade.
