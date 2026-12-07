# Security Policy

Version: v0.6.0  
Last reviewed: 2026-12-07

---

## Supported versions

| Version | Supported |
|---|---|
| 0.6.x (current) | Yes — security fixes released |
| < 0.6.0 | No |

---

## Scope

### In scope

- Vulnerabilities in detection logic that cause systematic failure to detect a known-bad pattern class
- Vulnerabilities allowing a malformed input file to execute arbitrary code or escape the OS process sandbox (macOS Seatbelt / Linux seccomp-bpf)
- Leaks of raw matched secret values or password-manager vault plaintext into logs, error messages, exports, `vault.idx`, or `suppressions.json`
- Issues with the release pipeline that allow a tampered binary to pass signature verification
- Logic errors in format-safe redaction output that cause unredacted secrets to remain in redacted files
- Supply chain issues in direct Cargo dependencies

### Out of scope

- False negatives on novel secret formats not covered by any built-in or user-supplied rule
- Performance issues that do not cause denial of service on bounded input
- Vulnerabilities requiring physical access to the machine
- Security issues in third-party LLM providers or editors

---

## Reporting a vulnerability

Do **not** open a public GitHub issue for security vulnerabilities.

Report privately via **GitHub Security Advisories**:

- https://github.com/thepixelabs/sanitai/security/advisories/new

Please include:
- Description of the vulnerability and potential impact
- Steps to reproduce, with a minimal input file if applicable (use synthetic data, never real credentials)
- SanitAI version (`sanitai --version`)
- OS and architecture

**Target response timeline:**

| Severity | Acknowledgement | Initial assessment | Target patch |
|---|---|---|---|
| Critical | 1 business day | 3 calendar days | 14 calendar days |
| High | 2 business days | 7 calendar days | 30 calendar days |
| Medium | 2 business days | 7 calendar days | 90 calendar days |
| Low | 5 business days | 14 calendar days | Next minor release |

---

## Trust model & local storage

- **100% offline, zero telemetry:** SanitAI makes zero network connections at runtime. There is no analytics, crash reporting, update check, or setting that enables network access.
- **OS-level sandboxing:** Before reading untrusted input, SanitAI applies a macOS Seatbelt profile denying IP networking or a Linux seccomp-bpf syscall filter. Verify locally with `sanitai verify`, `strace -e trace=network`, or `sudo fs_usage -w -f network sanitai`.
- **100% stateless scans (no `history.db` treasure map):** SanitAI never writes scan results, matched file paths, line numbers, byte offsets, excerpts, or secrets to disk. All scan findings live strictly in RAM and disappear when the process exits, and `sanitai scan` applies a read-only OS sandbox with zero user-directory write access. TUI suppressions store only opaque 8-char fingerprints in `suppressions.json` (no file paths, no excerpts, no secrets). Nothing leaves the device.
- **Password-manager vault matching:** `--vault <file|->` holds parsed secrets exclusively in RAM (never written to disk) and zeroizes all buffers on drop. Opt-in `sanitai vault index` stores only 16-byte truncated keyed HMAC-SHA256 digests (`vault.idx`) and a random 32-byte key (`vault.key`), both mode `0o600`, with zero plaintext passwords on disk (minimum length 8). Because both files reside on the local device, an attacker who already has local read access to both files can test candidate guesses offline; run `sanitai vault clear` to overwrite and remove both files at any time.

---

## Verifying release signatures

All release tarballs are signed using [cosign](https://docs.sigstore.dev/cosign/overview/) in keyless mode via GitHub Actions OIDC, and accompanied by SHA-256 checksums and a CycloneDX SBOM (`sbom.cyclonedx.json`).

```sh
cosign verify-blob \
  --certificate sanitai-0.6.0-x86_64-unknown-linux-gnu.tar.gz.cert \
  --signature sanitai-0.6.0-x86_64-unknown-linux-gnu.tar.gz.sig \
  --certificate-identity \
    "https://github.com/thepixelabs/sanitai/.github/workflows/build-release.yml@refs/tags/v0.6.0" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  sanitai-0.6.0-x86_64-unknown-linux-gnu.tar.gz
```

Expected output: `Verified OK`

| Platform | Release archive |
|---|---|
| macOS Apple Silicon (ARM64) | `sanitai-<version>-aarch64-apple-darwin.tar.gz` |
| macOS Intel (x86-64) | `sanitai-<version>-x86_64-apple-darwin.tar.gz` |
| Linux x86-64 (glibc) | `sanitai-<version>-x86_64-unknown-linux-gnu.tar.gz` |
| Linux ARM64 (glibc) | `sanitai-<version>-aarch64-unknown-linux-gnu.tar.gz` |
| Linux x86-64 (musl static) | `sanitai-<version>-x86_64-unknown-linux-musl.tar.gz` |

---

## Coordinated disclosure

We follow coordinated disclosure. We ask reporters to give us reasonable time before public disclosure. We will not pursue legal action against researchers who report in good faith, follow this policy, and avoid accessing data they do not own.
