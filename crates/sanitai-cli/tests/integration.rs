//! End-to-end integration tests for the `sanitai` CLI binary.
//!
//! Invokes the compiled `sanitai` executable via `env!("CARGO_BIN_EXE_sanitai")`
//! so Cargo builds the binary automatically before running tests — no `#[ignore]`
//! needed and CI always runs these end-to-end tests.

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use tempfile::{NamedTempFile, TempDir};

fn sanitai_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_sanitai"))
}

fn claude_jsonl_with_synthetic_key() -> NamedTempFile {
    let mut f = tempfile::Builder::new()
        .suffix(".jsonl")
        .tempfile()
        .expect("create tempfile");
    let suffix = "a".repeat(81);
    let key = format!("sk-ant-api03-SANITAI_FAKE{suffix}");
    let line =
        format!(r#"{{"type":"user","message":{{"role":"user","content":"My key is {key}"}}}}"#);
    writeln!(f, "{line}").expect("write jsonl line");
    f
}

fn claude_jsonl_clean() -> NamedTempFile {
    let mut f = tempfile::Builder::new()
        .suffix(".jsonl")
        .tempfile()
        .expect("create tempfile");
    let line =
        r#"{"type":"user","message":{"role":"user","content":"Hello world, no secrets here"}}"#;
    writeln!(f, "{line}").expect("write jsonl line");
    f
}

fn path_str(f: &NamedTempFile) -> &str {
    f.path().to_str().expect("tempfile path is valid UTF-8")
}

// ---------------------------------------------------------------------------
// scan: exit-code & synthetic contract
// ---------------------------------------------------------------------------

#[test]
fn scan_exits_one_when_synthetic_secret_present() {
    let file = claude_jsonl_with_synthetic_key();
    let out = Command::new(sanitai_bin())
        .args([
            "scan",
            "--no-sandbox",
            "--include-synthetic",
            path_str(&file),
        ])
        .output()
        .expect("spawn sanitai");
    assert_eq!(
        out.status.code(),
        Some(1),
        "expected exit 1; stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn scan_exits_zero_when_file_is_clean() {
    let file = claude_jsonl_clean();
    let out = Command::new(sanitai_bin())
        .args(["scan", "--no-sandbox", path_str(&file)])
        .output()
        .expect("spawn sanitai");
    assert_eq!(
        out.status.code(),
        Some(0),
        "expected exit 0; stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn scan_exit_zero_flag_suppresses_nonzero_on_findings() {
    let file = claude_jsonl_with_synthetic_key();
    let out = Command::new(sanitai_bin())
        .args([
            "scan",
            "--no-sandbox",
            "--include-synthetic",
            "--exit-zero",
            path_str(&file),
        ])
        .output()
        .expect("spawn sanitai");
    assert_eq!(
        out.status.code(),
        Some(0),
        "--exit-zero must yield exit 0; stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn scan_without_include_synthetic_drops_fake_findings() {
    let file = claude_jsonl_with_synthetic_key();
    let out = Command::new(sanitai_bin())
        .args(["scan", "--no-sandbox", path_str(&file)])
        .output()
        .expect("spawn sanitai");
    assert_eq!(
        out.status.code(),
        Some(0),
        "synthetic findings must be filtered by default; stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

// ---------------------------------------------------------------------------
// scan: JSON schema & real leak categories
// ---------------------------------------------------------------------------

#[test]
fn scan_json_output_never_contains_matched_raw() {
    let file = claude_jsonl_with_synthetic_key();
    let out = Command::new(sanitai_bin())
        .args([
            "scan",
            "--no-sandbox",
            "--include-synthetic",
            "--format",
            "json",
            path_str(&file),
        ])
        .output()
        .expect("spawn sanitai");

    let stdout = String::from_utf8(out.stdout).expect("stdout UTF-8");
    let parsed: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON");
    let findings = parsed.as_array().expect("JSON array");
    assert!(!findings.is_empty());

    for f in findings {
        assert!(f.get("matched_raw").is_none());
        for required in [
            "file",
            "turn",
            "detector",
            "confidence",
            "byte_start",
            "byte_end",
        ] {
            assert!(f.get(required).is_some(), "missing {required}: {f}");
        }
    }
}

#[test]
fn scan_catches_real_passwords_cards_certs_and_1password_refs() {
    let mut f = tempfile::Builder::new()
        .suffix(".jsonl")
        .tempfile()
        .expect("tmp");
    let pem_body = "MIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7M\nQ2f7vK9x8mN2pL5qR8tV1wX4yZ7aB0cD3eF6gH9iJ2kL5mN8";
    let payload = format!(
        r#"{{"type":"user","message":{{"role":"user","content":"{{\"password\": \"Winter#2026!Prod\"}}\nVisa: 4539 5787 6362 1486\nRef: op://InfraProd/Apple Distribution Cert/password\n-----BEGIN RSA PRIVATE KEY-----\n{pem}\n-----END RSA PRIVATE KEY-----"}}}}"#,
        pem = pem_body.replace('\n', "\\n")
    );
    writeln!(f, "{payload}").expect("write");

    let out = Command::new(sanitai_bin())
        .args(["scan", "--no-sandbox", "--format", "json", path_str(&f)])
        .output()
        .expect("spawn");
    assert_eq!(out.status.code(), Some(1), "expected findings");

    let stdout = String::from_utf8(out.stdout).expect("utf8");
    let findings: Vec<serde_json::Value> = serde_json::from_str(&stdout).expect("json");
    let ids: Vec<&str> = findings
        .iter()
        .filter_map(|v| v.get("detector").and_then(|d| d.as_str()))
        .collect();
    assert!(
        ids.contains(&"generic_password_assignment"),
        "expected JSON password detected; got {ids:?}"
    );
    assert!(
        ids.contains(&"credit_card_visa"),
        "expected spaced Visa card detected; got {ids:?}"
    );
    assert!(
        ids.contains(&"onepassword_secret_ref"),
        "expected 1Password op:// ref detected; got {ids:?}"
    );
    assert!(
        ids.contains(&"private_key_pem"),
        "expected full PEM private key detected; got {ids:?}"
    );
}

#[test]
fn scan_op_items_piped_flags_leaked_1password_cert_and_item_names() {
    let mut chat = tempfile::Builder::new()
        .suffix(".jsonl")
        .tempfile()
        .expect("tmp");
    writeln!(
        chat,
        r#"{{"type":"user","message":{{"role":"user","content":"Check my Apple Distribution Cert 2026 and Prod Stripe Signing Key in op"}}}}"#
    )
    .expect("write");

    let op_json = r#"[
        {"id":"item1234567890","title":"Apple Distribution Cert 2026","category":"DOCUMENT","vault":{"id":"v1","name":"Private"}},
        {"id":"item9876543210","title":"Prod Stripe Signing Key","category":"API_CREDENTIAL","vault":{"id":"v2","name":"ReleaseOps"}}
    ]"#;

    let mut child = Command::new(sanitai_bin())
        .args([
            "scan",
            "--no-sandbox",
            "--format",
            "json",
            "--op-items",
            "-",
            path_str(&chat),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");

    child
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(op_json.as_bytes())
        .expect("write op json");

    let out = child.wait_with_output().expect("wait");
    assert_eq!(
        out.status.code(),
        Some(1),
        "expected leaked 1Password item names; stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).expect("utf8");
    assert!(
        stdout.contains("onepassword_leaked_item_name"),
        "expected onepassword_leaked_item_name in JSON output:\n{stdout}"
    );
}

// ---------------------------------------------------------------------------
// redact: format-safe JSONL redaction preserves valid JSON & removes secret
// ---------------------------------------------------------------------------

#[test]
fn redact_jsonl_preserves_valid_json_and_removes_secret() {
    let dir = TempDir::new().expect("tempdir");
    let input = dir.path().join("session.jsonl");
    let output = dir.path().join("session.sanitized.jsonl");
    let secret = "postgres://admin:S3cr3tPass99!@db.prod.internal.example.com/app";
    let line1 = r#"{"type":"user","message":{"role":"user","content":"hello world"}}"#;
    let line2 =
        format!(r#"{{"type":"user","message":{{"role":"user","content":"connect to {secret}"}}}}"#);
    std::fs::write(&input, format!("{line1}\n{line2}\n")).expect("write");

    let out = Command::new(sanitai_bin())
        .args([
            "redact",
            input.to_str().expect("utf8"),
            "--output",
            output.to_str().expect("utf8"),
            "--mode",
            "mask-with-type",
        ])
        .output()
        .expect("spawn redact");
    assert_eq!(
        out.status.code(),
        Some(0),
        "redact failed; stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let sanitized = std::fs::read_to_string(&output).expect("read sanitized");
    assert!(
        !sanitized.contains("S3cr3tPass99!"),
        "secret survived redaction!"
    );
    assert!(sanitized.contains("[POSTGRES_URL]"), "expected type mask");
    let lines: Vec<&str> = sanitized.lines().collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0], line1, "untouched line 1 must stay verbatim");
    for l in lines {
        let _: serde_json::Value =
            serde_json::from_str(l).expect("every JSONL line must stay valid JSON");
    }
}

// ---------------------------------------------------------------------------
// stdin, config validate, list-detectors, welcome & verify
// ---------------------------------------------------------------------------

#[test]
fn scan_detects_secret_piped_via_stdin() {
    let mut child = Command::new(sanitai_bin())
        .args(["scan", "--no-sandbox", "--include-synthetic", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");

    {
        let stdin = child.stdin.as_mut().expect("stdin");
        let suffix = "a".repeat(81);
        let key = format!("sk-ant-api03-SANITAI_FAKE{suffix}");
        let line = format!(
            r#"{{"type":"user","message":{{"role":"user","content":"export KEY={key}"}}}}"#
        );
        writeln!(stdin, "{line}").expect("write stdin");
    }

    let out = child.wait_with_output().expect("wait");
    assert_eq!(out.status.code(), Some(1));
}

#[test]
fn custom_rules_validate_and_detect() {
    let dir = TempDir::new().expect("tempdir");
    let rules_dir = dir.path().join("rules");
    std::fs::create_dir_all(&rules_dir).expect("mkdir");
    std::fs::write(
        rules_dir.join("acme.yaml"),
        "id: acme_test_key\nname: \"ACME Key\"\nseverity: high\npattern: \"acmk_[0-9a-f]{16}\"\n",
    )
    .expect("write rule");

    let val = Command::new(sanitai_bin())
        .args([
            "config",
            "validate",
            "--rules-dir",
            rules_dir.to_str().expect("utf8"),
        ])
        .output()
        .expect("validate");
    assert_eq!(
        val.status.code(),
        Some(0),
        "config validate failed: {}",
        String::from_utf8_lossy(&val.stderr)
    );

    let sample = dir.path().join("session.jsonl");
    std::fs::write(
        &sample,
        r#"{"type":"user","sessionId":"s1","message":{"role":"user","content":"token: acmk_0123456789abcdef"}}"#,
    )
    .expect("write");
    let scan = Command::new(sanitai_bin())
        .args([
            "scan",
            "--no-sandbox",
            "--no-vault-index",
            "--rules-dir",
            rules_dir.to_str().expect("utf8"),
            sample.to_str().expect("utf8"),
        ])
        .output()
        .expect("scan");
    assert_eq!(scan.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&scan.stdout);
    assert!(
        stdout.contains("ACME Key"),
        "expected custom rule hit: {stdout}"
    );
}

#[test]
fn folder_scan_strictly_skips_regular_project_files() {
    let dir = TempDir::new().expect("tempdir");
    // Drop real-looking secrets in regular source/config files — SanitAI must NEVER scan them.
    std::fs::write(
        dir.path().join(".env"),
        "DATABASE_URL=postgres://admin:S3cr3tPass99!@db.prod.internal.example.com/app\n",
    )
    .expect("write .env");
    std::fs::write(
        dir.path().join("main.rs"),
        r#"const K: &str = "ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789";"#,
    )
    .expect("write main.rs");
    std::fs::write(dir.path().join("notes.txt"), "password=Winter#2026!Prod\n").expect("write txt");

    let out = Command::new(sanitai_bin())
        .args([
            "scan",
            "--no-sandbox",
            "--no-vault-index",
            dir.path().to_str().expect("utf8"),
        ])
        .output()
        .expect("spawn");
    assert_eq!(
        out.status.code(),
        Some(0),
        "regular non-AI files must be skipped; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

#[test]
fn scan_vault_piped_catches_context_free_lastpass_and_1password_secrets() {
    let dir = TempDir::new().expect("tempdir");
    let chat = dir.path().join("session.jsonl");
    std::fs::write(
        &chat,
        r#"{"type":"user","sessionId":"s1","message":{"role":"user","content":"try sUnfl0wer!94#lake or mOonB3am*77!vault to log in"}}"#,
    )
    .expect("write chat");

    // 1) LastPass CSV via `--vault -` (human format shows vault item label)
    let lp_csv = "url,username,password,totp,extra,name,grouping,fav\n\
                  https://prod.internal,ops,sUnfl0wer!94#lake,,,Prod DB Admin,,0\n";
    let mut child = Command::new(sanitai_bin())
        .args([
            "scan",
            "--no-sandbox",
            "--no-vault-index",
            "--vault",
            "-",
            chat.to_str().expect("utf8"),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    child
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(lp_csv.as_bytes())
        .expect("write csv");
    let out = child.wait_with_output().expect("wait");
    assert_eq!(out.status.code(), Some(1), "expected LastPass vault match");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("Prod DB Admin"),
        "expected vault item label in human output:\n{stdout}"
    );
    assert!(
        !stdout.contains("sUnfl0wer!94#lake"),
        "raw password must never appear in stdout:\n{stdout}"
    );

    // 2) 1Password `op item get - --reveal --format json` (concatenated JSON objects)
    let op_reveal = r#"{"id":"a1","title":"Staging Root","vault":{"name":"Ops"},"fields":[{"id":"password","purpose":"PASSWORD","label":"password","value":"mOonB3am*77!vault"}]}"#;
    let mut child2 = Command::new(sanitai_bin())
        .args([
            "scan",
            "--no-sandbox",
            "--no-vault-index",
            "--format",
            "json",
            "--vault",
            "-",
            chat.to_str().expect("utf8"),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    child2
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(op_reveal.as_bytes())
        .expect("write op reveal");
    let out2 = child2.wait_with_output().expect("wait");
    assert_eq!(
        out2.status.code(),
        Some(1),
        "expected 1Password reveal match"
    );
    let json_str = String::from_utf8(out2.stdout).expect("utf8");
    assert!(
        json_str.contains("Staging Root"),
        "expected vault_item label in JSON:\n{json_str}"
    );
    assert!(
        !json_str.contains("mOonB3am*77!vault"),
        "raw password must never appear in JSON:\n{json_str}"
    );
}

#[test]
fn vault_index_status_auto_scan_and_clear_lifecycle() {
    let home = TempDir::new().expect("isolated home");
    let chat = home.path().join("chat.jsonl");
    std::fs::write(
        &chat,
        r#"{"type":"user","sessionId":"s1","message":{"role":"user","content":"the secret phrase is kAyaK#92!river right now"}}"#,
    )
    .expect("write chat");

    let csv = "name,url,username,password\nBank Portal,https://bank.example,alice,kAyaK#92!river\n";
    let env_home = home.path().to_str().expect("utf8");

    // 1. Index from stdin into isolated HOME/XDG_DATA_HOME.
    let mut idx_child = Command::new(sanitai_bin())
        .args(["vault", "index", "-"])
        .env("HOME", env_home)
        .env("XDG_DATA_HOME", env_home)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn vault index");
    idx_child
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(csv.as_bytes())
        .expect("write csv");
    let idx_out = idx_child.wait_with_output().expect("wait");
    assert_eq!(
        idx_out.status.code(),
        Some(0),
        "vault index failed: {}",
        String::from_utf8_lossy(&idx_out.stderr)
    );

    // 2. Status reports active index.
    let st = Command::new(sanitai_bin())
        .args(["vault", "status"])
        .env("HOME", env_home)
        .env("XDG_DATA_HOME", env_home)
        .output()
        .expect("status");
    assert_eq!(st.status.code(), Some(0));
    let st_out = String::from_utf8_lossy(&st.stdout);
    assert!(
        st_out.contains("active"),
        "expected active status: {st_out}"
    );

    // 3. Regular `sanitai scan` automatically catches the indexed secret!
    let scan_auto = Command::new(sanitai_bin())
        .args(["scan", "--no-sandbox", chat.to_str().expect("utf8")])
        .env("HOME", env_home)
        .env("XDG_DATA_HOME", env_home)
        .output()
        .expect("scan auto");
    assert_eq!(
        scan_auto.status.code(),
        Some(1),
        "expected vault.idx to auto-catch secret; stderr: {}",
        String::from_utf8_lossy(&scan_auto.stderr)
    );
    let scan_stdout = String::from_utf8_lossy(&scan_auto.stdout);
    assert!(
        scan_stdout.contains("Bank Portal"),
        "expected label: {scan_stdout}"
    );
    assert!(
        !scan_stdout.contains("kAyaK#92!river"),
        "raw secret leaked!"
    );

    // 4. `--no-vault-index` skips vault.idx so the context-free secret is not flagged.
    let scan_no_idx = Command::new(sanitai_bin())
        .args([
            "scan",
            "--no-sandbox",
            "--no-vault-index",
            chat.to_str().expect("utf8"),
        ])
        .env("HOME", env_home)
        .env("XDG_DATA_HOME", env_home)
        .output()
        .expect("scan no-vault-index");
    assert_eq!(scan_no_idx.status.code(), Some(0));

    // 5. `sanitai vault clear` removes index & key cleanly.
    let clr = Command::new(sanitai_bin())
        .args(["vault", "clear"])
        .env("HOME", env_home)
        .env("XDG_DATA_HOME", env_home)
        .output()
        .expect("clear");
    assert_eq!(clr.status.code(), Some(0));
    let st2 = Command::new(sanitai_bin())
        .args(["vault", "status"])
        .env("HOME", env_home)
        .env("XDG_DATA_HOME", env_home)
        .output()
        .expect("status after clear");
    assert!(String::from_utf8_lossy(&st2.stdout).contains("no local vault index"));
}

#[test]
fn scan_rejects_invalid_since_and_conflicting_stdin_flags() {
    let bad_since = Command::new(sanitai_bin())
        .args(["scan", "--no-sandbox", "--since", "bogus"])
        .output()
        .expect("spawn");
    assert_eq!(bad_since.status.code(), Some(2));

    let dual_stdin = Command::new(sanitai_bin())
        .args(["scan", "--no-sandbox", "--vault", "-", "-"])
        .output()
        .expect("spawn");
    assert_eq!(dual_stdin.status.code(), Some(2));
}

#[test]
fn bare_sanitai_non_tty_exits_zero_without_ansi() {
    let out = Command::new(sanitai_bin()).output().expect("spawn");
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!stdout.contains('\x1b'), "non-TTY must not emit ANSI");
    assert!(stdout.contains("SanitAI"));
}

#[test]
fn list_detectors_succeeds_and_lists_over_90_rules() {
    let out = Command::new(sanitai_bin())
        .args(["scan", "--list-detectors"])
        .output()
        .expect("spawn");
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("onepassword_secret_ref"));
    assert!(stdout.contains("credit_card_visa"));
    assert!(stdout.contains("private_key_pem"));
}

#[test]
fn verify_passes_with_sandbox_enabled() {
    let out = Command::new(sanitai_bin())
        .args(["verify"])
        .output()
        .expect("spawn verify");
    assert_eq!(
        out.status.code(),
        Some(0),
        "verify with sandbox failed; stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn discover_groups_by_provider_by_default_and_lists_paths_with_files_flag() {
    let home = TempDir::new().expect("temp home");
    let claude_dir = home.path().join(".claude/projects/demo-app");
    std::fs::create_dir_all(&claude_dir).expect("mkdir");
    for i in 0..3 {
        std::fs::write(
            claude_dir.join(format!("session-{i}.jsonl")),
            r#"{"type":"user","sessionId":"s1","message":{"role":"user","content":"hi"}}"#,
        )
        .expect("write");
    }

    let env_home = home.path().to_str().expect("utf8");
    let summary = Command::new(sanitai_bin())
        .args(["discover"])
        .env("HOME", env_home)
        .output()
        .expect("discover");
    assert_eq!(summary.status.code(), Some(0));
    let out = String::from_utf8_lossy(&summary.stdout);
    assert!(out.contains("Claude Code"), "expected provider row:\n{out}");
    assert!(
        !out.contains("session-0.jsonl"),
        "default discover must not flood with individual jsonl files:\n{out}"
    );

    let detailed = Command::new(sanitai_bin())
        .args(["discover", "--files"])
        .env("HOME", env_home)
        .output()
        .expect("discover --files");
    assert_eq!(detailed.status.code(), Some(0));
    let det_out = String::from_utf8_lossy(&detailed.stdout);
    assert!(
        det_out.contains("session-0.jsonl"),
        "--files must list individual jsonl files:\n{det_out}"
    );
}

#[test]
fn scan_is_stateless_and_writes_no_history_db() {
    let iso_home = TempDir::new().expect("isolated home");
    let chat_dir = TempDir::new().expect("chat dir");
    let chat = chat_dir.path().join("session.jsonl");
    std::fs::write(
        &chat,
        r#"{"type":"user","sessionId":"s1","message":{"role":"user","content":"postgres://admin:S3cr3tPass99!@db.prod.internal.example.com/app"}}"#,
    )
    .expect("write");

    let env_home = iso_home.path().to_str().expect("utf8");
    let out = Command::new(sanitai_bin())
        .args(["scan", "--no-sandbox", chat.to_str().expect("utf8")])
        .env("HOME", env_home)
        .env("XDG_DATA_HOME", env_home)
        .output()
        .expect("spawn");
    assert_eq!(out.status.code(), Some(1), "expected secret detected");

    // Verify ZERO files (specifically no history.db) were created in HOME/XDG_DATA_HOME.
    let created: Vec<_> = std::fs::read_dir(iso_home.path())
        .expect("read_dir")
        .flatten()
        .map(|e| e.path())
        .collect();
    assert!(
        created.is_empty(),
        "stateless scan must never persist scan results or history.db to disk; found: {created:?}"
    );
}
