//! End-to-end integration tests for the detector engine overhaul:
//! - `turn_offset` propagation, confidence ceiling, `with_filter` / `with_disabled`,
//!   `list_builtin_rules`, dynamic metadata registry
//! - Passwords & auth rules (JSON assignments, passphrases, paren passwords,
//!   HTTP Bearer/Basic, URL basic auth, CLI password flags, natural-language,
//!   MySQL/AMQP/JDBC URLs)
//! - Formatted credit cards (Visa, Mastercard, Amex, Discover, JCB, Diners) & spaced IBAN
//! - Certificates & keys (full PEM blocks, JSON-escaped PEM, PGP, X.509, CSR,
//!   PKCS, age, PuTTY, WireGuard, Apple signing identity, cert passphrases)
//! - 1Password rules + `WatchlistDetector`
//! - Fixed provider rules + all modern provider rules + assignment-context FP checks
//! - `SpanReconciler` end-to-end with `RegexDetector` + `TransformDetector`

use base64::{engine::general_purpose::STANDARD, Engine as _};
use sanitai_core::{
    chunk::{Chunk, DetectorScratch, OffsetMap},
    finding::{Confidence, Finding},
    traits::{Detector, Reconciler},
};
use sanitai_detectors::{
    display_name_for, list_builtin_rules, rationale_for, register_rule_metadata, RegexDetector,
    SpanReconciler, TransformDetector,
};
use std::path::PathBuf;
use std::sync::Arc;

fn scan_with(det: &RegexDetector, input: &str, turn_offset: usize) -> Vec<Finding> {
    let chunk = Chunk {
        bytes: input.as_bytes(),
        offset_map: OffsetMap::new_linear(0),
        turn_offset,
        is_message_start: turn_offset == 0,
        turn_id: (Arc::new(PathBuf::from("/tmp/overhaul")), 0),
        line_in_file: Some(12),
    };
    let mut scratch = DetectorScratch::default();
    let mut out = Vec::new();
    det.scan(&chunk, &mut scratch, &mut out);
    out
}

fn scan(input: &str) -> Vec<Finding> {
    scan_with(&RegexDetector::new(), input, 0)
}

fn find_by<'a>(findings: &'a [Finding], id: &str) -> Option<&'a Finding> {
    findings.iter().find(|f| f.detector_id == id)
}

// ---------------------------------------------------------------------------
// Core RegexDetector fixes
// ---------------------------------------------------------------------------

#[test]
fn regex_detector_propagates_turn_offset() {
    let det = RegexDetector::new();
    let input = "prefix AKIAJ5Q3Z7MX4PB2LQ9K suffix";
    let findings = scan_with(&det, input, 4096);
    let f = find_by(&findings, "aws_access_key_id").expect("aws key");
    assert_eq!(f.byte_range, (4096 + 7)..(4096 + 27));
}

#[test]
fn validator_never_promotes_above_base_confidence() {
    // Medium rules using entropy_gate_3_5 / entropy_gate_4_0 must remain Medium,
    // never promoted to High.
    let cf_tok = format!(
        "SANITAIFAKE{}",
        "0123456789abcdef"
            .repeat(2)
            .chars()
            .take(29)
            .collect::<String>()
    );
    let f = scan(&format!("CLOUDFLARE_API_TOKEN={cf_tok}"));
    let cf = find_by(&f, "cloudflare_api_token").expect("cloudflare token");
    assert_eq!(cf.confidence, Confidence::Medium);

    let atl_tok = format!("SANITAIFAKE{}", "0123456789abc");
    let f = scan(&format!("ATLASSIAN_API_TOKEN={atl_tok}"));
    let atl = find_by(&f, "atlassian_api_token").expect("atlassian token");
    assert_eq!(atl.confidence, Confidence::Medium);

    let f = scan("ASANA_PAT=1234567890abcdef1234567890abcdef");
    let asana = find_by(&f, "asana_pat").expect("asana pat");
    assert_eq!(asana.confidence, Confidence::Medium);

    let f = scan("ALGOLIA_ADMIN_KEY=1234567890abcdef1234567890abcdef");
    let algolia = find_by(&f, "algolia_api_key").expect("algolia key");
    assert_eq!(algolia.confidence, Confidence::Medium);

    let f = scan("VAULT_TOKEN=s.xK9mP2qR7nL4wB8vJ5cY1eT6uA3dH0fG");
    let vault = find_by(&f, "vault_legacy_token").expect("vault legacy");
    assert_eq!(vault.confidence, Confidence::Medium);
}

#[test]
fn filter_and_list_builtin_rules_and_dynamic_metadata() {
    let all = list_builtin_rules();
    assert!(
        all.len() >= 90,
        "expected >= 90 built-in rules, got {}",
        all.len()
    );
    assert!(all
        .iter()
        .any(|r| r.id == "onepassword_service_account_token"));
    assert!(all.iter().any(|r| r.id == "supabase_pat"));

    let disabled = RegexDetector::with_disabled(&["aws_access_key_id".to_owned()]);
    assert!(find_by(
        &scan_with(&disabled, "AKIAJ5Q3Z7MX4PB2LQ9K", 0),
        "aws_access_key_id"
    )
    .is_none());

    let only_aws = RegexDetector::with_filter(&["aws_access_key_id".to_owned()], &[]);
    assert_eq!(only_aws.active_rule_count(), 1);
    let f = scan_with(
        &only_aws,
        "AKIAJ5Q3Z7MX4PB2LQ9K ghp_abcdefghijklmnopqrstuvwxyz0123456789",
        0,
    );
    assert!(find_by(&f, "aws_access_key_id").is_some());
    assert!(find_by(&f, "github_pat_classic").is_none());

    register_rule_metadata(
        "synthetic_test_dynamic_rule",
        "Synthetic Dynamic Rule",
        "Registered for metadata test",
    );
    assert_eq!(
        display_name_for("synthetic_test_dynamic_rule"),
        "Synthetic Dynamic Rule"
    );
    assert_eq!(
        rationale_for("synthetic_test_dynamic_rule"),
        "Registered for metadata test"
    );
}

// ---------------------------------------------------------------------------
// Passwords & Auth
// ---------------------------------------------------------------------------

#[test]
fn password_assignments_json_passphrases_parens_and_fp_rejection() {
    const DET: &str = "generic_password_assignment";
    for positive in [
        r#"{"password": "realPass123!"}"#,
        r#"{"api_key": "xK9mP2qR7nLwF5vB3tY8"}"#,
        r#"{"secret": "7D4pQ9vR2mK4nL8zT5jB"}"#,
        r#"passphrase = "correct horse battery staple""#,
        r#"master_password: "My Dog 2026!""#,
        "password=Ab3x(9kLm2Pq7!)",
        "password=Xy9yourKq2!m",
        "db_pass=ProdDb99!xK",
        "smtp_password=MailRelay2026!",
        "pgpassword=PgRoot99!xL",
        "mysql_pwd=MySql88!qZ",
    ] {
        let f = scan(positive);
        let hit = find_by(&f, DET);
        assert!(hit.is_some(), "expected {DET} on {positive:?}");
        assert_eq!(hit.expect("hit").confidence, Confidence::Medium);
    }

    for negative in [
        r#"{"next_page_token": "Ch4KDAi39sK9mP2qR7nLwF5vB3tY8"}"#,
        r#"{"password": "https://example.com/reset-password"}"#,
        "private_key: /etc/ssl/private/server.key",
        "token: ./secrets/token.json",
        "token: bearer",
        "token: basic",
        "api_secret = my_snake_case_identifier",
        "client_secret = clientSecretValue",
        "password = your_password_here",
        r#"{"password": "please enter a valid password here"}"#,
    ] {
        assert!(
            find_by(&scan(negative), DET).is_none(),
            "expected NO {DET} on {negative:?}"
        );
    }
}

#[test]
fn http_auth_url_cli_natural_language_and_db_urls() {
    // HTTP Bearer
    let f = scan("Authorization: Bearer xK9mP2qR7nLwF5vB3tY8hD1jC6wE4zA2");
    assert_eq!(
        find_by(&f, "http_auth_bearer").map(|x| x.confidence.clone()),
        Some(Confidence::High)
    );

    // HTTP Basic (valid base64 user:pass vs placeholder)
    let good_b64 = STANDARD.encode("admin:RealProdPass99!");
    let f = scan(&format!("Authorization: Basic {good_b64}"));
    assert!(find_by(&f, "http_auth_basic").is_some());
    let bad_b64 = STANDARD.encode("admin:password");
    assert!(find_by(
        &scan(&format!("Authorization: Basic {bad_b64}")),
        "http_auth_basic"
    )
    .is_none());

    // URL Basic Auth
    let f = scan("https://deploy:S3cr3tPass!@api.prod.example.net/v1");
    assert_eq!(
        find_by(&f, "url_basic_auth").map(|x| x.confidence.clone()),
        Some(Confidence::High)
    );
    let f_local = scan("http://admin:admin@localhost:8080/health");
    assert_eq!(
        find_by(&f_local, "url_basic_auth").map(|x| x.confidence.clone()),
        Some(Confidence::Low)
    );

    // CLI password flags
    for cmd in [
        "curl -s -u admin:RealCurlPass99! https://api.example.com",
        "sshpass -p 'SshSecret2026!' ssh root@10.0.0.5",
        "openssl pkcs12 -in app.p12 -passin pass:CertPass99!",
        "keytool -list -keystore app.jks -storepass JksSecret88!",
        "docker login -u me -p DckrPass99! registry.io",
        "security import cert.p12 -k login.keychain -P KeychainPass99!",
        "mysql -u root -pMySqlPass99! prod_db",
    ] {
        assert!(
            find_by(&scan(cmd), "cli_password_flag").is_some(),
            "expected cli_password_flag on {cmd:?}"
        );
    }
    for safe_cmd in [
        "docker login -u me --password-stdin registry.io",
        "mysql -u root -p prod_db",
        "curl -u user:password https://example.com",
        "mysql -u root -p${DB_PASS} prod_db",
    ] {
        assert!(
            find_by(&scan(safe_cmd), "cli_password_flag").is_none(),
            "must NOT fire cli_password_flag on {safe_cmd:?}"
        );
    }

    // Natural language password
    assert!(find_by(
        &scan("my wifi password is Hunter2026!"),
        "natural_language_password"
    )
    .is_some());
    assert!(find_by(
        &scan("the root password is stored in 1Password"),
        "natural_language_password"
    )
    .is_none());

    // MySQL with db_url_gate, AMQP, JDBC
    assert_eq!(
        find_by(&scan("mysql://root:root@localhost:3306/dev"), "mysql_url")
            .map(|x| x.confidence.clone()),
        Some(Confidence::Low)
    );
    assert_eq!(
        find_by(
            &scan("amqps://svc:MqPass99!@broker.prod.net/vhost"),
            "amqp_url"
        )
        .map(|x| x.confidence.clone()),
        Some(Confidence::High)
    );
    assert_eq!(
        find_by(
            &scan("jdbc:postgresql://db.prod.net:5432/app?user=svc&password=JdbcPass99!"),
            "jdbc_url"
        )
        .map(|x| x.confidence.clone()),
        Some(Confidence::High)
    );
}

// ---------------------------------------------------------------------------
// PCI & IBAN
// ---------------------------------------------------------------------------

#[test]
fn formatted_credit_cards_and_spaced_iban() {
    // Spaces and dashes across all 6 card networks (synthetic Luhn-valid numbers).
    let cases = [
        ("card 4242 4242 4242 4242", "credit_card_visa"),
        ("card 4242-4242-4242-4242", "credit_card_visa"),
        ("card 5555 5555 5555 4444", "credit_card_mastercard"),
        ("card 2221-0000-0000-0009", "credit_card_mastercard"),
        ("card 3782 822463 10005", "credit_card_amex"),
        ("card 3782-822463-10005", "credit_card_amex"),
        ("card 6011 1111 1111 1117", "credit_card_discover"),
        ("card 6011-0009-9013-9424", "credit_card_discover"),
        ("card 3566 0020 2036 0505", "credit_card_jcb"),
        ("card 3622 720627 1667", "credit_card_diners"),
        ("card 3056-930902-5904", "credit_card_diners"),
    ];
    for (text, id) in cases {
        assert!(
            find_by(&scan(text), id).is_some(),
            "expected {id} on {text:?}"
        );
    }

    // Mixed separators and all-same digits rejected.
    assert!(find_by(&scan("4242-4242 4242 4242"), "credit_card_visa").is_none());
    assert!(find_by(&scan("4444444444444444"), "credit_card_visa").is_none());

    // Spaced IBAN & unspaced IBAN followed by uppercase word.
    assert!(find_by(&scan("IBAN GB82 WEST 1234 5698 7654 32"), "iban").is_some());
    assert!(find_by(&scan("DE89 3704 0044 0532 0130 00"), "iban").is_some());
    assert!(find_by(&scan("BE68539007547034 OK"), "iban").is_some());
}

// ---------------------------------------------------------------------------
// Certificates & Keys
// ---------------------------------------------------------------------------

#[test]
fn certificates_pem_blocks_and_key_formats() {
    let body = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7";

    // JSON-escaped PEM private key
    let json_pem =
        format!(r#"{{"key": "-----BEGIN PRIVATE KEY-----\n{body}\n-----END PRIVATE KEY-----"}}"#);
    assert!(find_by(&scan(&json_pem), "private_key_pem").is_some());

    // PGP private key block with Version header
    let pgp_priv = format!(
        "-----BEGIN PGP PRIVATE KEY BLOCK-----\nVersion: GnuPG v2\n\n{body}\n-----END PGP PRIVATE KEY BLOCK-----"
    );
    assert!(find_by(&scan(&pgp_priv), "private_key_pem").is_some());

    // X.509 certificate, CSR, PKCS12, PGP message
    let cert = format!("-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----");
    assert_eq!(
        find_by(&scan(&cert), "x509_certificate_pem").map(|x| x.confidence.clone()),
        Some(Confidence::Medium)
    );
    let csr =
        format!("-----BEGIN CERTIFICATE REQUEST-----\n{body}\n-----END CERTIFICATE REQUEST-----");
    assert!(find_by(&scan(&csr), "certificate_signing_request_pem").is_some());
    let pkcs = format!("-----BEGIN PKCS12-----\n{body}\n-----END PKCS12-----");
    assert!(find_by(&scan(&pkcs), "pkcs_bundle_pem").is_some());
    let pgp_msg = format!("-----BEGIN PGP MESSAGE-----\n{body}\n-----END PGP MESSAGE-----");
    assert!(find_by(&scan(&pgp_msg), "pgp_message_block").is_some());

    // age, PuTTY, WireGuard, Apple signing identity, cert passphrase
    let age = format!("AGE-SECRET-KEY-1{}", "Q".repeat(58));
    assert!(find_by(&scan(&age), "age_secret_key").is_some());
    assert!(find_by(&scan("PuTTY-User-Key-File-3: ssh-rsa"), "putty_private_key").is_some());
    let wg = "[Interface]\nPrivateKey = xK9mP2qR7nLwF5vB3tY8hD1jC6wE4zA2uI0oP3nM5qR=";
    assert!(find_by(&scan(wg), "wireguard_private_key").is_some());
    let apple = r#"codesign -s "Developer ID Application: Acme Corp (AB12CD34EF)" app.dmg"#;
    assert!(find_by(&scan(apple), "apple_signing_identity").is_some());
    assert!(find_by(
        &scan(r#"codesign -s "Developer ID Application: Acme Corp (XXXXXXXXXX)" app.dmg"#),
        "apple_signing_identity"
    )
    .is_none());
    assert!(find_by(
        &scan("APPLE_CERTIFICATE_PASSWORD=RealCertPass99!"),
        "certificate_file_passphrase"
    )
    .is_some());
}

// ---------------------------------------------------------------------------
// 1Password & Modern Providers + Fixed Provider Rules
// ---------------------------------------------------------------------------

#[test]
fn onepassword_rules_detect_tokens_refs_and_cli() {
    let sa = format!("ops_eyJ{}", "aBcDeFgHiJ0123456789".repeat(5));
    assert!(find_by(&scan(&sa), "onepassword_service_account_token").is_some());

    let sk = "A3-ABCDEF-123456-78901-ABCDE-FGHIJ-KLMNO";
    assert!(find_by(&scan(sk), "onepassword_secret_key").is_some());

    let ref_unquoted = scan("use op://Private/Apple Signing Cert/password and deploy");
    let r = find_by(&ref_unquoted, "onepassword_secret_ref").expect("op ref");
    assert_eq!(r.matched_raw, "op://Private/Apple Signing Cert/password");
    assert_eq!(r.confidence, Confidence::Medium);

    assert!(find_by(
        &scan("OP_CONNECT_TOKEN=xK9mP2qR7nLwF5vB3tY8hD1jC6"),
        "onepassword_env_token"
    )
    .is_some());
    assert!(find_by(
        &scan(r#"op item get --vault "Production" "Apple Signing Cert""#),
        "onepassword_cli_item_ref"
    )
    .is_some());
}

#[test]
fn fixed_and_modern_provider_rules() {
    // 34-char HF token, 160-char OpenAI proj key, Anthropic oat01, AWS secret ending in `=`
    assert!(find_by(
        &scan(&format!("hf_{}", "aBcDeFgHiJkLmNoPqRsTuVwXyZ01234567")),
        "huggingface_token"
    )
    .is_some());
    assert!(find_by(
        &scan(&format!("sk-proj-{}", "a".repeat(160))),
        "openai_project_key"
    )
    .is_some());
    assert!(find_by(
        &scan(&format!("sk-ant-oat01-{}", "a".repeat(50))),
        "anthropic_api_key"
    )
    .is_some());
    let aws_sec = r#""aws_secret_access_key": "xK9mP2qR7nLwF5vB3tY8hD1jC6wE4zA2uI0oP3n=""#;
    assert!(find_by(&scan(aws_sec), "aws_secret_access_key").is_some());
    assert!(find_by(
        &scan(&format!("ntn_{}", "A".repeat(43))),
        "notion_integration_token"
    )
    .is_some());
    assert!(find_by(
        &scan(&format!("fm2_{}", "A".repeat(45))),
        "fly_io_api_token"
    )
    .is_some());
    assert!(find_by(
        &scan("xapp-1-A0123456789-1234567890123-abcdef0123456789abcdef0123456789"),
        "slack_token"
    )
    .is_some());
    assert_eq!(
        find_by(
            &scan(&format!("vcp_{}", "A".repeat(30))),
            "vercel_access_token"
        )
        .map(|f| f.confidence.clone()),
        Some(Confidence::High)
    );
    assert_eq!(
        find_by(
            &scan(concat!(
                "TWILIO_ACCOUNT_SID=",
                "AC",
                "0123456789abcdef0123456789abcdef"
            )),
            "twilio_account_sid"
        )
        .map(|f| f.confidence.clone()),
        Some(Confidence::Low)
    );
    // Assignment-context enforcement: bare hex in a chunk mentioning Datadog/Twilio/Jira must NOT fire.
    assert!(find_by(
        &scan("datadog docs mention hash abcdef1234567890abcdef1234567890"),
        "datadog_api_key"
    )
    .is_none());
    assert!(find_by(
        &scan("jira ticket reference SANITAIFAKE0123456789abc"),
        "atlassian_api_token"
    )
    .is_none());
    // CLOUDFLARE_API_KEY now fires thanks to overlapping AC filter!
    let cf_global: String = "0123456789abcdef".repeat(3).chars().take(37).collect();
    assert!(find_by(
        &scan(&format!("CLOUDFLARE_API_KEY={cf_global}")),
        "cloudflare_global_api_key"
    )
    .is_some());

    // Modern providers
    let modern: Vec<(String, &str)> = vec![
        (
            format!(
                "AWS_SESSION_TOKEN={}",
                "xK9mP2qR7nLwF5vB3tY8hD1jC6wE4zA2".repeat(4)
            ),
            "aws_session_token",
        ),
        (format!("sbp_{}", "a".repeat(40)), "supabase_pat"),
        (
            format!("sb_secret_{}", "A".repeat(28)),
            "supabase_secret_key",
        ),
        (
            "re_12345678_AbCdEfGhIjKlMnOpQrStUvWx".to_owned(),
            "resend_api_key",
        ),
        (format!("tskey-auth-{}", "A".repeat(24)), "tailscale_key"),
        (
            format!("GOCSPX-{}", "A".repeat(28)),
            "google_oauth_client_secret",
        ),
        (
            format!("ya29.{}", "A".repeat(55)),
            "google_oauth_access_token",
        ),
        (format!("gsk_{}", "A".repeat(52)), "groq_api_key"),
        (format!("xai-{}", "A".repeat(64)), "xai_api_key"),
        (format!("pplx-{}", "A".repeat(48)), "perplexity_api_key"),
        (format!("sk-or-v1-{}", "a".repeat(64)), "openrouter_api_key"),
        (
            format!("pscale_tkn_{}", "A".repeat(36)),
            "planetscale_token",
        ),
        (format!("napi_{}", "A".repeat(48)), "neon_api_key"),
        (format!("rnd_{}", "A".repeat(28)), "render_api_key"),
        (format!("nfp_{}", "A".repeat(40)), "netlify_pat"),
        (format!("glsa_{}", "A".repeat(36)), "grafana_token"),
        (
            format!("phx_{}", "A".repeat(40)),
            "posthog_personal_api_key",
        ),
        (format!("cio{}", "A".repeat(32)), "crates_io_token"),
        (
            format!("rk_test_{}", "A".repeat(28)),
            "stripe_test_restricted_key",
        ),
    ];
    for (sample, id) in &modern {
        assert!(
            find_by(&scan(sample), id).is_some(),
            "expected {id} to fire"
        );
    }
    // Resend must NOT fire on snake_case identifiers.
    assert!(find_by(
        &scan("re_initialize_connection_handler_pool"),
        "resend_api_key"
    )
    .is_none());
}

#[test]
fn reconciler_dedups_generic_vs_specific_and_pipeline_has_no_raw_duplicates() {
    let regex = Arc::new(RegexDetector::new());
    let transform = TransformDetector::with_defaults(Arc::clone(&regex));
    let input = format!("api_key=sk_live_{}", "A".repeat(28));
    let chunk = Chunk {
        bytes: input.as_bytes(),
        offset_map: OffsetMap::new_linear(0),
        turn_offset: 0,
        is_message_start: true,
        turn_id: (Arc::new(PathBuf::from("/tmp/pipe")), 0),
        line_in_file: None,
    };
    let mut scratch = DetectorScratch::default();
    let mut raw_out = Vec::new();
    regex.scan(&chunk, &mut scratch, &mut raw_out);
    transform.scan(&chunk, &mut scratch, &mut raw_out);

    let reconciled = SpanReconciler::new().reconcile(0..input.len(), raw_out);
    assert_eq!(reconciled.len(), 1);
    assert_eq!(reconciled[0].detector_id, "stripe_live_secret_key");
}
