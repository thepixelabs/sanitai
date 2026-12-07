//! Modern high-precision cloud, AI, SaaS, and infrastructure provider rules.

use crate::regex_detector::{entropy_gate_4_0, plain, plain_cap, Matcher, Rule};
use sanitai_core::{finding::Confidence, traits::Category};

/// Reject pure lowercase/uppercase snake_case identifiers like
/// `re_initialize_connection_handler` on `resend_api_key`.
fn resend_key_gate(s: &str) -> Option<Confidence> {
    let body = s.strip_prefix("re_").unwrap_or(s);
    let pure_lower_snake = body.chars().all(|c| c.is_ascii_lowercase() || c == '_');
    let pure_upper_snake = body.chars().all(|c| c.is_ascii_uppercase() || c == '_');
    if pure_lower_snake || pure_upper_snake {
        None
    } else {
        Some(Confidence::High)
    }
}

pub(crate) fn rules() -> Vec<Rule> {
    vec![
        Rule {
            id: "aws_session_token",
            display_name: "AWS Session Token",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: plain_cap(
                r#"(?i)aws_session_token["']?\s*[=:]\s*["']?([A-Za-z0-9/+=]{100,})"#,
                1,
            ),
            validate: Some(entropy_gate_4_0),
            keywords: Some(&["aws_session_token"]),
            use_stopwords: false,
        },
        Rule {
            id: "supabase_pat",
            display_name: "Supabase Personal Access Token",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r"\bsbp_[0-9a-f]{40}\b")),
            validate: None,
            keywords: Some(&["sbp_"]),
            use_stopwords: false,
        },
        Rule {
            id: "supabase_secret_key",
            display_name: "Supabase Secret Key",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r"\bsb_secret_[A-Za-z0-9_-]{24,}\b")),
            validate: None,
            keywords: Some(&["sb_secret_"]),
            use_stopwords: false,
        },
        Rule {
            id: "resend_api_key",
            display_name: "Resend API Key",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r"\bre_[A-Za-z0-9_]{24,}\b")),
            validate: Some(resend_key_gate),
            keywords: Some(&["re_"]),
            use_stopwords: false,
        },
        Rule {
            id: "tailscale_key",
            display_name: "Tailscale Key",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(
                r"\btskey-(?:auth|api|client|ephem)-[A-Za-z0-9_-]{20,}\b",
            )),
            validate: None,
            keywords: Some(&["tskey-"]),
            use_stopwords: false,
        },
        Rule {
            id: "google_oauth_client_secret",
            display_name: "Google OAuth Client Secret",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r"\bGOCSPX-[A-Za-z0-9_-]{24,35}\b")),
            validate: None,
            keywords: Some(&["GOCSPX-"]),
            use_stopwords: false,
        },
        Rule {
            id: "google_oauth_access_token",
            display_name: "Google OAuth Access Token",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r"\bya29\.[A-Za-z0-9_-]{50,}\b")),
            validate: None,
            keywords: Some(&["ya29."]),
            use_stopwords: false,
        },
        Rule {
            id: "groq_api_key",
            display_name: "Groq API Key",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r"\bgsk_[A-Za-z0-9]{48,60}\b")),
            validate: None,
            keywords: Some(&["gsk_"]),
            use_stopwords: false,
        },
        Rule {
            id: "xai_api_key",
            display_name: "xAI API Key",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r"\bxai-[A-Za-z0-9]{60,100}\b")),
            validate: None,
            keywords: Some(&["xai-"]),
            use_stopwords: false,
        },
        Rule {
            id: "perplexity_api_key",
            display_name: "Perplexity API Key",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r"\bpplx-[A-Za-z0-9]{40,60}\b")),
            validate: None,
            keywords: Some(&["pplx-"]),
            use_stopwords: false,
        },
        Rule {
            id: "openrouter_api_key",
            display_name: "OpenRouter API Key",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r"\bsk-or-v1-[0-9a-f]{64}\b")),
            validate: None,
            keywords: Some(&["sk-or-v1-"]),
            use_stopwords: false,
        },
        Rule {
            id: "planetscale_token",
            display_name: "PlanetScale Token",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r"\bpscale_(?:tkn|pw|oauth)_[A-Za-z0-9_.\-]{32,}\b")),
            validate: None,
            keywords: Some(&["pscale_"]),
            use_stopwords: false,
        },
        Rule {
            id: "neon_api_key",
            display_name: "Neon API Key",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r"\bnapi_[A-Za-z0-9]{40,80}\b")),
            validate: None,
            keywords: Some(&["napi_"]),
            use_stopwords: false,
        },
        Rule {
            id: "render_api_key",
            display_name: "Render API Key",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r"\brnd_[A-Za-z0-9]{24,48}\b")),
            validate: None,
            keywords: Some(&["rnd_"]),
            use_stopwords: false,
        },
        Rule {
            id: "netlify_pat",
            display_name: "Netlify Personal Access Token",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r"\bnfp_[A-Za-z0-9]{36,48}\b")),
            validate: None,
            keywords: Some(&["nfp_"]),
            use_stopwords: false,
        },
        Rule {
            id: "grafana_token",
            display_name: "Grafana Token",
            category: Category::Credential,
            base_confidence: Confidence::High,
            // May end with `=`, so omit trailing `\b`.
            matcher: Matcher::Plain(plain(r"\bgl(?:c|sa)_[A-Za-z0-9+/=_-]{30,}")),
            validate: None,
            keywords: Some(&["glc_", "glsa_"]),
            use_stopwords: false,
        },
        Rule {
            id: "posthog_personal_api_key",
            display_name: "PostHog Personal API Key",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r"\bphx_[A-Za-z0-9]{36,64}\b")),
            validate: None,
            keywords: Some(&["phx_"]),
            use_stopwords: false,
        },
        Rule {
            id: "crates_io_token",
            display_name: "crates.io API Token",
            category: Category::Credential,
            base_confidence: Confidence::High,
            matcher: Matcher::Plain(plain(r"\bcio[A-Za-z0-9]{32}\b")),
            validate: None,
            keywords: Some(&["cio"]),
            use_stopwords: false,
        },
        Rule {
            id: "stripe_test_restricted_key",
            display_name: "Stripe Restricted Key (test)",
            category: Category::Credential,
            base_confidence: Confidence::Medium,
            matcher: Matcher::Plain(plain(r"\brk_test_[A-Za-z0-9]{24,}\b")),
            validate: None,
            keywords: Some(&["rk_test_"]),
            use_stopwords: false,
        },
    ]
}
