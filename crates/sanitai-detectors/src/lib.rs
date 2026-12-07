// sanitai-detectors: regex, entropy, and heuristic detector implementations.
//
// IMPORTANT: Never log `Finding::matched_raw` or any secret value in this
// crate. All `tracing` calls are audited to carry only detector ids,
// byte lengths, and counts.

#![deny(clippy::unwrap_used)]

pub mod context_classifier;
pub mod cross_turn;
pub mod custom_rules;
pub mod keyword_filter;
pub mod known_examples;
mod password_heuristics;
pub mod reconciler;
pub mod regex_detector;
pub mod rules_certs;
pub mod rules_onepassword;
pub mod rules_passwords;
pub mod rules_pci;
pub mod rules_providers;
pub mod stopwords;
pub mod transform;
pub mod vault_detector;
pub mod vault_index;
pub mod vault_parser;
pub mod watchlist;
mod yaml_rule;

pub use context_classifier::{ContextClassifier, ContextClassifierConfig};
pub use cross_turn::{CrossTurnCandidate, CrossTurnConfig, CrossTurnCorrelator};
pub use custom_rules::{
    validate_rules_in_dirs, CustomRuleError, CustomRuleSummary, CustomRulesDetector,
};
pub use keyword_filter::KeywordFilter;
pub use reconciler::SpanReconciler;
pub use regex_detector::{
    display_name_for, iban_valid, list_builtin_rules, luhn_valid, rationale_for,
    register_rule_metadata, shannon_entropy, RegexDetector, RuleInfo,
};
pub use transform::{TransformConfig, TransformDetector};
pub use vault_detector::{VaultDetector, VaultStats};
pub use vault_index::{VaultIndex, VaultIndexDetector, VaultIndexStats, VaultIndexStatus};
pub use vault_parser::{
    parse_vault_bytes, ParsedVault, VaultEntry, VaultError, VaultFormat, VaultSecretKind,
};
pub use watchlist::{WatchlistDetector, WatchlistEntry, WatchlistError};
