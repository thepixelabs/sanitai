// sanitai — scan LLM conversation histories for leaked secrets and PII.
//
// 100% local processing. No network calls. Sandboxed via seccomp-bpf (Linux)
// or Seatbelt (macOS) before untrusted input is read.
//
// Exit codes:
//   0 — clean (no reportable findings)
//   1 — findings present (suppressed with --exit-zero)
//   2 — fatal error (I/O, parse failure, config error)

#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]

use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};

mod commands;
mod discover_cmd;
mod output;
mod progress;
mod sarif;
mod vault_cmd;

// ---------------------------------------------------------------------------
// CLI Arg types
// ---------------------------------------------------------------------------

#[derive(Parser)]
#[command(
    name = "sanitai",
    version,
    about = "Scan AI conversation histories for leaked secrets — 100% local, no network",
    long_about = "SanitAI strictly scans AI conversation histories and exports (Claude Code/Desktop/Web, \
                  ChatGPT, Cursor, VS Code Copilot, Gemini CLI, Antigravity, Codex CLI, OpenCode, \
                  Cline/Roo, Aider, MCP configs, and .zip exports) for leaked passwords, credit cards, \
                  certificates, private keys, API tokens, and password-manager secrets (1Password, \
                  LastPass, Bitwarden, Apple Passwords, KeePassXC). Regular project files are never \
                  scanned. All processing is local and sandboxed; no data ever leaves the machine."
)]
struct Cli {
    /// Increase log verbosity. Use up to -vvvv for trace output.
    #[arg(short, long, action = clap::ArgAction::Count, global = true)]
    verbose: u8,

    /// Path to config file. Defaults to auto-discovery (local sanitai.toml → global).
    #[arg(long, value_name = "FILE", global = true)]
    config: Option<PathBuf>,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Scan AI conversation histories and exports for secrets and credentials
    Scan(ScanArgs),
    /// Manage opt-in one-way hashed password-manager vault index (1Password, LastPass, Bitwarden, CSV, .1pux)
    Vault(VaultArgs),
    /// Format-safe redaction for AI conversation JSONL, JSON, and ZIP exports
    Redact(RedactArgs),
    /// Validate or display configuration and custom rules
    Config(ConfigArgs),
    /// Self-test: verify OS sandbox is active and detectors match a synthetic secret
    Verify(VerifyArgs),
    /// Launch the interactive TUI (requires a terminal)
    Tui(TuiArgs),
    /// List discovered local AI conversation sources on this machine
    Discover(DiscoverArgs),
}

#[derive(clap::Args)]
pub struct TuiArgs {
    /// Optional AI conversation files, directories, or .zip exports to scan immediately in the TUI
    #[arg(value_name = "PATH")]
    pub path: Vec<PathBuf>,
}

#[derive(clap::Args)]
pub struct DiscoverArgs {
    /// List every individual discovered file path instead of the grouped provider summary
    #[arg(long)]
    pub files: bool,

    /// Show full absolute paths (default: relative to home directory)
    #[arg(long)]
    pub absolute: bool,

    /// Filter discovered providers (repeatable or comma-separated: claude, opencode, antigravity, cursor, copilot, gemini, codex, cline, aider, mcp)
    #[arg(long = "source", value_name = "PROVIDER")]
    pub source: Vec<String>,
}

#[derive(clap::Args)]
pub struct VaultArgs {
    #[command(subcommand)]
    pub action: VaultAction,
}

#[derive(Subcommand)]
pub enum VaultAction {
    /// Build a one-way keyed HMAC-SHA256 index (`vault.idx`) from a password-manager export or piped CLI stream (`-`)
    Index {
        /// Vault export file (`.1pux`, `.csv`, `.json`) or `-` for stdin (e.g. `op item get - --reveal --format json`, `lpass export`, `bw list items`)
        #[arg(value_name = "FILE|-")]
        source: PathBuf,
    },
    /// Show status of the local one-way vault index
    Status,
    /// Securely wipe and remove `vault.key` and `vault.idx`
    Clear,
}

#[derive(clap::Args)]
pub struct ScanArgs {
    /// AI conversation files, directories, `.zip` exports, or `-` for piped stdin text.
    /// Regular non-conversation files are always skipped. Omit to auto-discover all local AI providers.
    #[arg(value_name = "PATH")]
    pub path: Vec<PathBuf>,

    /// Read text to scan from stdin (alias for passing `-`)
    #[arg(long)]
    pub stdin: bool,

    /// Only scan AI conversation files modified within this duration (e.g. 24h, 7d, 30d, 2w, 1y)
    #[arg(long, value_name = "DURATION")]
    pub since: Option<String>,

    /// Restrict auto-discovery to specific AI providers (repeatable or comma-separated:
    /// claude, chatgpt, cursor, copilot, gemini, antigravity, codex, opencode, cline, aider, mcp)
    #[arg(long = "source", value_name = "PROVIDER")]
    pub source: Vec<String>,

    /// Skip files whose path matches this glob (repeatable). `*` crosses `/`;
    /// a pattern without wildcards is a substring test.
    #[arg(long = "ignore", value_name = "GLOB")]
    pub ignore: Vec<String>,

    /// Output format
    #[arg(short, long, value_enum, default_value = "human")]
    pub format: OutputFormat,

    /// Minimum confidence level to report (default: config `scan.confidence_threshold`,
    /// which defaults to `medium`).
    #[arg(long, value_enum)]
    pub confidence: Option<ConfidenceFilter>,

    /// Load custom TOML/YAML detection rules from this directory (repeatable)
    #[arg(long = "rules-dir", value_name = "DIR")]
    pub rules_dir: Vec<PathBuf>,

    /// Zero-disk password-manager vault check (`FILE` or `-` for stdin, held in RAM only and zeroized on exit).
    /// Auto-detects 1Password (`op item get - --reveal --format json`, `.1pux`), LastPass (`lpass export`, CSV),
    /// Bitwarden (`bw list items`), Apple Passwords / Chrome / Firefox / KeePassXC / Dashlane / Keeper CSV, Proton Pass JSON.
    #[arg(long = "vault", value_name = "FILE|-")]
    pub vault: Option<PathBuf>,

    /// Do not auto-load the local one-way `vault.idx` created by `sanitai vault index`
    #[arg(long = "no-vault-index")]
    pub no_vault_index: bool,

    /// Ingest `op item list --format json` (file path or `-` for stdin) to flag
    /// leaked 1Password vault, item, certificate, or password names offline.
    #[arg(long = "op-items", value_name = "FILE|-")]
    pub op_items: Option<PathBuf>,

    /// Plain newline-delimited watchlist file (or 1Password JSON dump) of terms to flag (repeatable)
    #[arg(long = "watchlist", value_name = "FILE")]
    pub watchlist: Vec<PathBuf>,

    /// List all active built-in and custom detectors, then exit
    #[arg(long = "list-detectors")]
    pub list_detectors: bool,

    /// Exit 0 even when findings are present (useful for non-blocking canary scans)
    #[arg(long)]
    pub exit_zero: bool,

    /// Include synthetic test secrets (findings carrying the SANITAI_FAKE marker)
    #[arg(long)]
    pub include_synthetic: bool,

    /// Disable OS process sandbox — only for debugging; never in production
    #[arg(long, hide = true)]
    pub no_sandbox: bool,

    /// Show every finding, including vendor test values, educational examples,
    /// documentation quotes, and model placeholders.
    #[arg(long)]
    pub show_all: bool,
}

#[derive(clap::Args)]
pub struct VerifyArgs {
    /// Disable sandbox check (useful in CI environments that restrict seccomp)
    #[arg(long)]
    pub no_sandbox: bool,
}

#[derive(clap::Args)]
pub struct RedactArgs {
    /// Source AI conversation file to redact (JSONL, JSON, or ZIP export)
    pub file: PathBuf,

    /// Optional findings JSON file produced by `sanitai scan --format json`.
    /// When omitted, SanitAI scans `<FILE>` directly before redacting.
    #[arg(long, value_name = "FILE")]
    pub findings: Option<PathBuf>,

    /// Redaction mode (defaults to `redact.mode` in config.toml)
    #[arg(long, value_enum)]
    pub mode: Option<RedactModeArg>,

    /// Custom mask string when using `mask` mode (default: "[REDACTED]")
    #[arg(long, value_name = "STR")]
    pub mask: Option<String>,

    /// Shorthand for `--mode mask-with-type` (e.g. `[AWS_ACCESS_KEY_ID]`)
    #[arg(long = "mask-with-type")]
    pub mask_with_type: bool,

    /// Output file path (default: `<FILE>.sanitized` unless `--in-place` or `--stdout`)
    #[arg(short, long, value_name = "FILE", conflicts_with_all = ["in_place", "stdout"])]
    pub output: Option<PathBuf>,

    /// Atomically replace `<FILE>` in place (use carefully)
    #[arg(long = "in-place", conflicts_with_all = ["output", "stdout"])]
    pub in_place: bool,

    /// Write redacted output to stdout instead of a file
    #[arg(long, conflicts_with_all = ["output", "in_place"])]
    pub stdout: bool,

    /// Minimum confidence level when scanning inline
    #[arg(long, value_enum)]
    pub confidence: Option<ConfidenceFilter>,

    /// Custom rules directory when scanning inline (repeatable)
    #[arg(long = "rules-dir", value_name = "DIR")]
    pub rules_dir: Vec<PathBuf>,

    /// Zero-disk password-manager vault file when scanning inline (`FILE` or `-`)
    #[arg(long = "vault", value_name = "FILE|-")]
    pub vault: Option<PathBuf>,

    /// Skip auto-loading the local one-way `vault.idx` when scanning inline
    #[arg(long = "no-vault-index")]
    pub no_vault_index: bool,

    /// 1Password `op item list --format json` file when scanning inline
    #[arg(long = "op-items", value_name = "FILE")]
    pub op_items: Option<PathBuf>,

    /// Plain watchlist file when scanning inline (repeatable)
    #[arg(long = "watchlist", value_name = "FILE")]
    pub watchlist: Vec<PathBuf>,

    /// Include synthetic test secrets when scanning inline
    #[arg(long)]
    pub include_synthetic: bool,

    /// Also redact vendor test values and doc examples when scanning inline
    #[arg(long)]
    pub show_all: bool,
}

#[derive(clap::Args)]
pub struct ConfigArgs {
    #[command(subcommand)]
    pub action: ConfigAction,
}

#[derive(Subcommand)]
pub enum ConfigAction {
    /// Validate config.toml, ignore patterns, and custom rule directories
    Validate {
        /// Additional custom rule directories to validate (repeatable)
        #[arg(long = "rules-dir", value_name = "DIR")]
        rules_dir: Vec<PathBuf>,
    },
    /// Print the effective merged configuration as TOML
    Show,
}

#[derive(Clone, ValueEnum)]
pub enum OutputFormat {
    Human,
    Json,
    /// SARIF 2.1.0 (Static Analysis Results Interchange Format)
    Sarif,
}

#[derive(Clone, ValueEnum)]
pub enum ConfidenceFilter {
    High,
    Medium,
    Low,
}

#[derive(Clone, ValueEnum)]
pub enum RedactModeArg {
    Mask,
    MaskWithType,
    Hash,
    Partial,
    VaultRef,
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------

fn main() {
    sanitai_core::secure::harden_process();

    let cli = Cli::parse();

    let level = match cli.verbose {
        0 => "error",
        1 => "warn",
        2 => "info",
        3 => "debug",
        _ => "trace",
    };
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(level)),
        )
        .with_writer(std::io::stderr)
        .init();

    let cfg_path = cli.config.clone();
    let exit_code = match cli.command {
        None => {
            output::print_welcome();
            0
        }
        Some(Commands::Scan(args)) => commands::run_scan(args, cfg_path.as_deref()),
        Some(Commands::Vault(args)) => vault_cmd::run_vault(args),
        Some(Commands::Redact(args)) => commands::run_redact(args, cfg_path.as_deref()),
        Some(Commands::Config(args)) => commands::run_config(args, cfg_path.as_deref()),
        Some(Commands::Verify(args)) => commands::run_verify(args),
        Some(Commands::Tui(args)) => commands::run_tui(args),
        Some(Commands::Discover(args)) => discover_cmd::run_discover(args, cfg_path.as_deref()),
    };
    std::process::exit(exit_code);
}
