//! `sanitai vault` subcommand and zeroized vault byte reader.

use std::io::Read;
use std::path::Path;

use anyhow::{Context, Result};
use sanitai_detectors::VaultIndex;
use zeroize::Zeroizing;

use crate::{VaultAction, VaultArgs};

/// Read raw password-manager export/stream bytes from `path` (or `-` for stdin)
/// into a `Zeroizing<Vec<u8>>` so secret bytes are always wiped on drop.
pub fn read_vault_bytes(path: &Path) -> Result<Zeroizing<Vec<u8>>> {
    if path.as_os_str() == "-" {
        let mut buf = Zeroizing::new(Vec::new());
        std::io::stdin()
            .read_to_end(&mut buf)
            .context("read password-manager vault stream from stdin")?;
        Ok(buf)
    } else {
        let bytes = std::fs::read(path)
            .with_context(|| format!("read password-manager vault file {}", path.display()))?;
        Ok(Zeroizing::new(bytes))
    }
}

pub fn run_vault(args: VaultArgs) -> i32 {
    match args.action {
        VaultAction::Index { source } => {
            let bytes = match read_vault_bytes(&source) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("sanitai vault: {e}");
                    return 2;
                }
            };
            let stats = match VaultIndex::build_default_from_vault_bytes(&bytes) {
                Ok(s) => s,
                Err(e) => {
                    drop(bytes);
                    eprintln!("sanitai vault: failed to build index: {e}");
                    return 2;
                }
            };
            drop(bytes);

            println!(
                "sanitai vault: indexed {} secret digest(s) from {} item(s) ({}).",
                stats.indexed_count,
                stats.item_count,
                stats.format.as_str()
            );
            if stats.skipped_short_count > 0 {
                println!("  skipped (<8 chars): {}", stats.skipped_short_count);
            }
            println!(
                "  index path:         {} (mode 0600, HMAC-SHA256)",
                stats.index_path.display()
            );
            println!();
            println!(
                "Future `sanitai scan` and `sanitai tui` runs automatically check AI chats against this index."
            );
            println!(
                "Zero plaintext passwords are stored on disk. Note: anyone with local read access to both"
            );
            println!(
                "`vault.idx` and `vault.key` can test candidate guesses offline. Wipe anytime via `sanitai vault clear`."
            );
            0
        }
        VaultAction::Status => match VaultIndex::status_default() {
            Ok(Some(st)) => {
                println!("sanitai vault: active one-way HMAC-SHA256 index");
                println!("  source format: {}", st.source_format);
                println!("  vault items:   {}", st.item_count);
                println!("  digests:       {}", st.entry_count);
                println!("  created unix:  {}", st.created_at_unix);
                println!("  index path:    {}", st.index_path.display());
                0
            }
            Ok(None) => {
                println!("sanitai vault: no local vault index found.");
                println!(
                    "Build one with: `sanitai vault index <export.csv|export.1pux|export.json|->`"
                );
                0
            }
            Err(e) => {
                eprintln!("sanitai vault: {e}");
                2
            }
        },
        VaultAction::Clear => match VaultIndex::clear_default() {
            Ok(true) => {
                println!(
                    "sanitai vault: securely wiped and removed local vault.key and vault.idx."
                );
                0
            }
            Ok(false) => {
                println!("sanitai vault: no local vault index to clear.");
                0
            }
            Err(e) => {
                eprintln!("sanitai vault: failed to clear index: {e}");
                2
            }
        },
    }
}
