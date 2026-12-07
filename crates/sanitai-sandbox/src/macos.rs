//! macOS Seatbelt sandbox via `sandbox_init(3)`.
//!
//! Seatbelt profiles are process-wide and can only be installed once per
//! process (a second `sandbox_init` call fails with `EPERM`). We therefore
//! track application with a process-global `AtomicBool` (serialized by a
//! `Mutex`) so repeated calls across phases are clean no-ops rather than
//! spurious `EPERM` warnings.

use std::ffi::{c_char, CStr, CString};
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

use crate::{Sandbox, SandboxError};

pub struct SeatbeltSandbox;

static SANDBOX_APPLIED: AtomicBool = AtomicBool::new(false);
static SANDBOX_LOCK: Mutex<()> = Mutex::new(());

// `sandbox_init` / `sandbox_free_error` are declared in <sandbox.h>. They
// remain functional across macOS releases and are used for in-process
// sandboxing by browsers and CLI tools.
extern "C" {
    fn sandbox_init(profile: *const c_char, flags: u64, errorbuf: *mut *mut c_char) -> i32;
    fn sandbox_free_error(errorbuf: *mut c_char);
}

/// Permissive profile (used by TUI): blocks all IPv4/IPv6 network traffic
/// while preserving `AF_UNIX` IPC and subprocess execution so launching local
/// editors (e.g. VS Code / Cursor via `o`) works without enabling network
/// egress.
pub(crate) const PERMISSIVE_PROFILE: &str = r#"
(version 1)
(allow default)
(deny network-outbound (remote ip))
(deny network-inbound (local ip))
(deny network-bind (local ip))
"#;

/// Escape a filesystem path for inclusion inside an SBPL double-quoted string
/// literal. Strips NUL and newline characters so untrusted directory names
/// cannot break out of the quoted rule.
pub(crate) fn escape_sbpl_string(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' | '\r' | '\0' => {}
            c => out.push(c),
        }
    }
    out
}

/// Resolve symlinks on `path` even when the leaf directory does not yet exist
/// (for example on first launch before `Store::open` creates the data dir).
fn canonicalize_best_effort(path: &Path) -> Option<PathBuf> {
    if let Ok(canon) = std::fs::canonicalize(path) {
        return Some(canon);
    }
    let mut existing = path;
    let mut tail = Vec::new();
    while !existing.exists() {
        let name = existing.file_name()?;
        tail.push(name.to_os_string());
        existing = existing.parent()?;
    }
    let mut resolved = std::fs::canonicalize(existing).ok()?;
    for component in tail.into_iter().rev() {
        resolved.push(component);
    }
    Some(resolved)
}

/// Build the single-shot Seatbelt scan profile:
/// - Denies all IP network traffic (`remote ip` / `local ip`) while keeping
///   macOS `AF_UNIX` system IPC functional.
/// - Denies `process-exec*` (no child processes).
/// - Allows reading files (`file-read*`).
/// - Allows writing ONLY to `/tmp`, `/private/tmp`, `/var/tmp`, device sinks
///   (`/dev/null`, `/dev/tty`, `/dev/dtracehelper`), and (when provided) the
///   escaped `writable_data_dir`. Stateless scans pass `None` to prohibit all
///   writes to user directories.
pub(crate) fn build_scan_profile(writable_data_dir: Option<&Path>) -> String {
    let mut writable_paths: Vec<String> = vec![
        "/tmp".to_string(),
        "/private/tmp".to_string(),
        "/var/tmp".to_string(),
    ];

    if let Some(dir) = writable_data_dir {
        let raw = dir.to_string_lossy().into_owned();
        if !raw.is_empty() && !writable_paths.contains(&raw) {
            writable_paths.push(raw);
        }
        if let Some(canon) = canonicalize_best_effort(dir) {
            let canon_str = canon.to_string_lossy().into_owned();
            if !canon_str.is_empty() && !writable_paths.contains(&canon_str) {
                writable_paths.push(canon_str);
            }
        }
    }

    let mut subpaths = String::new();
    for p in &writable_paths {
        let escaped = escape_sbpl_string(p);
        subpaths.push_str(&format!("    (subpath \"{escaped}\")\n"));
    }

    format!(
        r#"(version 1)
(deny default)
(allow file-read*)
(allow file-write*
{subpaths})
(allow file-write-data (literal "/dev/null") (literal "/dev/tty") (literal "/dev/dtracehelper"))
(allow file-ioctl (literal "/dev/tty"))
(allow mach-lookup)
(allow sysctl-read)
(allow signal (target self))
(allow process-info* (target self))
(allow ipc-posix-shm*)
(allow network* (remote unix-socket))
(allow network* (local unix-socket))
(deny network-outbound (remote ip))
(deny network-inbound (local ip))
(deny network-bind (local ip))
(deny process-exec*)
"#
    )
}

fn apply_profile(profile: &str) -> Result<(), SandboxError> {
    if SANDBOX_APPLIED.load(Ordering::Acquire) {
        tracing::debug!(
            "sandbox: Seatbelt already active in this process; skipping duplicate init"
        );
        return Ok(());
    }

    let _guard = SANDBOX_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());

    if SANDBOX_APPLIED.load(Ordering::Acquire) {
        tracing::debug!(
            "sandbox: Seatbelt already active in this process; skipping duplicate init"
        );
        return Ok(());
    }

    let c_profile = CString::new(profile)
        .map_err(|e| SandboxError::SandboxInit(format!("profile nul: {e}")))?;
    let mut err_ptr: *mut c_char = ptr::null_mut();
    let rc = unsafe { sandbox_init(c_profile.as_ptr(), 0, &mut err_ptr) };
    if rc != 0 {
        let msg = if !err_ptr.is_null() {
            let msg = unsafe { CStr::from_ptr(err_ptr) }
                .to_string_lossy()
                .into_owned();
            unsafe { sandbox_free_error(err_ptr) };
            msg
        } else {
            "unknown sandbox_init failure".to_string()
        };
        return Err(SandboxError::SandboxInit(msg));
    }

    SANDBOX_APPLIED.store(true, Ordering::Release);
    Ok(())
}

impl Sandbox for SeatbeltSandbox {
    fn apply_permissive(&self) -> Result<(), SandboxError> {
        apply_profile(PERMISSIVE_PROFILE)?;
        tracing::debug!("sandbox: Seatbelt permissive profile active");
        Ok(())
    }

    fn apply_strict(&self) -> Result<(), SandboxError> {
        let profile = build_scan_profile(None);
        apply_profile(&profile)?;
        tracing::info!("sandbox: Seatbelt strict profile active");
        Ok(())
    }

    fn apply_scan(&self, writable_data_dir: Option<&Path>) -> Result<(), SandboxError> {
        let profile = build_scan_profile(writable_data_dir);
        apply_profile(&profile)?;
        tracing::info!(
            has_data_dir = writable_data_dir.is_some(),
            "sandbox: Seatbelt scan profile active"
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::ErrorKind;
    use std::net::TcpStream;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::process::Command;

    #[test]
    fn escape_sbpl_string_escapes_quotes_backslashes_and_strips_controls() {
        assert_eq!(escape_sbpl_string(r#"/Users/a"b\c"#), r#"/Users/a\"b\\c"#);
        assert_eq!(
            escape_sbpl_string("/Users/ok\n(allow default)\r\0"),
            "/Users/ok(allow default)"
        );
    }

    #[test]
    fn permissive_profile_denies_ip_only_not_all_network() {
        assert!(PERMISSIVE_PROFILE.contains("(deny network-outbound (remote ip))"));
        assert!(PERMISSIVE_PROFILE.contains("(deny network-inbound (local ip))"));
        assert!(!PERMISSIVE_PROFILE.contains("(deny network*)"));
    }

    #[test]
    fn scan_profile_includes_escaped_data_dir_and_denies_ip_and_exec() {
        let dir = Path::new("/Users/test/Library/Application Support/sanitai");
        let profile = build_scan_profile(Some(dir));
        assert!(profile.contains("(deny default)"));
        assert!(profile.contains("(allow file-read*)"));
        assert!(profile.contains("(subpath \"/tmp\")"));
        assert!(profile.contains("(subpath \"/private/tmp\")"));
        assert!(profile.contains("(subpath \"/var/tmp\")"));
        assert!(profile.contains("(subpath \"/Users/test/Library/Application Support/sanitai\")"));
        assert!(profile.contains("(deny network-outbound (remote ip))"));
        assert!(profile.contains("(deny network-inbound (local ip))"));
        assert!(profile.contains("(deny process-exec*)"));
    }

    /// Child-process test entry point invoked ONLY by
    /// `seatbelt_scan_profile_enforces_boundaries_in_subprocess` so we never
    /// call process-wide `sandbox_init` inside the shared cargo test runner.
    #[test]
    #[ignore]
    fn macos_seatbelt_child_probe() {
        let Some(mode) = std::env::var_os("SANITAI_TEST_SEATBELT_MODE") else {
            return;
        };
        let allowed_dir =
            PathBuf::from(std::env::var_os("SANITAI_TEST_ALLOWED_DIR").expect("allowed dir env"));
        let forbidden_dir = PathBuf::from(
            std::env::var_os("SANITAI_TEST_FORBIDDEN_DIR").expect("forbidden dir env"),
        );

        let sb = SeatbeltSandbox;
        if mode == "scan" {
            sb.apply_scan(Some(&allowed_dir))
                .expect("first apply_scan must succeed");
            // Second call must be an idempotent no-op (never EPERM).
            sb.apply_strict()
                .expect("duplicate apply_strict must succeed via AtomicBool guard");

            // 1. Reading outside allowed_dir succeeds.
            let seed = std::fs::read_to_string(forbidden_dir.join("seed.txt"))
                .expect("file-read* must allow reading seed.txt");
            assert_eq!(seed, "readable");

            // 2. Creating, writing, and unlinking inside allowed_dir succeeds.
            let allowed_file = allowed_dir.join("probe.tmp");
            std::fs::write(&allowed_file, b"ok").expect("write in allowed_dir must succeed");
            std::fs::remove_file(&allowed_file).expect("unlink in allowed_dir must succeed");

            // 3. Writing outside allowed_dir (and outside /tmp) is blocked.
            let err = std::fs::write(forbidden_dir.join("escape.txt"), b"nope")
                .expect_err("write in forbidden_dir must fail");
            assert_eq!(err.kind(), ErrorKind::PermissionDenied);

            // 4. Outbound IP connection is blocked with EPERM.
            let net_err = TcpStream::connect("127.0.0.1:1")
                .expect_err("IP outbound must be blocked by Seatbelt");
            assert_eq!(net_err.kind(), ErrorKind::PermissionDenied);

            // 5. Spawning a child process is blocked with EPERM.
            let exec_err = Command::new("/usr/bin/true")
                .status()
                .expect_err("process-exec* must be blocked by Seatbelt");
            assert_eq!(exec_err.kind(), ErrorKind::PermissionDenied);

            // 6. Worker thread creation still succeeds.
            let joined = std::thread::spawn(|| 42usize)
                .join()
                .expect("thread spawn must succeed");
            assert_eq!(joined, 42);
        } else if mode == "permissive" {
            sb.apply_permissive()
                .expect("first apply_permissive must succeed");
            // Duplicate call is an idempotent no-op.
            sb.apply_permissive()
                .expect("duplicate apply_permissive must succeed");

            // 1. Outbound IP connection is blocked with EPERM.
            let net_err = TcpStream::connect("127.0.0.1:1")
                .expect_err("IP outbound must be blocked in permissive mode");
            assert_eq!(net_err.kind(), ErrorKind::PermissionDenied);

            // 2. AF_UNIX IPC still works (needed by VS Code / Cursor / editor launches).
            //    Use a short path under /tmp to stay well within macOS SUN_LEN (104 bytes).
            let sock_path = PathBuf::from(format!("/tmp/sanitai-sb-{}.sock", std::process::id()));
            let _ = std::fs::remove_file(&sock_path);
            let listener = UnixListener::bind(&sock_path)
                .expect("AF_UNIX bind must succeed in permissive mode");
            let _client = UnixStream::connect(&sock_path)
                .expect("AF_UNIX connect must succeed in permissive mode");
            drop(listener);
            let _ = std::fs::remove_file(&sock_path);

            // 3. Spawning a local tool succeeds (for TUI `o` open-in-editor).
            let status = Command::new("/usr/bin/true")
                .status()
                .expect("local exec must succeed in permissive mode");
            assert!(status.success());
        }
    }

    fn run_seatbelt_probe(mode: &str) {
        let base = std::env::temp_dir().join(format!(
            "sanitai-seatbelt-test-{mode}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let allowed_dir = base.join("allowed_data");
        let forbidden_dir = base.join("forbidden_dir");
        std::fs::create_dir_all(&allowed_dir).expect("create allowed_dir");
        std::fs::create_dir_all(&forbidden_dir).expect("create forbidden_dir");
        std::fs::write(forbidden_dir.join("seed.txt"), "readable").expect("write seed");

        let exe = std::env::current_exe().expect("current_exe");
        let output = Command::new(exe)
            .args([
                "--exact",
                "macos::tests::macos_seatbelt_child_probe",
                "--ignored",
                "--nocapture",
            ])
            .env("SANITAI_TEST_SEATBELT_MODE", mode)
            .env("SANITAI_TEST_ALLOWED_DIR", &allowed_dir)
            .env("SANITAI_TEST_FORBIDDEN_DIR", &forbidden_dir)
            .output()
            .expect("spawn child test binary");

        let _ = std::fs::remove_dir_all(&base);

        assert!(
            output.status.success(),
            "Seatbelt child probe ({mode}) failed:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn seatbelt_scan_profile_enforces_boundaries_in_subprocess() {
        run_seatbelt_probe("scan");
    }

    #[test]
    fn seatbelt_permissive_profile_blocks_ip_and_allows_unix_ipc_in_subprocess() {
        run_seatbelt_probe("permissive");
    }
}
