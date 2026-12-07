//! sanitai-sandbox: seccomp-bpf (Linux) and Seatbelt `sandbox_init` (macOS).
//!
//! Goal: after `apply_strict()` or `apply_scan(...)` the process must be unable to:
//!   - open any new IP network socket (TCP/UDP internet or LAN egress/ingress)
//!   - spawn child processes (`execve` / `process-exec*`)
//!   - write outside temporary directories and the configured scan data dir
//!
//! Platform notes:
//!   - **Linux**: installs a classic seccomp-bpf filter via
//!     `prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, ...)`. `apply_permissive()`
//!     installs an IP-socket denylist (`socket(AF_INET|AF_INET6)` -> `EPERM`)
//!     while preserving `AF_UNIX` IPC; `apply_strict()` stacks a full syscall
//!     allowlist with explicit network-syscall kills and `SECCOMP_RET_KILL_PROCESS`
//!     as default. Unsupported Linux architectures return `SandboxError::Unsupported`.
//!   - **macOS**: installs a process-wide Seatbelt profile via `sandbox_init()`
//!     guarded by an `AtomicBool` so it is applied at most once per process.
//!     `apply_permissive()` blocks IP networking while keeping `AF_UNIX` IPC
//!     working for TUI editor launches; `apply_scan(Some(data_dir))` installs a
//!     single scan profile allowing reads and writes only to temp dirs + `data_dir`.

#![deny(clippy::unwrap_used)]

use std::path::Path;

use thiserror::Error;

#[cfg(any(target_os = "linux", test))]
mod bpf;

#[cfg(target_os = "macos")]
mod macos;

#[derive(Debug, Error)]
pub enum SandboxError {
    #[error("sandbox not supported on this platform")]
    Unsupported,
    #[error("seccomp prctl failed: errno {0}")]
    Prctl(i32),
    #[error("sandbox_init failed: {0}")]
    SandboxInit(String),
    #[error("no_new_privs prctl failed: errno {0}")]
    NoNewPrivs(i32),
}

/// The trait every platform sandbox implements. Implementations must be
/// cheap to construct and safe to call more than once (idempotent where
/// possible).
pub trait Sandbox: Send + Sync {
    /// Apply the permissive profile (blocks IP networking while preserving
    /// `AF_UNIX` IPC and subprocess execution for TUI editor launches).
    fn apply_permissive(&self) -> Result<(), SandboxError>;

    /// Apply the strict profile before processing untrusted input.
    fn apply_strict(&self) -> Result<(), SandboxError>;

    /// Apply a single-shot scan sandbox profile before reading untrusted input.
    ///
    /// When `writable_data_dir` is provided, writes inside that directory are
    /// allowed while IP networking and subprocess execution remain blocked.
    /// Stateless scans pass `None` to deny all user-directory writes.
    fn apply_scan(&self, writable_data_dir: Option<&Path>) -> Result<(), SandboxError> {
        let _ = writable_data_dir;
        self.apply_strict()
    }

    /// Backwards-compat shortcut: apply the strict profile.
    fn apply(&self) -> Result<(), SandboxError> {
        self.apply_strict()
    }
}

/// Construct the appropriate sandbox for the current platform.
pub fn create_sandbox() -> Box<dyn Sandbox> {
    #[cfg(target_os = "linux")]
    {
        Box::new(linux::SeccompSandbox)
    }
    #[cfg(target_os = "macos")]
    {
        Box::new(macos::SeatbeltSandbox)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        Box::new(unsupported::NullSandbox)
    }
}

// ---------------------------------------------------------------------------
// Linux: seccomp-bpf
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
mod linux {
    use super::{Sandbox, SandboxError};

    pub struct SeccompSandbox;

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    mod supported {
        use std::mem::size_of;

        use crate::bpf::{build_permissive_filter, build_strict_filter, ArchPolicy, SockFilter};
        use crate::SandboxError;

        #[cfg(target_arch = "x86_64")]
        const ACTIVE_POLICY: &ArchPolicy = &crate::bpf::x86_64::POLICY;

        #[cfg(target_arch = "aarch64")]
        const ACTIVE_POLICY: &ArchPolicy = &crate::bpf::aarch64::POLICY;

        #[repr(C)]
        struct SockFprog {
            len: u16,
            filter: *const SockFilter,
        }

        pub(super) fn build_filter() -> Vec<SockFilter> {
            build_strict_filter(ACTIVE_POLICY)
        }

        pub(super) fn build_permissive() -> Vec<SockFilter> {
            build_permissive_filter(ACTIVE_POLICY)
        }

        pub(super) fn set_no_new_privs() -> Result<(), SandboxError> {
            // PR_SET_NO_NEW_PRIVS = 38. Required for unprivileged seccomp.
            const PR_SET_NO_NEW_PRIVS: libc::c_int = 38;
            let rc = unsafe { libc::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
            if rc != 0 {
                return Err(SandboxError::NoNewPrivs(
                    std::io::Error::last_os_error().raw_os_error().unwrap_or(-1),
                ));
            }
            Ok(())
        }

        pub(super) fn install_filter(prog: &[SockFilter]) -> Result<(), SandboxError> {
            if prog.len() > u16::MAX as usize {
                return Err(SandboxError::Prctl(libc::EINVAL));
            }
            let fprog = SockFprog {
                len: prog.len() as u16,
                filter: prog.as_ptr(),
            };
            // PR_SET_SECCOMP = 22, SECCOMP_MODE_FILTER = 2.
            const PR_SET_SECCOMP: libc::c_int = 22;
            const SECCOMP_MODE_FILTER: libc::c_ulong = 2;
            let rc = unsafe {
                libc::prctl(
                    PR_SET_SECCOMP,
                    SECCOMP_MODE_FILTER,
                    &fprog as *const SockFprog as libc::c_ulong,
                    0,
                    0,
                )
            };
            if rc != 0 {
                return Err(SandboxError::Prctl(
                    std::io::Error::last_os_error().raw_os_error().unwrap_or(-1),
                ));
            }
            let _ = size_of::<SockFprog>();
            Ok(())
        }
    }

    impl Sandbox for SeccompSandbox {
        fn apply_permissive(&self) -> Result<(), SandboxError> {
            #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
            {
                supported::set_no_new_privs()?;
                let filter = supported::build_permissive();
                supported::install_filter(&filter)?;
                tracing::debug!(
                    filter_len = filter.len(),
                    "sandbox: permissive seccomp-bpf IP-denylist active"
                );
                Ok(())
            }
            #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
            {
                Err(SandboxError::Unsupported)
            }
        }

        fn apply_strict(&self) -> Result<(), SandboxError> {
            #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
            {
                supported::set_no_new_privs()?;
                let filter = supported::build_filter();
                supported::install_filter(&filter)?;
                tracing::info!(
                    filter_len = filter.len(),
                    "sandbox: strict seccomp-bpf filter installed"
                );
                Ok(())
            }
            #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
            {
                Err(SandboxError::Unsupported)
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Other platforms
// ---------------------------------------------------------------------------

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
mod unsupported {
    use super::{Sandbox, SandboxError};
    pub struct NullSandbox;
    impl Sandbox for NullSandbox {
        fn apply_permissive(&self) -> Result<(), SandboxError> {
            Err(SandboxError::Unsupported)
        }
        fn apply_strict(&self) -> Result<(), SandboxError> {
            Err(SandboxError::Unsupported)
        }
    }
}
