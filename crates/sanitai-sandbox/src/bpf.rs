//! Linux seccomp-bpf filter construction for `x86_64` and `aarch64`.
//!
//! Factored into a pure module so both architecture tables and BPF jump
//! offsets are verified by unit tests (including a cBPF evaluator) on every
//! host OS, not only Linux CI.

// BPF opcodes (from <linux/bpf_common.h> and <linux/filter.h>).
const BPF_LD: u16 = 0x00;
const BPF_W: u16 = 0x00;
const BPF_ABS: u16 = 0x20;
const BPF_JMP: u16 = 0x05;
const BPF_JEQ: u16 = 0x10;
const BPF_K: u16 = 0x00;
const BPF_RET: u16 = 0x06;

// seccomp return actions (from <linux/seccomp.h>).
pub(crate) const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
pub(crate) const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
pub(crate) const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;

// Linux socket families and EPERM constant (identical on x86_64 and aarch64).
const AF_INET: u32 = 2;
const AF_INET6: u32 = 10;
const LINUX_EPERM: u32 = 1;

// Offsets inside `struct seccomp_data`:
//   struct seccomp_data {
//     int   nr;        // offset 0
//     __u32 arch;      // offset 4
//     __u64 ip;        // offset 8
//     __u64 args[6];   // offset 16..64 (little-endian low 32 bits at 16 + 8*i)
//   };
const NR_OFFSET: u32 = 0;
const ARCH_OFFSET: u32 = 4;
const ARGS0_OFFSET: u32 = 16;

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SockFilter {
    pub(crate) code: u16,
    pub(crate) jt: u8,
    pub(crate) jf: u8,
    pub(crate) k: u32,
}

fn stmt(code: u16, k: u32) -> SockFilter {
    SockFilter {
        code,
        jt: 0,
        jf: 0,
        k,
    }
}

fn jump(code: u16, k: u32, jt: u8, jf: u8) -> SockFilter {
    SockFilter { code, jt, jf, k }
}

/// Architecture-specific syscall table for Linux seccomp-bpf.
pub(crate) struct ArchPolicy {
    pub(crate) audit_arch: u32,
    pub(crate) socket_nr: u32,
    pub(crate) denied_network: &'static [u32],
    pub(crate) allowed: &'static [u32],
}

#[cfg(any(all(target_os = "linux", target_arch = "x86_64"), test))]
pub(crate) mod x86_64 {
    use super::ArchPolicy;

    pub(crate) const AUDIT_ARCH: u32 = 0xC000_003E;

    // Explicitly denied network syscalls (defense-in-depth ahead of allowlist).
    pub(crate) const SOCKET: u32 = 41;
    pub(crate) const CONNECT: u32 = 42;
    pub(crate) const ACCEPT: u32 = 43;
    pub(crate) const SENDTO: u32 = 44;
    pub(crate) const SENDMSG: u32 = 46;
    pub(crate) const BIND: u32 = 49;
    pub(crate) const LISTEN: u32 = 50;
    pub(crate) const ACCEPT4: u32 = 288;

    pub(crate) const DENIED_NETWORK: &[u32] = &[
        SOCKET, CONNECT, SENDTO, SENDMSG, BIND, LISTEN, ACCEPT, ACCEPT4,
    ];

    /// Allowlisted syscalls for Linux x86_64.
    /// Every entry is required by Rust `std`, glibc, rayon, `rusqlite` WAL, or file parsers.
    pub(crate) const ALLOWED_SYSCALLS: &[u32] = &[
        0,   // read: file/pipe/stdin reads
        1,   // write: stdout/stderr/SQLite WAL writes
        2,   // open: legacy file open (glibc/rusqlite)
        3,   // close: close file descriptors
        4,   // stat: file metadata (legacy path)
        5,   // fstat: fd metadata
        6,   // lstat: symlink metadata (walkdir)
        8,   // lseek: file seeking (ZIP/SQLite)
        9,   // mmap: allocator, SQLite -shm mapping
        10,  // mprotect: guard pages, allocator
        11,  // munmap: unmap regions
        12,  // brk: glibc heap growth
        13,  // rt_sigaction: Rust panic/signal handler setup
        14,  // rt_sigprocmask: thread signal mask
        15,  // rt_sigreturn: signal handler return
        16,  // ioctl: TTY detection (`IsTerminal`), SQLite/glibc checks
        17,  // pread64: SQLite / CursorParser random-access reads
        18,  // pwrite64: SQLite WAL random-access writes
        20,  // writev: vectored writes (Rust std/glibc)
        24,  // sched_yield: rayon/spinlock yield
        25,  // mremap: allocator / Vec realloc growth
        28,  // madvise: jemalloc/glibc allocator MADV_DONTNEED
        32,  // dup: fd duplication (std/SQLite)
        33,  // dup2: fd duplication
        39,  // getpid: process ID (SQLite WAL/salt fallback)
        56,  // clone: rayon worker thread creation
        60,  // exit: worker thread exit
        72,  // fcntl: SQLite POSIX advisory locks, O_CLOEXEC
        73,  // flock: SQLite/file locking
        74,  // fsync: SQLite WAL durability commit
        75,  // fdatasync: SQLite WAL durability commit
        77,  // ftruncate: SQLite WAL checkpoint/truncate
        79,  // getcwd: path resolution (std::fs::canonicalize)
        102, // getuid: SQLite/dirs_next user checks
        104, // getgid: SQLite/permissions checks
        107, // geteuid: SQLite/glibc privilege checks
        108, // getegid: SQLite/glibc privilege checks
        131, // sigaltstack: Rust thread stack-overflow handler
        149, // mlock: secret memory pinning
        150, // munlock: secret memory unpinning
        157, // prctl: thread naming & seccomp stacking
        186, // gettid: tracing / glibc pthread
        202, // futex: mutex/condvar/rayon synchronization
        217, // getdents64: directory traversal (walkdir)
        228, // clock_gettime: timestamps & scan timing
        231, // exit_group: clean process termination
        257, // openat: modern file open
        258, // mkdirat: create data directory on first run
        262, // newfstatat: modern stat (Rust std/glibc)
        263, // unlinkat: SQLite WAL/journal cleanup
        264, // renameat: atomic file replacement
        267, // readlinkat: symlink resolution
        269, // faccessat: SQLite existence/permission probes
        292, // dup3: fd duplication with O_CLOEXEC
        293, // pipe2: internal pipe/channel creation
        295, // preadv: vectored positioned read
        296, // pwritev: vectored positioned write
        316, // renameat2: atomic file replacement (modern glibc)
        318, // getrandom: CSPRNG for redactor/ULID
        332, // statx: modern glibc statx (Rust std)
        334, // rseq: glibc 2.35+ restartable sequences on thread start
        439, // faccessat2: modern glibc access checks
    ];

    pub(crate) const POLICY: ArchPolicy = ArchPolicy {
        audit_arch: AUDIT_ARCH,
        socket_nr: SOCKET,
        denied_network: DENIED_NETWORK,
        allowed: ALLOWED_SYSCALLS,
    };
}

#[cfg(any(all(target_os = "linux", target_arch = "aarch64"), test))]
pub(crate) mod aarch64 {
    use super::ArchPolicy;

    pub(crate) const AUDIT_ARCH: u32 = 0xC000_00B7;

    // Explicitly denied network syscalls (defense-in-depth ahead of allowlist).
    pub(crate) const SOCKET: u32 = 198;
    pub(crate) const BIND: u32 = 200;
    pub(crate) const LISTEN: u32 = 201;
    pub(crate) const ACCEPT: u32 = 202;
    pub(crate) const CONNECT: u32 = 203;
    pub(crate) const SENDTO: u32 = 206;
    pub(crate) const SENDMSG: u32 = 211;
    pub(crate) const ACCEPT4: u32 = 242;

    pub(crate) const DENIED_NETWORK: &[u32] = &[
        SOCKET, CONNECT, SENDTO, SENDMSG, BIND, LISTEN, ACCEPT, ACCEPT4,
    ];

    /// Allowlisted syscalls for Linux aarch64 (asm-generic/unistd.h).
    /// Every entry is required by Rust `std`, glibc, rayon, `rusqlite` WAL, or file parsers.
    pub(crate) const ALLOWED_SYSCALLS: &[u32] = &[
        17,  // getcwd: path resolution
        23,  // dup: fd duplication
        24,  // dup3: fd duplication with O_CLOEXEC (no dup2 on aarch64)
        25,  // fcntl: SQLite POSIX advisory locks, O_CLOEXEC
        29,  // ioctl: TTY detection (`IsTerminal`), SQLite/glibc checks
        32,  // flock: SQLite/file locking
        34,  // mkdirat: create data directory on first run
        35,  // unlinkat: SQLite WAL/journal cleanup
        38,  // renameat: atomic file replacement (legacy aarch64)
        46,  // ftruncate: SQLite WAL checkpoint/truncate
        48,  // faccessat: SQLite existence/permission probes
        56,  // openat: file open (no bare open on aarch64)
        57,  // close: close file descriptors
        59,  // pipe2: internal pipe/channel creation
        61,  // getdents64: directory traversal (walkdir)
        62,  // lseek: file seeking (ZIP/SQLite)
        63,  // read: file/pipe/stdin reads
        64,  // write: stdout/stderr/SQLite WAL writes
        66,  // writev: vectored writes (Rust std/glibc)
        67,  // pread64: SQLite / CursorParser random-access reads
        68,  // pwrite64: SQLite WAL random-access writes
        69,  // preadv: vectored positioned read
        70,  // pwritev: vectored positioned write
        78,  // readlinkat: symlink resolution
        79,  // newfstatat: file/symlink metadata (no bare stat/lstat on aarch64)
        80,  // fstat: fd metadata
        82,  // fsync: SQLite WAL durability commit
        83,  // fdatasync: SQLite WAL durability commit
        93,  // exit: worker thread exit
        94,  // exit_group: clean process termination
        98,  // futex: mutex/condvar/rayon synchronization
        113, // clock_gettime: timestamps & scan timing
        124, // sched_yield: rayon/spinlock yield
        132, // sigaltstack: Rust thread stack-overflow handler
        134, // rt_sigaction: Rust panic/signal handler setup
        135, // rt_sigprocmask: thread signal mask
        139, // rt_sigreturn: signal handler return
        167, // prctl: thread naming & seccomp stacking
        172, // getpid: process ID
        174, // getuid: SQLite/dirs_next user checks
        175, // geteuid: SQLite/glibc privilege checks
        176, // getgid: SQLite/permissions checks
        177, // getegid: SQLite/glibc privilege checks
        178, // gettid: tracing / glibc pthread
        214, // brk: glibc heap growth
        215, // munmap: unmap regions
        216, // mremap: allocator / Vec realloc growth
        220, // clone: rayon worker thread creation
        222, // mmap: allocator, SQLite -shm mapping
        226, // mprotect: guard pages, allocator
        228, // mlock: secret memory pinning
        229, // munlock: secret memory unpinning
        233, // madvise: allocator MADV_DONTNEED
        276, // renameat2: atomic file replacement (modern glibc)
        278, // getrandom: CSPRNG for redactor/ULID
        291, // statx: modern glibc statx (Rust std)
        293, // rseq: glibc 2.35+ restartable sequences on thread start
        439, // faccessat2: modern glibc access checks
    ];

    pub(crate) const POLICY: ArchPolicy = ArchPolicy {
        audit_arch: AUDIT_ARCH,
        socket_nr: SOCKET,
        denied_network: DENIED_NETWORK,
        allowed: ALLOWED_SYSCALLS,
    };
}

/// Build the strict seccomp-bpf allowlist program:
///   1. Verify `arch == policy.audit_arch` (defeats x32/compat syscall confusion).
///   2. Explicitly KILL on every network syscall (`socket`, `connect`, `sendto`,
///      `sendmsg`, `bind`, `listen`, `accept`, `accept4`).
///   3. ALLOW only syscalls in `policy.allowed`.
///   4. Default action: `SECCOMP_RET_KILL_PROCESS`.
pub(crate) fn build_strict_filter(policy: &ArchPolicy) -> Vec<SockFilter> {
    let cap = 5 + policy.denied_network.len() * 2 + policy.allowed.len() * 2;
    let mut prog = Vec::with_capacity(cap);

    // Verify audit arch.
    prog.push(stmt(BPF_LD | BPF_W | BPF_ABS, ARCH_OFFSET));
    prog.push(jump(BPF_JMP | BPF_JEQ | BPF_K, policy.audit_arch, 1, 0));
    prog.push(stmt(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS));

    // Load syscall number.
    prog.push(stmt(BPF_LD | BPF_W | BPF_ABS, NR_OFFSET));

    // Explicit network syscall denylist (defense-in-depth).
    for &nr in policy.denied_network {
        prog.push(jump(BPF_JMP | BPF_JEQ | BPF_K, nr, 0, 1));
        prog.push(stmt(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS));
    }

    // Explicit allowlist.
    for &nr in policy.allowed {
        prog.push(jump(BPF_JMP | BPF_JEQ | BPF_K, nr, 0, 1));
        prog.push(stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
    }

    // Default deny.
    prog.push(stmt(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS));
    prog
}

/// Build the permissive seccomp-bpf denylist program (used by TUI):
///   1. Verify `arch == policy.audit_arch`.
///   2. Block `socket(AF_INET, ...)` and `socket(AF_INET6, ...)` with `EPERM`,
///      making IPv4/IPv6 connections impossible while keeping `AF_UNIX` IPC
///      and editor launches functional.
///   3. Allow all other syscalls.
pub(crate) fn build_permissive_filter(policy: &ArchPolicy) -> Vec<SockFilter> {
    vec![
        // [0] Load arch
        stmt(BPF_LD | BPF_W | BPF_ABS, ARCH_OFFSET),
        // [1] If arch == audit_arch -> [3], else -> [2]
        jump(BPF_JMP | BPF_JEQ | BPF_K, policy.audit_arch, 1, 0),
        // [2] Arch mismatch -> KILL
        stmt(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        // [3] Load syscall nr
        stmt(BPF_LD | BPF_W | BPF_ABS, NR_OFFSET),
        // [4] If nr == socket -> [5], else -> [9] (ALLOW)
        jump(BPF_JMP | BPF_JEQ | BPF_K, policy.socket_nr, 0, 4),
        // [5] Load args[0] (socket domain, low 32 bits)
        stmt(BPF_LD | BPF_W | BPF_ABS, ARGS0_OFFSET),
        // [6] If domain == AF_INET -> [8] (EPERM), else -> [7]
        jump(BPF_JMP | BPF_JEQ | BPF_K, AF_INET, 1, 0),
        // [7] If domain == AF_INET6 -> [8] (EPERM), else -> [9] (ALLOW)
        jump(BPF_JMP | BPF_JEQ | BPF_K, AF_INET6, 0, 1),
        // [8] Deny IP socket creation with EPERM
        stmt(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | LINUX_EPERM),
        // [9] Allow everything else (including AF_UNIX sockets)
        stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    /// Minimal cBPF interpreter for `struct seccomp_data` so we can verify
    /// every jump offset and policy decision for BOTH x86_64 and aarch64.
    fn eval_bpf(prog: &[SockFilter], arch: u32, nr: u32, arg0: u32) -> u32 {
        let mut pc: usize = 0;
        let mut acc: u32 = 0;
        let mut steps = 0usize;
        while pc < prog.len() {
            steps += 1;
            assert!(steps <= prog.len() + 1, "infinite loop in BPF program");
            let ins = prog[pc];
            match ins.code {
                c if c == (BPF_LD | BPF_W | BPF_ABS) => {
                    acc = match ins.k {
                        NR_OFFSET => nr,
                        ARCH_OFFSET => arch,
                        ARGS0_OFFSET => arg0,
                        other => panic!("unexpected seccomp_data offset {other}"),
                    };
                    pc += 1;
                }
                c if c == (BPF_JMP | BPF_JEQ | BPF_K) => {
                    let delta = if acc == ins.k { ins.jt } else { ins.jf } as usize;
                    pc = pc + 1 + delta;
                }
                c if c == (BPF_RET | BPF_K) => return ins.k,
                other => panic!("unexpected BPF opcode 0x{other:04x}"),
            }
        }
        panic!("BPF program fell off end without RET");
    }

    fn verify_arch_policy(name: &str, policy: &ArchPolicy) {
        // 1. No duplicates in allowed or denied lists, and zero overlap.
        let allowed_set: HashSet<u32> = policy.allowed.iter().copied().collect();
        assert_eq!(
            allowed_set.len(),
            policy.allowed.len(),
            "{name}: duplicate syscall in ALLOWED_SYSCALLS"
        );
        let denied_set: HashSet<u32> = policy.denied_network.iter().copied().collect();
        assert_eq!(
            denied_set.len(),
            policy.denied_network.len(),
            "{name}: duplicate syscall in DENIED_NETWORK"
        );
        assert!(
            allowed_set.is_disjoint(&denied_set),
            "{name}: network syscall accidentally allowlisted"
        );

        // 2. Strict filter behavior.
        let strict = build_strict_filter(policy);
        assert!(strict.len() > 100);
        // Wrong arch -> KILL.
        assert_eq!(
            eval_bpf(&strict, 0xDEAD_BEEF, policy.allowed[0], 0),
            SECCOMP_RET_KILL_PROCESS
        );
        // Every allowlisted syscall -> ALLOW.
        for &nr in policy.allowed {
            assert_eq!(
                eval_bpf(&strict, policy.audit_arch, nr, 0),
                SECCOMP_RET_ALLOW,
                "{name}: strict filter should allow syscall {nr}"
            );
        }
        // Every network syscall -> KILL.
        for &nr in policy.denied_network {
            assert_eq!(
                eval_bpf(&strict, policy.audit_arch, nr, 0),
                SECCOMP_RET_KILL_PROCESS,
                "{name}: strict filter should kill network syscall {nr}"
            );
        }
        // Unknown / execve-like unlisted syscall -> KILL.
        assert_eq!(
            eval_bpf(&strict, policy.audit_arch, 9999, 0),
            SECCOMP_RET_KILL_PROCESS
        );

        // 3. Permissive filter behavior.
        let perm = build_permissive_filter(policy);
        // Wrong arch -> KILL.
        assert_eq!(
            eval_bpf(&perm, 0xDEAD_BEEF, policy.allowed[0], 0),
            SECCOMP_RET_KILL_PROCESS
        );
        // socket(AF_INET) and socket(AF_INET6) -> EPERM.
        assert_eq!(
            eval_bpf(&perm, policy.audit_arch, policy.socket_nr, AF_INET),
            SECCOMP_RET_ERRNO | LINUX_EPERM
        );
        assert_eq!(
            eval_bpf(&perm, policy.audit_arch, policy.socket_nr, AF_INET6),
            SECCOMP_RET_ERRNO | LINUX_EPERM
        );
        // socket(AF_UNIX = 1) -> ALLOW (preserves IPC for editor launches).
        assert_eq!(
            eval_bpf(&perm, policy.audit_arch, policy.socket_nr, 1),
            SECCOMP_RET_ALLOW
        );
        // Non-socket syscalls -> ALLOW.
        assert_eq!(
            eval_bpf(&perm, policy.audit_arch, policy.allowed[0], 0),
            SECCOMP_RET_ALLOW
        );
    }

    #[test]
    fn x86_64_filters_are_valid_and_enforced() {
        verify_arch_policy("x86_64", &x86_64::POLICY);
        // Execve (59) must not be allowed in strict mode.
        let strict = build_strict_filter(&x86_64::POLICY);
        assert_eq!(
            eval_bpf(&strict, x86_64::AUDIT_ARCH, 59, 0),
            SECCOMP_RET_KILL_PROCESS
        );
    }

    #[test]
    fn aarch64_filters_are_valid_and_enforced() {
        verify_arch_policy("aarch64", &aarch64::POLICY);
        // Execve (221) must not be allowed in strict mode.
        let strict = build_strict_filter(&aarch64::POLICY);
        assert_eq!(
            eval_bpf(&strict, aarch64::AUDIT_ARCH, 221, 0),
            SECCOMP_RET_KILL_PROCESS
        );
    }
}
