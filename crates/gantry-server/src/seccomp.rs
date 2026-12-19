//! Linux `seccomp-bpf` zero-filesystem, zero-network, zero-exec, W^X kernel lockdown
//! for ephemeral untrusted-file parser workers (`gantry --cdr-worker`, `gantry --parser-worker`).
//!
//! Applied AFTER the worker has finished reading its framed request from `stdin` and closed
//! `stdin`, and BEFORE any untrusted document, archive, binary, or image bytes are parsed.
//!
//! On Linux (`x86_64` and `aarch64`), any attempt by a compromised parser to open a file,
//! create a socket, spawn a process/thread, map executable memory (`PROT_EXEC`), or invoke
//! any syscall outside the minimal pure-compute + stdio allowlist results in immediate
//! kernel termination (`SECCOMP_RET_KILL_PROCESS` / `SIGSYS`).

/// Human-readable description of the kernel sandboxing mode active on this platform.
pub fn seccomp_mode_label(sandbox_enabled: bool) -> &'static str {
    if !sandbox_enabled {
        return "disabled (in-process)";
    }
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    {
        "out-of-process (seccomp-bpf + setrlimit + cleared-env)"
    }
    #[cfg(not(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )))]
    {
        "out-of-process (setrlimit + cleared-env)"
    }
}

/// Whether strict Linux `seccomp-bpf` syscall lockdown is compiled in for this target.
pub const fn is_seccomp_supported() -> bool {
    cfg!(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))
}

/// Apply kernel-level process lockdown (`PR_SET_DUMPABLE=0`, `PR_SET_NO_NEW_PRIVS=1`, and
/// strict `SECCOMP_MODE_FILTER` BPF allowlist on Linux `x86_64`/`aarch64`).
///
/// Fails closed if any hardening call returns an error on Linux.
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub fn apply_worker_seccomp() -> anyhow::Result<()> {
    // 1. Prevent ptrace attachment and /proc/pid/mem inspection.
    let rc = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
    if rc != 0 {
        anyhow::bail!(
            "prctl(PR_SET_DUMPABLE, 0) failed: {}",
            std::io::Error::last_os_error()
        );
    }

    // 2. Irrevocably disable privilege escalation (required for unprivileged seccomp).
    let rc = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    if rc != 0 {
        anyhow::bail!(
            "prctl(PR_SET_NO_NEW_PRIVS, 1) failed: {}",
            std::io::Error::last_os_error()
        );
    }

    // 3. Install strict classic BPF filter.
    let filter = build_worker_bpf_program();
    let prog = SockFprog {
        len: u16::try_from(filter.len())
            .map_err(|_| anyhow::anyhow!("seccomp BPF program too large"))?,
        filter: filter.as_ptr(),
    };

    let rc = unsafe {
        libc::prctl(
            libc::PR_SET_SECCOMP,
            libc::SECCOMP_MODE_FILTER,
            &prog as *const SockFprog,
            0,
            0,
        )
    };
    if rc != 0 {
        anyhow::bail!(
            "prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER) failed: {}",
            std::io::Error::last_os_error()
        );
    }

    Ok(())
}

/// Non-Linux platforms (e.g. macOS development/CI hosts): rely on `setrlimit`, cleared env,
/// and parent timeout/kill isolation.
#[cfg(not(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
)))]
pub fn apply_worker_seccomp() -> anyhow::Result<()> {
    Ok(())
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct SockFilter {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const SockFilter,
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn build_worker_bpf_program() -> Vec<SockFilter> {
    // Classic BPF opcodes (linux/filter.h)
    const BPF_LD_W_ABS: u16 = 0x20;
    const BPF_JMP_JEQ_K: u16 = 0x15;
    const BPF_JMP_JSET_K: u16 = 0x45;
    const BPF_RET_K: u16 = 0x06;

    // struct seccomp_data field offsets (linux/seccomp.h)
    const OFFSET_NR: u32 = 0;
    const OFFSET_ARCH: u32 = 4;
    // args[2] low 32 bits (little-endian): `prot` parameter of mmap(2) and mprotect(2)
    const OFFSET_ARG2_LO: u32 = 32;

    // Seccomp return actions
    const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
    const SECCOMP_RET_ALLOW: u32 = 0x7FFF_0000;

    // PROT_EXEC bit from sys/mman.h
    const PROT_EXEC_BIT: u32 = libc::PROT_EXEC as u32;

    #[cfg(target_arch = "x86_64")]
    const EXPECTED_AUDIT_ARCH: u32 = 0xC000_003E; // AUDIT_ARCH_X86_64
    #[cfg(target_arch = "aarch64")]
    const EXPECTED_AUDIT_ARCH: u32 = 0xC000_00B7; // AUDIT_ARCH_AARCH64

    // Minimal pure-compute + already-open stdio syscall allowlist.
    // Explicitly EXCLUDES all path/filesystem openers (open, openat, openat2, stat, newfstatat,
    // unlink, rename, mkdir, chmod, chown, getdents64), all networking (socket, connect, bind,
    // listen, accept, sendto, recvfrom), all process/thread creation & execution (execve,
    // execveat, fork, vfork, clone, clone3), ptrace, mount, ioctl, prctl, memfd_create, io_uring.
    let allowed_syscalls: &[i64] = &[
        // Already-open fd I/O (stdin is already closed; only stdout/stderr pipes remain open)
        libc::SYS_read,
        libc::SYS_write,
        libc::SYS_writev,
        libc::SYS_close,
        libc::SYS_fstat,
        libc::SYS_lseek,
        // Heap / anonymous memory management (mmap/mprotect handled separately below for W^X)
        libc::SYS_brk,
        libc::SYS_munmap,
        libc::SYS_mremap,
        libc::SYS_madvise,
        // Synchronization, clocks, entropy & panic/signal unwinding
        libc::SYS_futex,
        libc::SYS_clock_gettime,
        libc::SYS_clock_getres,
        libc::SYS_gettimeofday,
        libc::SYS_getrandom,
        libc::SYS_sched_yield,
        libc::SYS_sched_getaffinity,
        libc::SYS_getpid,
        libc::SYS_gettid,
        libc::SYS_tgkill,
        libc::SYS_rt_sigreturn,
        libc::SYS_rt_sigaction,
        libc::SYS_rt_sigprocmask,
        libc::SYS_sigaltstack,
        libc::SYS_restart_syscall,
        // Clean termination
        libc::SYS_exit,
        libc::SYS_exit_group,
    ];

    let mut insns: Vec<SockFilter> = Vec::with_capacity(allowed_syscalls.len() + 16);

    // 1. Verify syscall ABI architecture to prevent 32-bit/compat syscall-number confusion.
    insns.push(SockFilter {
        code: BPF_LD_W_ABS,
        jt: 0,
        jf: 0,
        k: OFFSET_ARCH,
    });
    insns.push(SockFilter {
        code: BPF_JMP_JEQ_K,
        jt: 1,
        jf: 0,
        k: EXPECTED_AUDIT_ARCH,
    });
    insns.push(SockFilter {
        code: BPF_RET_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_KILL_PROCESS,
    });

    // 2. Load syscall number into accumulator.
    insns.push(SockFilter {
        code: BPF_LD_W_ABS,
        jt: 0,
        jf: 0,
        k: OFFSET_NR,
    });

    // 3. Conditional W^X check for mmap(2) and mprotect(2): forbid PROT_EXEC (0x4).
    // Layout:
    //   [i+0] JEQ SYS_mmap      -> jt=1 (to check), jf=0 (next)
    //   [i+1] JEQ SYS_mprotect  -> jt=0 (to check), jf=3 (skip check -> general allowlist)
    //   [i+2] LD  args[2] (prot)
    //   [i+3] JSET PROT_EXEC    -> jt=1 (kill), jf=0 (allow)
    //   [i+4] RET ALLOW
    //   [i+5] RET KILL_PROCESS
    // Wait: if neither mmap nor mprotect, jf from [i+1] skips 4 insns ([i+2..=i+5]) to [i+6]!
    insns.push(SockFilter {
        code: BPF_JMP_JEQ_K,
        jt: 1,
        jf: 0,
        k: libc::SYS_mmap as u32,
    });
    insns.push(SockFilter {
        code: BPF_JMP_JEQ_K,
        jt: 0,
        jf: 4,
        k: libc::SYS_mprotect as u32,
    });
    insns.push(SockFilter {
        code: BPF_LD_W_ABS,
        jt: 0,
        jf: 0,
        k: OFFSET_ARG2_LO,
    });
    insns.push(SockFilter {
        code: BPF_JMP_JSET_K,
        jt: 1,
        jf: 0,
        k: PROT_EXEC_BIT,
    });
    insns.push(SockFilter {
        code: BPF_RET_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ALLOW,
    });
    insns.push(SockFilter {
        code: BPF_RET_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_KILL_PROCESS,
    });

    // 4. Unconditional allowlist checks: jump to the ALLOW instruction at the end.
    // Total instructions remaining after this loop: 2 ([KILL_PROCESS, ALLOW]).
    // From index `idx` in `0..n`, distance to KILL_PROCESS is `(n - 1 - idx)`,
    // distance to ALLOW is `(n - idx)`.
    let n = allowed_syscalls.len();
    for (idx, &nr) in allowed_syscalls.iter().enumerate() {
        let jump_to_allow = (n - idx) as u8;
        insns.push(SockFilter {
            code: BPF_JMP_JEQ_K,
            jt: jump_to_allow,
            jf: 0,
            k: nr as u32,
        });
    }

    // 5. Default deny: kill entire worker process immediately on any disallowed syscall.
    insns.push(SockFilter {
        code: BPF_RET_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_KILL_PROCESS,
    });
    insns.push(SockFilter {
        code: BPF_RET_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ALLOW,
    });

    insns
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seccomp_mode_label_reflects_flag() {
        assert_eq!(seccomp_mode_label(false), "disabled (in-process)");
        assert!(seccomp_mode_label(true).starts_with("out-of-process"));
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[test]
    fn bpf_jump_offsets_stay_within_program_bounds() {
        let prog = build_worker_bpf_program();
        assert!(prog.len() < 128);
        for (i, insn) in prog.iter().enumerate() {
            if insn.code == 0x15 || insn.code == 0x45 {
                let target_t = i + 1 + insn.jt as usize;
                let target_f = i + 1 + insn.jf as usize;
                assert!(target_t < prog.len(), "jt out of bounds at {i}");
                assert!(target_f < prog.len(), "jf out of bounds at {i}");
            }
        }
    }
}
