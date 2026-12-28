//! x86-64 classic BPF for confined Gentoo package phases. Refuse alternate
//! syscall ABIs and namespace creation; ordinary threads and fork remain usable.
use anyhow::{Result, ensure};

pub(super) fn program() -> Result<Vec<u8>> {
    ensure!(
        cfg!(all(target_arch = "x86_64", target_pointer_width = "64")),
        "unsupported hook seccomp architecture"
    );
    let mut out = Vec::new();
    let mut emit = |code: u16, jt: u8, jf: u8, k: u32| {
        out.extend(code.to_ne_bytes());
        out.extend([jt, jf]);
        out.extend(k.to_ne_bytes());
    };
    const LD_W_ABS: u16 = 0x20;
    const JEQ: u16 = 0x15;
    const JSET: u16 = 0x45;
    const RET: u16 = 0x06;
    let deny = libc::SECCOMP_RET_ERRNO | libc::EPERM as u32;
    emit(LD_W_ABS, 0, 0, 4); // seccomp_data.arch
    emit(JEQ, 1, 0, 0xc000003e); // AUDIT_ARCH_X86_64
    emit(RET, 0, 0, libc::SECCOMP_RET_KILL_PROCESS);
    emit(LD_W_ABS, 0, 0, 0); // seccomp_data.nr
    emit(JSET, 0, 1, 0x40000000); // __X32_SYSCALL_BIT
    emit(RET, 0, 0, deny);
    emit(JEQ, 0, 3, libc::SYS_clone as u32);
    emit(LD_W_ABS, 0, 0, 16); // low half of args[0] (clone flags)
    let namespaces = libc::CLONE_NEWCGROUP
        | libc::CLONE_NEWIPC
        | libc::CLONE_NEWNET
        | libc::CLONE_NEWNS
        | libc::CLONE_NEWPID
        | libc::CLONE_NEWUSER
        | libc::CLONE_NEWUTS;
    emit(JSET, 0, 1, namespaces as u32);
    emit(RET, 0, 0, deny);
    emit(LD_W_ABS, 0, 0, 0);
    // clone3's argument lives in userspace; ask libc to fall back to clone.
    emit(JEQ, 0, 1, libc::SYS_clone3 as u32);
    emit(RET, 0, 0, libc::SECCOMP_RET_ERRNO | libc::ENOSYS as u32);
    for nr in [
        libc::SYS_mount,
        libc::SYS_umount2,
        libc::SYS_pivot_root,
        libc::SYS_chroot,
        libc::SYS_setns,
        libc::SYS_unshare,
        libc::SYS_fsopen,
        libc::SYS_fsconfig,
        libc::SYS_fsmount,
        libc::SYS_fspick,
        libc::SYS_open_tree,
        libc::SYS_move_mount,
        libc::SYS_mount_setattr,
        libc::SYS_open_by_handle_at,
        libc::SYS_name_to_handle_at,
        libc::SYS_kexec_load,
        libc::SYS_kexec_file_load,
        libc::SYS_init_module,
        libc::SYS_finit_module,
        libc::SYS_delete_module,
        libc::SYS_bpf,
        libc::SYS_ptrace,
        libc::SYS_process_vm_readv,
        libc::SYS_process_vm_writev,
        libc::SYS_pidfd_getfd,
        libc::SYS_keyctl,
        libc::SYS_add_key,
        libc::SYS_request_key,
        libc::SYS_perf_event_open,
        libc::SYS_io_uring_setup,
        libc::SYS_io_uring_enter,
        libc::SYS_io_uring_register,
        libc::SYS_socket,
        libc::SYS_connect,
        libc::SYS_mknod,
        libc::SYS_mknodat,
        libc::SYS_reboot,
        libc::SYS_swapon,
        libc::SYS_swapoff,
        libc::SYS_userfaultfd,
        libc::SYS_acct,
        libc::SYS_quotactl,
    ] {
        emit(JEQ, 0, 1, nr as u32);
        emit(RET, 0, 0, deny);
    }
    emit(RET, 0, 0, libc::SECCOMP_RET_ALLOW);
    Ok(out)
}
