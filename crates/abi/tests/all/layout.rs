use crate::common;

use abi::{
    aarch64,
    ptrace::{PeekSiginfoArgs, RseqConfiguration, SeccompMetadata, SyscallInfo},
    rseq::{Rseq, RseqCs},
    seccomp::{SeccompCall, SeccompNotif, SeccompNotifAddfd, SeccompNotifResp, SeccompNotifSizes},
    x86_64, CloneArgs, Dirent64, EpollEvent, FanotifyEventMetadata, FanotifyInfoFid,
    FanotifyInfoHeader, FanotifyInfoPidfd, Flock, InotifyEvent, Iovec, Itimerspec, KernelSigaction,
    LandlockNetPortAttr, LandlockPathBeneathAttr, LandlockRulesetAttr, NsIdReq, Personality,
    PidfdInfo, Pod, Pollfd, Rlimit, Rusage, SigaltStack, Sigevent, Siginfo, SignalfdSiginfo,
    SockaddrUn, Stat, Statfs, Statx, StatxTimestamp, Sysinfo, Taskstats, Termios, Timespec,
    Timeval, Utsname, Winsize,
};
use common::CheckFile;

const INCLUDES: [&str; 30] = [
    "linux/types.h",
    "asm/fcntl.h",
    "asm/statfs.h",
    "linux/time_types.h",
    "asm/stat.h",
    "linux/stat.h",
    "linux/eventpoll.h",
    "linux/utsname.h",
    "linux/uio.h",
    "asm/termbits.h",
    "asm/termios.h",
    "linux/resource.h",
    "linux/sysinfo.h",
    "linux/taskstats.h",
    "asm/poll.h",
    "asm/signal.h",
    "asm/siginfo.h",
    "asm/sigcontext.h",
    "asm/ucontext.h",
    "linux/sched.h",
    "linux/signalfd.h",
    "linux/inotify.h",
    "linux/fanotify.h",
    "linux/un.h",
    "linux/landlock.h",
    "linux/nsfs.h",
    "linux/pidfd.h",
    "linux/ptrace.h",
    "linux/rseq.h",
    "linux/seccomp.h",
];

fn shared_layouts(file: &mut CheckFile) {
    layout!(
        file,
        "struct ns_id_req",
        NsIdReq {
            size,
            spare,
            ns_id,
            ns_type,
            spare2,
            user_ns_id
        }
    );
    layout!(
        file,
        "struct pidfd_info",
        PidfdInfo {
            mask,
            cgroupid,
            pid,
            tgid,
            ppid,
            ruid,
            rgid,
            euid,
            egid,
            suid,
            sgid,
            fsuid,
            fsgid,
            exit_code,
            coredump_mask,
            coredump_signal,
            coredump_code,
            coredump_pad,
            supported_mask
        }
    );
    layout!(
        file,
        "struct flock",
        Flock {
            l_type,
            l_whence,
            l_start,
            l_len,
            l_pid
        }
    );
    layout!(
        file,
        "struct __kernel_timespec",
        Timespec { tv_sec, tv_nsec }
    );
    layout!(
        file,
        "struct __kernel_old_timeval",
        Timeval { tv_sec, tv_usec }
    );
    layout!(
        file,
        "struct statx_timestamp",
        StatxTimestamp {
            tv_sec,
            tv_nsec,
            __reserved
        }
    );
    layout!(
        file,
        "struct statx",
        Statx {
            stx_mask,
            stx_blksize,
            stx_attributes,
            stx_nlink,
            stx_uid,
            stx_gid,
            stx_mode,
            __spare0,
            stx_ino,
            stx_size,
            stx_blocks,
            stx_attributes_mask,
            stx_atime,
            stx_btime,
            stx_ctime,
            stx_mtime,
            stx_rdev_major,
            stx_rdev_minor,
            stx_dev_major,
            stx_dev_minor,
            stx_mnt_id,
            stx_dio_mem_align,
            stx_dio_offset_align,
            stx_subvol,
            stx_atomic_write_unit_min,
            stx_atomic_write_unit_max,
            stx_atomic_write_segments_max,
            stx_dio_read_offset_align,
            stx_atomic_write_unit_max_opt,
            __spare2,
            __spare3,
        }
    );
    layout!(
        file,
        "struct new_utsname",
        Utsname {
            sysname,
            nodename,
            release,
            version,
            machine,
            domainname,
        }
    );
    layout!(file, "struct iovec", Iovec { iov_base, iov_len });
    layout!(
        file,
        "struct termios",
        Termios {
            c_iflag,
            c_oflag,
            c_cflag,
            c_lflag,
            c_line,
            c_cc,
        }
    );
    layout!(
        file,
        "struct winsize",
        Winsize {
            ws_row,
            ws_col,
            ws_xpixel,
            ws_ypixel
        }
    );
    layout!(file, "struct rlimit", Rlimit { rlim_cur, rlim_max });
    layout!(
        file,
        "struct statfs",
        Statfs {
            f_type,
            f_bsize,
            f_blocks,
            f_bfree,
            f_bavail,
            f_files,
            f_ffree,
            f_fsid,
            f_namelen,
            f_frsize,
            f_flags,
            f_spare,
        }
    );
    layout!(
        file,
        "struct sysinfo",
        Sysinfo {
            uptime,
            loads,
            totalram,
            freeram,
            sharedram,
            bufferram,
            totalswap,
            freeswap,
            procs,
            pad,
            totalhigh,
            freehigh,
            mem_unit,
        }
    );
    layout!(
        file,
        "struct rusage",
        Rusage {
            ru_utime,
            ru_stime,
            ru_maxrss,
            ru_ixrss,
            ru_idrss,
            ru_isrss,
            ru_minflt,
            ru_majflt,
            ru_nswap,
            ru_inblock,
            ru_oublock,
            ru_msgsnd,
            ru_msgrcv,
            ru_nsignals,
            ru_nvcsw,
            ru_nivcsw,
        }
    );
    // The headers have the fields of later versions behind these.
    offsets!(
        file,
        "struct taskstats",
        Taskstats {
            version,
            ac_exitcode,
            ac_flag,
            ac_nice,
            cpu_count,
            cpu_delay_total,
            blkio_count,
            blkio_delay_total,
            swapin_count,
            swapin_delay_total,
            cpu_run_real_total,
            cpu_run_virtual_total,
            ac_comm,
            ac_sched,
            ac_uid,
            ac_gid,
            ac_pid,
            ac_ppid,
            ac_btime,
            ac_etime,
            ac_utime,
            ac_stime,
            ac_minflt,
            ac_majflt,
            coremem,
            virtmem,
            hiwater_rss,
            hiwater_vm,
            read_char,
            write_char,
            read_syscalls,
            write_syscalls,
            read_bytes,
            write_bytes,
            cancelled_write_bytes,
            nvcsw,
            nivcsw,
        }
    );
    layout!(
        file,
        "struct pollfd",
        Pollfd {
            fd,
            events,
            revents
        }
    );
    layout!(
        file,
        "stack_t",
        SigaltStack {
            ss_sp,
            ss_flags,
            ss_size
        }
    );
    // Only the first version of `struct clone_args`: the kernel reads the
    // fields after it, which later headers add, as zeroes.
    for (field, offset) in [
        ("flags", core::mem::offset_of!(CloneArgs, flags)),
        ("pidfd", core::mem::offset_of!(CloneArgs, pidfd)),
        ("child_tid", core::mem::offset_of!(CloneArgs, child_tid)),
        ("parent_tid", core::mem::offset_of!(CloneArgs, parent_tid)),
        ("exit_signal", core::mem::offset_of!(CloneArgs, exit_signal)),
        ("stack", core::mem::offset_of!(CloneArgs, stack)),
        ("stack_size", core::mem::offset_of!(CloneArgs, stack_size)),
        ("tls", core::mem::offset_of!(CloneArgs, tls)),
    ] {
        file.offset("struct clone_args", field, offset);
    }
    layout!(
        file,
        "siginfo_t",
        Siginfo {
            si_signo,
            si_errno,
            si_code,
            _sifields
        }
    );
    layout!(
        file,
        "struct __kernel_itimerspec",
        Itimerspec {
            it_interval,
            it_value
        }
    );
    layout!(
        file,
        "struct sigevent",
        Sigevent {
            sigev_value,
            sigev_signo,
            sigev_notify
        }
    );
    layout!(
        file,
        "struct signalfd_siginfo",
        SignalfdSiginfo {
            ssi_signo,
            ssi_errno,
            ssi_code,
            ssi_pid,
            ssi_uid,
            ssi_fd,
            ssi_tid,
            ssi_band,
            ssi_overrun,
            ssi_trapno,
            ssi_status,
            ssi_int,
            ssi_ptr,
            ssi_utime,
            ssi_stime,
            ssi_addr,
            ssi_addr_lsb,
            ssi_syscall,
            ssi_call_addr,
            ssi_arch,
        }
    );
    layout!(
        file,
        "struct inotify_event",
        InotifyEvent {
            wd,
            mask,
            cookie,
            len
        }
    );
    layout!(
        file,
        "struct fanotify_event_metadata",
        FanotifyEventMetadata {
            event_len,
            vers,
            reserved,
            metadata_len,
            mask,
            fd,
            pid
        }
    );
    layout!(
        file,
        "struct fanotify_event_info_header",
        FanotifyInfoHeader {
            info_type,
            pad,
            len
        }
    );
    layout!(
        file,
        "struct fanotify_event_info_fid",
        FanotifyInfoFid { hdr, fsid }
    );
    layout!(
        file,
        "struct fanotify_event_info_pidfd",
        FanotifyInfoPidfd { hdr, pidfd }
    );
    layout!(
        file,
        "struct landlock_ruleset_attr",
        LandlockRulesetAttr {
            handled_access_fs,
            handled_access_net,
            scoped,
            quiet_access_fs,
            quiet_access_net,
            quiet_scoped
        }
    );
    layout!(
        file,
        "struct landlock_path_beneath_attr",
        LandlockPathBeneathAttr {
            allowed_access,
            parent_fd
        }
    );
    layout!(
        file,
        "struct landlock_net_port_attr",
        LandlockNetPortAttr {
            allowed_access,
            port
        }
    );
    layout!(
        file,
        "struct sockaddr_un",
        SockaddrUn {
            sun_family,
            sun_path
        }
    );
    tracing_layouts(file);
}

fn tracing_layouts(file: &mut CheckFile) {
    let union = core::mem::offset_of!(SyscallInfo, data);
    file.offset("struct ptrace_syscall_info", "entry", union);
    file.offset("struct ptrace_syscall_info", "seccomp.ret_data", union + 56);
    layout!(
        file,
        "struct ptrace_syscall_info",
        SyscallInfo {
            op,
            reserved,
            flags,
            arch,
            instruction_pointer,
            stack_pointer,
        }
    );
    layout!(
        file,
        "struct ptrace_peeksiginfo_args",
        PeekSiginfoArgs { off, flags, nr }
    );
    layout!(
        file,
        "struct seccomp_metadata",
        SeccompMetadata { filter_off, flags }
    );
    layout!(
        file,
        "struct ptrace_rseq_configuration",
        RseqConfiguration {
            rseq_abi_pointer,
            rseq_abi_size,
            signature,
            flags,
            pad,
        }
    );
    // The header's goes on.
    offsets!(
        file,
        "struct rseq",
        Rseq {
            cpu_id_start,
            cpu_id,
            rseq_cs,
            flags,
            node_id,
            mm_cid,
            slice_ctrl,
        }
    );
    layout!(
        file,
        "struct rseq_cs",
        RseqCs {
            version,
            flags,
            start_ip,
            post_commit_offset,
            abort_ip,
        }
    );
    layout!(
        file,
        "struct seccomp_data",
        SeccompCall {
            nr,
            arch,
            instruction_pointer,
            args
        }
    );
    layout!(
        file,
        "struct seccomp_notif",
        SeccompNotif {
            id,
            pid,
            flags,
            data
        }
    );
    layout!(
        file,
        "struct seccomp_notif_resp",
        SeccompNotifResp {
            id,
            val,
            error,
            flags
        }
    );
    layout!(
        file,
        "struct seccomp_notif_addfd",
        SeccompNotifAddfd {
            id,
            flags,
            srcfd,
            newfd,
            newfd_flags,
        }
    );
    layout!(
        file,
        "struct seccomp_notif_sizes",
        SeccompNotifSizes {
            seccomp_notif,
            seccomp_notif_resp,
            seccomp_data,
        }
    );
}

#[test]
fn x86_64_layouts_match_the_headers() {
    let mut file = CheckFile::new(Personality::LinuxX86_64, &INCLUDES);
    shared_layouts(&mut file);
    layout!(
        file,
        "struct stat",
        x86_64::Stat {
            st_dev,
            st_ino,
            st_nlink,
            st_mode,
            st_uid,
            st_gid,
            __pad0,
            st_rdev,
            st_size,
            st_blksize,
            st_blocks,
            st_atime,
            st_atime_nsec,
            st_mtime,
            st_mtime_nsec,
            st_ctime,
            st_ctime_nsec,
            __unused,
        }
    );
    layout!(
        file,
        "struct epoll_event",
        x86_64::EpollEvent { events, data }
    );
    layout!(
        file,
        "struct _fpx_sw_bytes",
        x86_64::FpxSwBytes {
            magic1,
            extended_size,
            xfeatures,
            xstate_size,
            padding,
        }
    );
    layout!(
        file,
        "struct _fpstate_64",
        x86_64::Fpstate {
            cwd,
            swd,
            twd,
            fop,
            rip,
            rdp,
            mxcsr,
            mxcsr_mask,
            st_space,
            xmm_space,
            reserved2,
            sw_reserved,
        }
    );
    layout!(
        file,
        "struct sigcontext",
        x86_64::Sigcontext {
            r8,
            r9,
            r10,
            r11,
            r12,
            r13,
            r14,
            r15,
            rdi,
            rsi,
            rbp,
            rbx,
            rdx,
            rax,
            rcx,
            rsp,
            rip,
            eflags,
            cs,
            gs,
            fs,
            ss,
            err,
            trapno,
            oldmask,
            cr2,
            fpstate,
            reserved1,
        }
    );
    layout!(
        file,
        "struct ucontext",
        x86_64::Ucontext {
            uc_flags,
            uc_link,
            uc_stack,
            uc_mcontext,
            uc_sigmask,
        }
    );
    file.check();
}

#[test]
fn aarch64_layouts_match_the_headers() {
    let mut file = CheckFile::new(Personality::LinuxAarch64, &INCLUDES);
    shared_layouts(&mut file);
    layout!(
        file,
        "struct stat",
        aarch64::Stat {
            st_dev,
            st_ino,
            st_mode,
            st_nlink,
            st_uid,
            st_gid,
            st_rdev,
            __pad1,
            st_size,
            st_blksize,
            __pad2,
            st_blocks,
            st_atime,
            st_atime_nsec,
            st_mtime,
            st_mtime_nsec,
            st_ctime,
            st_ctime_nsec,
            __unused4,
            __unused5,
        }
    );
    layout!(
        file,
        "struct epoll_event",
        aarch64::EpollEvent { events, data }
    );
    layout!(
        file,
        "struct sigaction",
        KernelSigaction {
            sa_handler,
            sa_flags,
            sa_restorer,
            sa_mask,
        }
    );
    layout!(
        file,
        "struct _aarch64_ctx",
        aarch64::Aarch64Ctx { magic, size }
    );
    layout!(
        file,
        "struct fpsimd_context",
        aarch64::FpsimdContext {
            head,
            fpsr,
            fpcr,
            vregs
        }
    );
    layout!(
        file,
        "struct esr_context",
        aarch64::EsrContext { head, esr }
    );
    layout!(
        file,
        "struct sigcontext",
        aarch64::Sigcontext {
            fault_address,
            regs,
            sp,
            pc,
            pstate,
            __reserved,
        }
    );
    layout!(
        file,
        "struct ucontext",
        aarch64::Ucontext {
            uc_flags,
            uc_link,
            uc_stack,
            uc_sigmask,
            __unused,
            uc_mcontext,
        }
    );
    layout!(
        file,
        "struct user_pt_regs",
        aarch64::UserPtRegs {
            regs,
            sp,
            pc,
            pstate
        }
    );
    layout!(
        file,
        "struct user_fpsimd_state",
        aarch64::UserFpsimdState {
            vregs,
            fpsr,
            fpcr,
            __reserved
        }
    );
    layout!(
        file,
        "struct user_hwdebug_state",
        aarch64::UserHwdebugState {
            dbg_info,
            pad,
            dbg_regs
        }
    );
    file.check();
}

fn sample_stat() -> Stat {
    Stat {
        dev: 0x803,
        ino: 0x1234_5678_9abc,
        nlink: 3,
        mode: 0o100644,
        uid: 1000,
        gid: 100,
        rdev: 0,
        size: 4097,
        blksize: 4096,
        blocks: 16,
        atime: Timespec {
            tv_sec: 1_700_000_000,
            tv_nsec: 1,
        },
        mtime: Timespec {
            tv_sec: 1_700_000_001,
            tv_nsec: 2,
        },
        ctime: Timespec {
            tv_sec: 1_700_000_002,
            tv_nsec: 3,
        },
    }
}

#[test]
fn stat_encodes_into_each_layout() {
    let stat = sample_stat();
    let mut buf = [0xffu8; 256];

    assert_eq!(stat.encode(Personality::LinuxX86_64, &mut buf), 144);
    assert_eq!(Stat::size(Personality::LinuxX86_64), 144);
    let x = x86_64::Stat::read_from(&buf).unwrap();
    assert_eq!(
        (x.st_ino, x.st_nlink, x.st_mode, x.st_size),
        (stat.ino, 3, stat.mode, 4097)
    );
    assert_eq!(
        (x.st_blksize, x.st_mtime, x.st_ctime_nsec),
        (4096, 1_700_000_001, 3)
    );
    assert_eq!((x.__pad0, x.__unused), (0, [0; 3]));

    let mut buf = [0xffu8; 256];
    assert_eq!(stat.encode(Personality::LinuxAarch64, &mut buf), 128);
    assert_eq!(Stat::size(Personality::LinuxAarch64), 128);
    let a = aarch64::Stat::read_from(&buf).unwrap();
    assert_eq!(
        (a.st_ino, a.st_nlink, a.st_mode, a.st_size),
        (stat.ino, 3, stat.mode, 4097)
    );
    assert_eq!(
        (a.st_blksize, a.st_mtime, a.st_ctime_nsec),
        (4096, 1_700_000_001, 3)
    );
    assert_eq!((a.__pad1, a.__pad2, a.__unused4, a.__unused5), (0, 0, 0, 0));
    assert_eq!(buf[128], 0xff, "wrote past the structure");
}

#[test]
fn epoll_event_round_trips_through_each_layout() {
    let event = EpollEvent {
        events: 0x8000_0001,
        data: 0x0102_0304_0506_0708,
    };
    for (personality, size, data_offset) in [
        (Personality::LinuxX86_64, 12, 4),
        (Personality::LinuxAarch64, 16, 8),
    ] {
        let mut buf = [0u8; 16];
        assert_eq!(EpollEvent::size(personality), size);
        assert_eq!(event.encode(personality, &mut buf), size);
        assert_eq!(
            &buf[data_offset..data_offset + 8],
            &event.data.to_le_bytes()
        );
        assert_eq!(EpollEvent::decode(personality, &buf[..size]), Some(event));
        assert_eq!(EpollEvent::decode(personality, &buf[..size - 1]), None);
    }
}

#[test]
fn inotify_names_pad_to_the_size_of_the_head() {
    for (name, padded) in [(0, 0), (1, 16), (15, 16), (16, 32), (255, 256)] {
        assert_eq!(InotifyEvent::padded_len(name), padded, "{name}");
    }
}

#[test]
fn dirent64_records_pad_to_eight_bytes() {
    assert_eq!(Dirent64::NAME_OFFSET, 19);
    assert_eq!(Dirent64::record_len(1), 24);
    assert_eq!(Dirent64::record_len(4), 24);
    assert_eq!(Dirent64::record_len(5), 32);
    let head = Dirent64 {
        d_ino: 7,
        d_off: 8,
        d_reclen: 24,
        d_type: 4,
    };
    assert_eq!(head.as_bytes()[16..19], [24, 0, 4]);
}

#[test]
fn records_of_getdents_have_the_type_at_their_end() {
    let record = |inode: u64, next: i64, name: &[u8], old: bool| {
        let length = Dirent64::record_len(name.len());
        let mut bytes = [&inode.to_ne_bytes()[..], &next.to_ne_bytes()].concat();
        bytes.extend((length as u16).to_ne_bytes());
        if !old {
            bytes.push(8);
        }
        bytes.extend(name);
        bytes.resize(length, 0);
        if old {
            bytes[length - 1] = 8;
        }
        bytes
    };
    let all = |old: bool| {
        let names: [&[u8]; 4] = [b".", b"four", b"a name", b"another name"];
        let records = names.iter().zip(1..);
        records
            .flat_map(|(name, n)| record(n, n as i64 + 1, name, old))
            .collect::<Vec<u8>>()
    };
    let mut records = all(false);
    Dirent64::make_old(&mut records);
    assert_eq!(records, all(true));
    Dirent64::make_old(&mut []);
}
