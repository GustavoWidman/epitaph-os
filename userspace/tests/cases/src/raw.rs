//! System calls made directly. The C library's `setuid` and its relatives
//! change every thread's ids; the kernel's change only the caller's.

use std::ffi::{c_char, c_long, CString};

extern "C" {
    fn syscall(number: c_long, ...) -> c_long;
}

macro_rules! numbers {
    ($($name:ident $x86_64:literal $aarch64:literal)*) => {
        /// The number of each system call the tests make themselves.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        #[allow(non_camel_case_types)]
        pub enum Sys { $($name),* }

        impl Sys {
            pub fn number(self) -> c_long {
                match self {
                    $(Sys::$name => if cfg!(target_arch = "x86_64") { $x86_64 } else { $aarch64 }),*
                }
            }
        }
    };
}

numbers! {
    accept4 288 242
    add_key 248 217
    adjtimex 159 171
    arch_prctl 158 -1
    bind 49 200
    bpf 321 280
    brk 12 214
    cachestat 451 451
    capget 125 90
    capset 126 91
    chdir 80 49
    chroot 161 51
    clock_adjtime 305 266
    clock_getres 229 114
    clock_gettime 228 113
    clock_nanosleep 230 115
    clock_settime 227 112
    clone 56 220
    clone3 435 435
    close 3 57
    close_range 436 436
    connect 42 203
    copy_file_range 326 285
    dup3 292 24
    epoll_create1 291 20
    epoll_ctl 233 21
    epoll_pwait 281 22
    epoll_pwait2 441 441
    eventfd2 290 19
    execve 59 221
    execveat 322 281
    exit 60 93
    exit_group 231 94
    faccessat2 439 439
    fadvise64 221 223
    fallocate 285 47
    fanotify_init 300 262
    fanotify_mark 301 263
    fchmod 91 52
    fchmodat 268 53
    fchown 93 55
    fchownat 260 54
    fchdir 81 50
    fchroot 472 472
    fcntl 72 25
    fgetxattr 193 10
    file_getattr 468 468
    file_setattr 469 469
    flistxattr 196 13
    flock 73 32
    fremovexattr 199 16
    fsconfig 431 431
    fsetxattr 190 7
    fsmount 432 432
    fsopen 430 430
    fspick 433 433
    fstatfs 138 44
    futex 202 98
    futex_requeue 456 456
    futex_wait 455 455
    futex_waitv 449 449
    futex_wake 454 454
    futimesat 261 -1
    get_mempolicy 239 236
    get_robust_list 274 100
    getdents 78 -1
    getcwd 79 17
    getdents64 217 61
    geteuid 107 175
    getgid 104 176
    getgroups 115 158
    getitimer 36 102
    getpeername 52 205
    getpgid 121 155
    getpid 39 172
    getppid 110 173
    getpriority 140 141
    getrandom 318 278
    getresgid 120 150
    getresuid 118 148
    getrusage 98 165
    getsid 124 156
    getsockname 51 204
    getsockopt 55 209
    gettid 186 178
    gettimeofday 96 169
    getuid 102 174
    getxattr 191 8
    getxattrat 464 464
    inotify_add_watch 254 27
    inotify_init1 294 26
    inotify_rm_watch 255 28
    io_cancel 210 3
    io_destroy 207 1
    io_getevents 208 4
    io_pgetevents 333 292
    io_setup 206 0
    io_submit 209 2
    io_uring_enter 426 426
    io_uring_register 427 427
    io_uring_setup 425 425
    ioctl 16 29
    ioprio_get 252 31
    ioprio_set 251 30
    kcmp 312 272
    kexec_file_load 320 294
    keyctl 250 219
    kill 62 129
    landlock_add_rule 445 445
    landlock_create_ruleset 444 444
    landlock_restrict_self 446 446
    lgetxattr 192 9
    linkat 265 37
    listen 50 201
    listmount 458 458
    listxattr 194 11
    listxattrat 465 465
    llistxattr 195 12
    lremovexattr 198 15
    lsm_list_modules 461 461
    listns 470 470
    lseek 8 62
    lsetxattr 189 6
    madvise 28 233
    mbind 237 235
    membarrier 324 283
    memfd_create 319 279
    migrate_pages 256 238
    mincore 27 232
    mlock 149 228
    mlock2 325 284
    mlockall 151 230
    mkdirat 258 34
    mknodat 259 33
    mmap 9 222
    mount 165 40
    mount_setattr 442 442
    move_mount 429 429
    move_pages 279 239
    mprotect 10 226
    mq_getsetattr 245 185
    mq_notify 244 184
    mq_open 240 180
    mq_timedreceive 243 183
    mq_timedsend 242 182
    mq_unlink 241 181
    mremap 25 216
    msync 26 227
    mseal 462 462
    msgctl 71 187
    msgget 68 186
    msgrcv 70 188
    msgsnd 69 189
    munlock 150 229
    munlockall 152 231
    munmap 11 215
    name_to_handle_at 303 264
    nanosleep 35 101
    newfstatat 262 79
    open_by_handle_at 304 265
    open_tree 428 428
    open_tree_attr 467 467
    openat 257 56
    openat2 437 437
    personality 135 92
    pidfd_getfd 438 438
    perf_event_open 298 241
    pidfd_open 434 434
    pidfd_send_signal 424 424
    pipe2 293 59
    pivot_root 155 41
    pkey_alloc 330 289
    pkey_free 331 290
    pkey_mprotect 329 288
    pselect6 270 72
    ppoll 271 73
    prctl 157 167
    pread64 17 67
    preadv 295 69
    preadv2 327 286
    prlimit64 302 261
    process_madvise 440 440
    process_mrelease 448 448
    process_vm_readv 310 270
    process_vm_writev 311 271
    ptrace 101 117
    pwrite64 18 68
    pwritev 296 70
    pwritev2 328 287
    quotactl 179 60
    quotactl_fd 443 443
    read 0 63
    readahead 187 213
    readlinkat 267 78
    reboot 169 142
    recvfrom 45 207
    recvmmsg 299 243
    recvmsg 47 212
    removexattr 197 14
    removexattrat 466 466
    remap_file_pages 216 234
    renameat2 316 276
    request_key 249 218
    restart_syscall 219 128
    rseq 334 293
    rt_sigaction 13 134
    rt_sigpending 127 136
    rt_sigprocmask 14 135
    rt_sigqueueinfo 129 138
    rt_sigreturn 15 139
    sendto 44 206
    setxattrat 463 463
    sigaltstack 131 132
    rt_sigsuspend 130 133
    rt_sigtimedwait 128 137
    rt_tgsigqueueinfo 297 240
    sched_get_priority_max 146 125
    sched_get_priority_min 147 126
    sched_getattr 315 275
    sched_getaffinity 204 123
    sched_getparam 143 121
    sched_getscheduler 145 120
    sched_rr_get_interval 148 127
    sched_setaffinity 203 122
    sched_setattr 314 274
    sched_setparam 142 118
    sched_setscheduler 144 119
    sched_yield 24 124
    seccomp 317 277
    semctl 66 191
    semget 64 190
    semop 65 193
    semtimedop 220 192
    sendfile 40 71
    sendmmsg 307 269
    set_mempolicy 238 237
    set_mempolicy_home_node 450 450
    set_robust_list 273 99
    set_tid_address 218 96
    setdomainname 171 162
    setfsgid 123 152
    setfsuid 122 151
    setgid 106 144
    setgroups 116 159
    sethostname 170 161
    setitimer 38 103
    setns 308 268
    setpgid 109 154
    setpriority 141 140
    setregid 114 143
    setresgid 119 149
    setresuid 117 147
    setreuid 113 145
    setsid 112 157
    setsockopt 54 208
    settimeofday 164 170
    setuid 105 146
    setxattr 188 5
    shmat 30 196
    shmctl 31 195
    shmdt 67 197
    shmget 29 194
    signalfd4 289 74
    socket 41 198
    socketpair 53 199
    splice 275 76
    statfs 137 43
    statmount 457 457
    statx 332 291
    swapoff 168 225
    swapon 167 224
    sync 162 81
    symlinkat 266 36
    sync_file_range 277 84
    syncfs 306 267
    syslog 103 116
    tee 276 77
    tgkill 234 131
    timer_create 222 107
    timer_delete 226 111
    timer_getoverrun 225 109
    timer_gettime 224 108
    timer_settime 223 110
    timerfd_create 283 85
    timerfd_gettime 287 87
    timerfd_settime 286 86
    times 100 153
    tkill 200 130
    truncate 76 45
    umask 95 166
    umount2 166 39
    uname 63 160
    unlinkat 263 35
    unshare 272 97
    utime 132 -1
    utimensat 280 88
    utimes 235 -1
    vfork 58 -1
    vhangup 153 58
    vmsplice 278 75
    wait4 61 260
    waitid 247 95
    write 1 64
    writev 20 66
}

/// Makes the call and returns its result, or its error number.
pub fn call<const N: usize>(sys: Sys, args: [u64; N]) -> Result<u64, i32> {
    let mut all = [0u64; 6];
    all[..N].copy_from_slice(&args);
    let [a, b, c, d, e, f] = all;
    // SAFETY: the callers pass arguments the call they name takes.
    let result = unsafe { syscall(sys.number(), a, b, c, d, e, f) };
    if result == -1 {
        Err(super::sys::errno())
    } else {
        Ok(result as u64)
    }
}

/// A string argument. It must outlive the call.
pub fn text(string: &str) -> CString {
    CString::new(string).expect("no NUL inside")
}

/// The address of a string argument.
pub fn at(string: &CString) -> u64 {
    string.as_ptr() as *const c_char as u64
}

/// `AT_FDCWD` as an argument.
pub const CWD: u64 = -100i64 as u64;
/// An id or a number of -1.
pub const KEEP: u32 = u32::MAX;

pub const EPERM: i32 = 1;
pub const ENOENT: i32 = 2;
pub const ESRCH: i32 = 3;
pub const EINTR: i32 = 4;
pub const EIO: i32 = 5;
pub const ENXIO: i32 = 6;
pub const E2BIG: i32 = 7;
pub const ENOEXEC: i32 = 8;
pub const EBADF: i32 = 9;
pub const EAGAIN: i32 = 11;
pub const ENOMEM: i32 = 12;
pub const EACCES: i32 = 13;
pub const EFAULT: i32 = 14;
pub const EBUSY: i32 = 16;
pub const EEXIST: i32 = 17;
pub const EXDEV: i32 = 18;
pub const ENODEV: i32 = 19;
pub const ENOTDIR: i32 = 20;
pub const EISDIR: i32 = 21;
pub const EINVAL: i32 = 22;
pub const EMFILE: i32 = 24;
pub const ENOTTY: i32 = 25;
pub const EFBIG: i32 = 27;
pub const ENOSPC: i32 = 28;
pub const ESPIPE: i32 = 29;
pub const EROFS: i32 = 30;
pub const EPIPE: i32 = 32;
pub const EDOM: i32 = 33;
pub const ERANGE: i32 = 34;
pub const EDEADLK: i32 = 35;
pub const ENOLCK: i32 = 37;
pub const ENOSYS: i32 = 38;
pub const ENOTEMPTY: i32 = 39;
pub const ELOOP: i32 = 40;
pub const ENOMSG: i32 = 42;
pub const EIDRM: i32 = 43;
pub const ENODATA: i32 = 61;
pub const EOVERFLOW: i32 = 75;
pub const EBADFD: i32 = 77;
pub const ELIBBAD: i32 = 80;
pub const EUSERS: i32 = 87;
pub const EMSGSIZE: i32 = 90;
pub const EOPNOTSUPP: i32 = 95;
pub const EADDRINUSE: i32 = 98;
pub const EADDRNOTAVAIL: i32 = 99;
pub const ETIMEDOUT: i32 = 110;
pub const EALREADY: i32 = 114;
pub const EINPROGRESS: i32 = 115;
pub const ESTALE: i32 = 116;
pub const EDQUOT: i32 = 122;
pub const ECANCELED: i32 = 125;
pub const ENOKEY: i32 = 126;
pub const EKEYEXPIRED: i32 = 127;
pub const EKEYREVOKED: i32 = 128;
