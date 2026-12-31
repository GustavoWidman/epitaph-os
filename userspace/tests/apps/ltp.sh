# Linux Test Project. A list of names runs just those, including listed exceptions.
. /libexec/apps/setup.sh

mountpoint -q /sys || mount -t sysfs none /sys
mkdir -p /dev/shm /ltp
# An LTP device image can fill /tmp. Give it a directory on disk and
# use 4 KiB blocks unless the test sets its own size.
printf '%s\n' '#!/bin/sh' 'exec /nix/profile/bin/mkfs.ext4 -b 4096 "$@"' > /ltp/mkfs.ext4
chmod +x /ltp/mkfs.ext4
# LTP looks a driver up here that the kernel's configuration has as a module.
# The initramfs has loaded this boot's modules and leaves no such list behind.
if grep -q . /proc/modules 2> /dev/null; then
    modules=/lib/modules/$(uname -r)
    mkdir -p "$modules"
    awk '{ print "kernel/" $1 ".ko:" }' /proc/modules > "$modules/modules.dep"
fi
set -f
if [ -f /etc/test-ltp ]; then
    set -- $(cat /etc/test-ltp)
    [ "$#" -gt 0 ] || fail "empty EPITAPH_LTP"
fi
if [ -f /etc/test-ltp-lists ]; then
    # Their races look for minutes for the moment that shows a fault. A tenth
    # of that is enough to see that the calls work.
    export LTP_LISTS="$(cat /etc/test-ltp-lists)" LTP_LIMIT=45 LTP_RUNTIME_MUL=0.1
    # Files on a disk, for direct transfers and for the space.
    export TMPDIR=/ltp
    # Scripts name it.
    [ -e /bin/bash ] || ln -s "$(command -v bash)" /bin/bash
    ltp-tests "$@" <<'SKIP'
# Run for one or two minutes.
gf15 gf16 gf17 gf18 gf20 gf21 gf22 gf23 gf24 gf25 gf26 gf29 gf30 iogen01
rwtest01 rwtest02 rwtest03 rwtest04

# Linux on x86_64.
# Take longer than 45 seconds, some of them only on Linux or on a busy host.
cve-2011-0999 cve-2014-0196 cve-2016-8655 cve-2017-15649 cve-2018-18559 dio28
dio30 sched_stress starvation
# Flaky on Linux: fsync returns EINVAL at times, when ext4 fails to convert an
# extent.
ftest05 ftest07
# For another architecture.
cve-2011-2496 cve-2017-7616
# LTP could not verify the required kernel configuration.
cve-2018-10124
# Missing kernel module or device.
cve-2017-1000380 cve-2018-1000204 cve-2018-7566 cve-2021-3609 cve-2026-46331
# Missing TTY line discipline.
cve-2017-2636 cve-2020-11494 cve-2020-14416
# Missing network protocol or socket option.
cve-2017-16939 cve-2018-5803 cve-2018-9568 cve-2021-22555 cve-2021-26708
cve-2023-0461 cve-2023-1829 cve-2025-21756 cve-2026-43284 cve-2026-43494
cve-2026-46300 cve-2026-46300-skb-segment cve-2026-64564
# No cryptography for sockets.
cve-2017-17805 cve-2017-17806 cve-2017-18075 cve-2018-19854 cve-2019-8912
cve-2026-31431
# Unprivileged BPF disabled.
cve-2021-3444 cve-2021-4204 cve-2022-23222
# The control groups are mounted without nsdelegate.
cve-2021-4197_2
# No performance counter.
cve-2015-3290 cve-2020-25704
# No XFS.
cve-2026-64600
# No binfmt_misc.
binfmt_misc01 binfmt_misc02
# Missing tools.
cve-2016-4470 isofs quota_remount_test01 squashfs01
# Not built, as it belongs to the real-time tests.
sched_football
# A write to a read-only mapping through /proc/self/mem returns EIO.
cve-2017-1000405
# lio_listio gives other results than growfiles expects.
gf10 gf11

# Epitaph on x86_64.
# No ksm.
cve-2011-2183
# LTP reads the kernel configuration.
cve-2015-7550
# No /proc/self/attr/fscreate.
cve-2017-2618
# The log does not have the address that it looks for.
cve-2017-5754
# MCAST_JOIN_GROUP on a TCP socket returns EPROTO.
cve-2017-8890
# With nothing free below the stack, mmap finds no place above it.
cve-2017-1000364
# userfaultfd returns ENOSYS.
cve-2022-2590
# No kprobes.
cve-2023-52879
# PR_SET_MM_MAP returns EINVAL.
cve-2026-43499
# IPV6_RTHDR returns ENOPROTOOPT.
cve-2026-53362
# Unix sockets have no urgent data.
cve-2025-38236
# No kernel.sched_rt_period_us.
proc_sched_rt01
# No autogroups.
autogroup01
SKIP
    exit
fi
ltp-tests "$@" <<'SKIP'
# Standalone CVE reproducers.
dirtyc0w dirtyc0w_shmem dirtypipe
# Races and stress tests that run for tens of seconds or minutes.
bind06 fork13 inotify06 inotify09 keyctl02 madvise11 migrate_pages03 mmap22
move_pages12 perf_event_open03 preadv203 request_key03 sendmsg03 setsockopt06
setsockopt07 setsockopt11 shmctl05 timerfd_settime02 writev03

# Linux on aarch64.
# 16-bit IDs are unavailable.
chown01_16 chown02_16 chown03_16 chown04_16 chown05_16 fchown01_16 fchown02_16
fchown03_16 fchown04_16 fchown05_16 geteuid01_16 geteuid02_16 getgid01_16
getgid03_16 getgroups01_16 getgroups03_16 getresgid01_16 getresgid02_16
getresgid03_16 getresuid01_16 getresuid02_16 getresuid03_16 getuid01_16
getuid03_16 setfsgid01_16 setfsgid02_16 setfsgid03_16 setfsuid01_16
setfsuid02_16 setfsuid03_16 setfsuid04_16 setgid01_16 setgid02_16 setgid03_16
setgroups01_16 setgroups02_16 setgroups03_16 setregid01_16 setregid02_16
setregid03_16 setregid04_16 setresgid01_16 setresgid02_16 setresgid03_16
setresgid04_16 setresuid01_16 setresuid02_16 setresuid03_16 setresuid04_16
setresuid05_16 setreuid01_16 setreuid02_16 setreuid03_16 setreuid04_16
setreuid05_16 setreuid06_16 setreuid07_16 setuid01_16 setuid03_16 setuid04_16
# CAD commands rejected in a PID namespace.
reboot01
# Exceeded four seconds on Linux.
clock_nanosleep02 clock_settime03 clock_settime04 epoll_pwait03 epoll_wait02
fcntl36 fcntl36_64 futex_wait05 getcwd04 gettimeofday02 kill02 kill11 mount03
msgstress01 nanosleep01 poll02 prctl09 profil01 pselect01 pselect01_64 pty06
pty07 rename14 select02 semop05 sendmsg02 setrlimit06 times03
# Flaky on Linux.
leapsec01
# LTP could not verify the required kernel configuration.
fsetxattr02 ftruncate04 ftruncate04_64 keyctl09 keyctl30 kill13 quotactl01
quotactl04 quotactl06 quotactl08 quotactl09
# Missing TTY line discipline.
pty03 pty04 pty05
# Missing filesystem tools.
statx07
# Missing kernel module.
delete_module01 delete_module03 finit_module01 finit_module02 init_module01
init_module02 keyctl05 keyctl23 keyctl29
# Missing network protocol or socket option.
io_uring04 recvmsg03 sendto02 setsockopt08 setsockopt10
# Needs a split IPC timestamp.
msgctl05 semctl08 shmctl06
# Needs another filesystem than tmpfs.
fcntl24 fcntl24_64 fcntl25 fcntl25_64 fcntl26 fcntl26_64 fcntl32 fcntl32_64
# Needs more space or memory.
mallinfo2_01 sendfile09 sendfile09_64
# No securityfs LSM list.
listxattr04
# No NUMA library.
get_mempolicy01 get_mempolicy02 mbind01 mbind02 mbind03 mbind04 migrate_pages01
migrate_pages02 move_pages01 move_pages02 move_pages03 move_pages04 move_pages05
move_pages06 move_pages07 move_pages09 move_pages10 move_pages11 set_mempolicy01
set_mempolicy02 set_mempolicy03 set_mempolicy04
# No SCSI device.
ioctl_sg01
# No XFS headers.
quotactl02 quotactl03 quotactl05 quotactl07
# No daemon group.
chmod07 fchmod02
# No key notifications.
wqueue01 wqueue02 wqueue03 wqueue04 wqueue05 wqueue06 wqueue07 wqueue08 wqueue09
# No performance counter.
perf_event_open02
# No protection keys.
pkey01
# No securityfs LSM list.
lsm_get_self_attr01 lsm_get_self_attr02 lsm_get_self_attr03 lsm_list_modules02
lsm_set_self_attr01
# No such ABI on aarch64.
arch_prctl01 cacheflush01 fork05 futimesat01 ioperm01 ioperm02 iopl01 iopl02
mmap23 mmap24 modify_ldt01 modify_ldt02 prctl10 ptrace04 ptrace07 ptrace08
ptrace09 ptrace10 sbrk03 set_thread_area01 set_thread_area02 sgetmask01 signal06
socketcall01 socketcall02 socketcall03 ssetmask01 switch01 sysctl01 sysctl03
sysctl04 sysfs01 sysfs02 sysfs03 sysfs04 sysfs05 ustat01 ustat02
# No supported filesystem or mount option.
file_attr02 file_attr03 getxattr04 ioctl08 ioctl_ficlone01 ioctl_ficlone03
ioctl_ficlonerange01 ioctl_ficlonerange02 openat04
# No swap.
madvise06 madvise09 process_madvise01
# Time namespace offset out of range, which depends on the uptime.
clock_gettime03 sysinfo03 timerfd04
# Unprivileged BPF disabled.
bpf_prog05 bpf_prog06 bpf_prog07
# No readdir syscall on aarch64.
readdir21
# Exceeds four seconds on Linux.
preadv203_64
# IPV6_ADDRFORM returns ENOPROTOOPT.
connect02
# LOOP_CHANGE_FD returns EOPNOTSUPP.
ioctl_loop02 ioctl_loop03
# Expects an error that Linux gives up to 7.1.
fanotify20

# Epitaph on aarch64.
# No /proc/kpageflags.
msync04
# The cache pressure sysctl is missing.
fanotify10 fanotify23
# swapon refuses loop disks and files on them.
swapoff01 swapoff02 swapon01 swapon02 swapon03 swapon04
# Epitaph refuses the ext4 features these enable.
statx05 statx09
# MCAST_JOIN_GROUP on a TCP socket returns EPROTO.
accept02
# No hugetlbfs or usable huge page size.
cachestat03 futex_wake04 memfd_create03 memfd_create04
# Opening /proc/sys/net/ipv4/conf/lo/tag returns ENOENT.
clone09
# delete_module returns ENOSYS.
delete_module02
# No events that wait for an answer.
fanotify03 fanotify07 fanotify24
# No events of an overlay's files on the files of its layers.
fanotify13
# No limits of a user namespace on groups and marks.
fanotify17
# No FAN_FS_ERROR.
fanotify22
# No kprobes.
fanotify25
# MADV_HWPOISON returns EINVAL.
madvise07
# A locked hole of a file takes no page, so it counts as nonresident.
mincore04
# perf_event_open is unavailable.
perf_event_open01
# SCHED_DEADLINE returns EINVAL.
sched_getattr01 sched_setattr01
# userfaultfd returns ENOSYS.
mremap07 userfaultfd01 userfaultfd02 userfaultfd03 userfaultfd04 userfaultfd05
userfaultfd06 userfaultfd07
# FSCONFIG_SET_PATH returns EINVAL.
fsconfig01
# F_NOTIFY returns EINVAL.
fcntl38 fcntl38_64 fcntl39 fcntl39_64
# acct returns ENOSYS.
acct01 acct02
# PIDFD_GET_INFO returns EREMOTE as in Linux 7.0. LTP expects ESRCH before 6.18.14.
ioctl_pidfd06
# KEYCTL_DH_COMPUTE returns EOPNOTSUPP.
keyctl25 keyctl26 keyctl27 keyctl28
# LTP reads a limit from the kernel configuration.
shmget02
# LTP expects EPERM for user.* on a socket below version 7.1, the kernel allows
# it as Linux does since then. Only the subtest "set attr to sock" fails, but
# the list is per test: the six other subtests of this one do not run either.
setxattr02
SKIP
