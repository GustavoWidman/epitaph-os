//! The files about the whole system: `/proc/meminfo`, `/proc/stat`,
//! `/proc/cmdline`, `/proc/partitions`, `/proc/diskstats`, and the `/proc/sys`
//! tree.

use alloc::{format, string::String, sync::Arc, vec, vec::Vec};
use core::{
    array,
    fmt::{self, Write},
    ops::RangeInclusive,
    sync::atomic::{AtomicI32, AtomicU32, Ordering},
};

use ::cgroup::memory::Kind;
use ::swap::Swappiness;
use abi::Timespec;
use cred::{Capability, Cred, NsKind, UserNs, OVERFLOW_ID};
use filter::conntrack::settings::Setting;
use vfs::notify::{GROUP_LIMITS, LIMITS};

use super::{
    conf, cpuinfo,
    next_id::NextId,
    text::{Lines, Piece, FIELD},
    Entry, Table,
};
#[cfg(feature = "profile")]
use crate::profile;
use crate::{
    aio, block, calls,
    cgroup::{self, memory},
    epoll, fatal,
    fs::{
        self,
        caches::{self, DIRTY_LIMITS, DIRTY_PERIODS},
        devpts,
    },
    inet::{
        self,
        buffers::{BufferLimit, RECEIVE_BUFFER, SEND_BUFFER},
        memory as sockets, netfilter,
        tcp::orphans,
    },
    ipc::proc as ipc,
    kexec, locks,
    log::{self, kmsg, syslog, LEVELS},
    mm::{
        self, promise,
        tally::{self, Use},
        user::layout,
    },
    namespace::{Clock, Net},
    netdev, percpu, perf,
    process::{self, coredump, pid::PID_MAX, trace::access, MOST_THREADS, MOST_THREADS_RANGE},
    random::{self, NEEDED},
    sched,
    sync::IrqSpinLock,
    syscall::{bpf, fs::MEMFD_NOEXEC, keys},
    sysrq,
    terminal::vt::keyboard,
    time::{self, user_hz_ticks},
    trial, unix, uring,
};

pub const VERSION: &str = "#1 SMP Epitaph";

pub(super) static ROOT: Table = Table {
    id: 1,
    entries: &[
        ("cgroups", Entry::File(cgroup::controllers)),
        ("cmdline", Entry::File(cmdline)),
        ("consoles", Entry::File(crate::terminal::console::consoles)),
        ("cpuinfo", Entry::Lines(cpuinfo::show)),
        ("devices", Entry::File(devices)),
        ("misc", Entry::File(misc)),
        ("diskstats", Entry::Lines(diskstats)),
        ("filesystems", Entry::File(filesystems)),
        ("fs", Entry::Dir(&FS)),
        (
            "key-users",
            Entry::Lines(|out| keys::ALL.users(&process::user_ns(), out)),
        ),
        ("interrupts", Entry::Lines(crate::irq::count::interrupts)),
        ("kallsyms", Entry::Long(kallsyms)),
        ("keys", Entry::Lines(keys::table)),
        (
            "kmsg",
            Entry::Own(syslog::check_opener, || Arc::new(syslog::File)),
        ),
        ("loadavg", Entry::File(loadavg)),
        ("locks", Entry::Long(|_, piece| locks::table(piece))),
        ("meminfo", Entry::Lines(meminfo)),
        ("partitions", Entry::Lines(partitions)),
        ("pressure", Entry::Dir(&PRESSURE)),
        #[cfg(feature = "profile")]
        ("profile", Entry::Control(String::new, profile::control)),
        ("schedstat", Entry::Lines(schedstat)),
        ("softirqs", Entry::Lines(crate::irq::count::softirqs)),
        ("stat", Entry::Lines(stat)),
        ("swaps", Entry::Lines(swaps)),
        ("sys", Entry::Dir(&SYS)),
        ("sysrq-trigger", Entry::Trigger(sysrq::trigger)),
        ("sysvipc", Entry::Dir(&SYSVIPC)),
        ("uptime", Entry::File(uptime)),
        ("version", Entry::File(version)),
        ("vmstat", Entry::Lines(vmstat)),
    ],
};

/// Where programs mount what they run the NFS server by.
static FS: Table = Table {
    id: 26,
    entries: &[("nfsd", Entry::Dir(&FS_NFSD))],
};

static FS_NFSD: Table = Table {
    id: 27,
    entries: &[],
};

pub(super) static PRESSURE: Table = Table {
    id: 23,
    entries: &[
        ("cpu", Entry::Pressure(pressure::Resource::Cpu)),
        ("io", Entry::Pressure(pressure::Resource::Io)),
        ("memory", Entry::Pressure(pressure::Resource::Memory)),
    ],
};

pub(super) static SYS: Table = Table {
    id: 2,
    entries: &[
        ("fs", Entry::Dir(&SYS_FS)),
        ("kernel", Entry::Dir(&SYS_KERNEL)),
        ("net", Entry::Dir(&SYS_NET)),
        ("user", Entry::Dir(&SYS_USER)),
        ("vm", Entry::Dir(&SYS_VM)),
    ],
};

static SYSVIPC: Table = Table {
    id: 15,
    entries: &[
        ("msg", Entry::Long(|_, piece| ipc::msg(piece))),
        ("sem", Entry::Long(|_, piece| ipc::sem(piece))),
        ("shm", Entry::Long(|_, piece| ipc::shm(piece))),
    ],
};

static SYS_USER: Table = Table {
    id: 17,
    entries: &[
        ("max_cgroup_namespaces", Entry::Limit(NsKind::Cgroup)),
        ("max_ipc_namespaces", Entry::Limit(NsKind::Ipc)),
        ("max_mnt_namespaces", Entry::Limit(NsKind::Mount)),
        ("max_net_namespaces", Entry::Limit(NsKind::Net)),
        ("max_pid_namespaces", Entry::Limit(NsKind::Pid)),
        ("max_time_namespaces", Entry::Limit(NsKind::Time)),
        ("max_user_namespaces", Entry::Limit(NsKind::User)),
        ("max_uts_namespaces", Entry::Limit(NsKind::Uts)),
    ],
};

type NetFile = (&'static str, NetText);

/// What a file of `/proc/<pid>/net` says.
#[derive(Clone, Copy)]
pub(super) enum NetText {
    Short(fn(&Net, &mut Lines)),
    /// A table that can be long. The users that things belong to go by the
    /// names that a user namespace has for them: that of who opened the file.
    Long(fn(&Net, &UserNs, &mut Piece)),
}

/// The files of `/proc/<pid>/net`.
pub(super) static NET: [NetFile; 39] = {
    use NetText::{Long, Short};
    [
        ("anycast6", Long(netdev::proc::anycast6)),
        ("arp", Long(netdev::proc::arp)),
        ("dev", Long(netdev::proc::dev)),
        ("dev_mcast", Long(netdev::proc::dev_mcast)),
        ("fib_trie", Long(netdev::proc::fib_trie)),
        ("fib_triestat", Long(netdev::proc::fib_triestat)),
        ("icmp", Long(inet::proc::icmp4)),
        ("icmp6", Long(inet::proc::icmp6)),
        ("if_inet6", Long(netdev::proc::if_inet6)),
        ("igmp", Long(netdev::proc::igmp)),
        ("igmp6", Long(netdev::proc::igmp6)),
        ("ip6_tables_matches", Short(netfilter::legacy::matches6)),
        ("ip6_tables_names", Short(netfilter::legacy::tables6)),
        ("ip6_tables_targets", Short(netfilter::legacy::targets6)),
        ("ip_tables_matches", Short(netfilter::legacy::matches4)),
        ("ip_tables_names", Short(netfilter::legacy::tables4)),
        ("ip_tables_targets", Short(netfilter::legacy::targets4)),
        ("ipv6_route", Long(netdev::proc::ipv6_route)),
        ("mcfilter", Long(netdev::proc::mcfilter)),
        ("mcfilter6", Long(netdev::proc::mcfilter6)),
        ("netlink", Long(netdev::netlink::proc)),
        ("netstat", Short(inet::mib::netstat)),
        ("nf_conntrack", Long(netfilter::proc_connections)),
        ("packet", Long(netdev::packet::proc)),
        (
            "psched",
            Short(|_, out| out.push("000003e8 00000040 000f4240 3b9aca00\n")),
        ),
        ("raw", Long(inet::proc::raw4)),
        ("raw6", Long(inet::proc::raw6)),
        ("route", Long(netdev::proc::route)),
        ("rt_cache", Short(netdev::proc::rt_cache)),
        ("snmp", Short(inet::mib::snmp)),
        ("snmp6", Short(inet::mib::snmp6)),
        ("softnet_stat", Short(netdev::proc::softnet)),
        ("sockstat", Short(inet::mib::sockstat)),
        ("sockstat6", Short(inet::mib::sockstat6)),
        ("tcp", Long(inet::proc::tcp4)),
        ("tcp6", Long(inet::proc::tcp6)),
        ("udp", Long(inet::proc::udp4)),
        ("udp6", Long(inet::proc::udp6)),
        ("unix", Long(unix::proc_unix)),
    ]
};

/// Whether only root reads the file at `index` of [`NET`]: what the rules of the
/// packet filter are made of.
pub(super) fn is_of_filter(index: usize) -> bool {
    NET[index].0.contains("_tables_")
}

/// The entry of a number that connection tracking goes by.
macro_rules! connection_number {
    ($setting:ident) => {
        Entry::NetSetting(
            |net| netfilter::proc_setting(net, Setting::$setting),
            |net, text| netfilter::set_setting(net, Setting::$setting, conf::parse(text)?),
        )
    };
}

static SYS_NET: Table = Table {
    id: 8,
    entries: &[
        ("bridge", Entry::Dir(&SYS_NET_BRIDGE)),
        ("core", Entry::Dir(&SYS_NET_CORE)),
        ("ipv4", Entry::Dir(&SYS_NET_IPV4)),
        ("ipv6", Entry::Dir(&SYS_NET_IPV6)),
        ("netfilter", Entry::Dir(&SYS_NET_NETFILTER)),
        ("nf_conntrack_max", connection_number!(Max)),
    ],
};

fn set_discipline(text: &[u8]) -> vfs::Result<()> {
    use queue::Kind;
    if *Net::current() != Net::INITIAL {
        return Err(abi::Errno::EACCES);
    }
    let kind = match text.trim_ascii() {
        b"pfifo" => Kind::Pfifo,
        b"bfifo" => Kind::Bfifo,
        b"pfifo_fast" => Kind::PfifoFast,
        b"codel" => Kind::Codel(Default::default()),
        b"fq_codel" => Kind::FqCodel(Default::default()),
        b"fq" => Kind::Fq(Default::default()),
        b"prio" => Kind::Prio {
            bands: 3,
            map: queue::PRIOMAP,
        },
        _ => return Err(abi::Errno::ENOENT),
    };
    *netdev::qdisc::DEFAULT.lock() = kind;
    Ok(())
}

/// The connections of every network namespace count together.
fn set_most_orphans(text: &[u8]) -> vfs::Result<()> {
    if *Net::current() != Net::INITIAL {
        return Err(abi::Errno::EACCES);
    }
    let most = conf::parse(text)?;
    orphans::limit().store(most, Ordering::Relaxed);
    Ok(())
}

/// Up to three numbers, of which those that are missing stay.
fn set_tcp_memory(text: &[u8]) -> vfs::Result<()> {
    if *Net::current() != Net::INITIAL {
        return Err(abi::Errno::EACCES);
    }
    let text = core::str::from_utf8(text).map_err(|_| abi::Errno::EINVAL)?;
    let mut marks = sockets::tcp().marks();
    let mut words = text.split_ascii_whitespace();
    for mark in &mut marks {
        let Some(word) = words.next() else { break };
        *mark = word.parse().map_err(|_| abi::Errno::EINVAL)?;
    }
    sockets::set_tcp(marks);
    Ok(())
}

fn set_network_limit(limit: &AtomicU32, text: &[u8]) -> vfs::Result<()> {
    if *Net::current() != Net::INITIAL {
        return Err(abi::Errno::EACCES);
    }
    set_within(limit, 1..=i32::MAX as u32, text)
}
/// The settings also exist before a program asks for bridge filtering.
macro_rules! bridge_flag {
    ($bit:ident) => {
        Entry::NetSetting(
            |net| {
                format!(
                    "{}\n",
                    u8::from(net.netfilter.bridge.enabled(netfilter::bridge::$bit))
                )
            },
            |net, text| {
                net.netfilter
                    .bridge
                    .set(netfilter::bridge::$bit, conf::parse(text)? != 0);
                Ok(())
            },
        )
    };
}

static SYS_NET_BRIDGE: Table = Table {
    id: 22,
    entries: &[
        ("bridge-nf-call-iptables", bridge_flag!(IPV4)),
        ("bridge-nf-call-ip6tables", bridge_flag!(IPV6)),
        ("bridge-nf-call-arptables", bridge_flag!(ARP)),
        ("bridge-nf-filter-vlan-tagged", bridge_flag!(VLAN)),
        ("bridge-nf-filter-pppoe-tagged", bridge_flag!(PPPOE)),
        ("bridge-nf-pass-vlan-input-dev", bridge_flag!(VLAN_INPUT)),
    ],
};

/// Epitaph interprets BPF programs. These JIT controls retain the values
/// system administrators set but do not change how programs run.
static JIT_ENABLE: AtomicU32 = AtomicU32::new(1);
static JIT_HARDEN: AtomicU32 = AtomicU32::new(0);

/// proc_dointvec accepts decimal, hexadecimal and octal, with EINVAL
/// for overflow as well as for a value outside the setting's range.
fn policy_value(text: &[u8]) -> vfs::Result<i32> {
    let digits = ::cgroup::number::trimmed(text)?;
    if digits.starts_with('+') {
        return Err(abi::Errno::EINVAL);
    }
    ::cgroup::number::int(digits).map_err(|_| abi::Errno::EINVAL)
}

fn set_policy(setting: &AtomicU32, range: RangeInclusive<u32>, text: &[u8]) -> vfs::Result<()> {
    let value = u32::try_from(policy_value(text)?).map_err(|_| abi::Errno::EINVAL)?;
    if !range.contains(&value) {
        return Err(abi::Errno::EINVAL);
    }
    setting.store(value, Ordering::Relaxed);
    Ok(())
}

fn set_jit(setting: &AtomicU32, text: &[u8]) -> vfs::Result<()> {
    process::require(Capability::SysAdmin)?;
    set_policy(setting, 0..=2, text)
}

/// This setting has no effect on native 64-bit mappings. Epitaph does
/// not run processes with the 32-bit compatibility ABI.
const COMPAT_MIN: u32 = if cfg!(target_arch = "aarch64") { 11 } else { 8 };
static COMPAT_BITS: AtomicU32 = AtomicU32::new(COMPAT_MIN);

/// The longest time that Linux takes, whose milliseconds are an `int`.
const SECONDS: i32 = i32::MAX / 1000;

/// The entry of a number among the settings of a network namespace, within a
/// range.
macro_rules! net_number {
    ($field:ident, $range:expr) => {
        Entry::NetSetting(
            |net| {
                let value = net.inet.settings.$field.load(Ordering::Relaxed);
                format!("{value}\n")
            },
            |net, text| {
                let value = conf::parse(text)?;
                if !$range.contains(&value) {
                    return Err(abi::Errno::EINVAL);
                }
                net.inet.settings.$field.store(value, Ordering::Relaxed);
                Ok(())
            },
        )
    };
}

static SYS_NET_CORE: Table = Table {
    id: 21,
    entries: &[
        (
            "bpf_jit_enable",
            Entry::Control(|| limit(&JIT_ENABLE), |text| set_jit(&JIT_ENABLE, text)),
        ),
        (
            "bpf_jit_harden",
            Entry::Private(
                || {
                    process::require(Capability::SysAdmin)?;
                    Ok(limit(&JIT_HARDEN))
                },
                |text| set_jit(&JIT_HARDEN, text),
            ),
        ),
        (
            "default_qdisc",
            Entry::Control(
                || format!("{}\n", netdev::qdisc::DEFAULT.lock().name()),
                set_discipline,
            ),
        ),
        (
            "netdev_max_backlog",
            Entry::Control(
                || limit(&netdev::qdisc::BACKLOG),
                |text| set_network_limit(&netdev::qdisc::BACKLOG, text),
            ),
        ),
        ("optmem_max", net_number!(optmem_max, (0..))),
        (
            "dev_weight",
            Entry::Control(
                || limit(&netdev::qdisc::WEIGHT),
                |text| set_network_limit(&netdev::qdisc::WEIGHT, text),
            ),
        ),
        (
            "rmem_max",
            Entry::Control(
                || limit(&RECEIVE_BUFFER.maximum),
                |text| set_socket_limit(&RECEIVE_BUFFER, &RECEIVE_BUFFER.maximum, text),
            ),
        ),
        (
            "wmem_max",
            Entry::Control(
                || limit(&SEND_BUFFER.maximum),
                |text| set_socket_limit(&SEND_BUFFER, &SEND_BUFFER.maximum, text),
            ),
        ),
        (
            "rmem_default",
            Entry::Control(
                || limit(&RECEIVE_BUFFER.default),
                |text| set_socket_limit(&RECEIVE_BUFFER, &RECEIVE_BUFFER.default, text),
            ),
        ),
        (
            "wmem_default",
            Entry::Control(
                || limit(&SEND_BUFFER.default),
                |text| set_socket_limit(&SEND_BUFFER, &SEND_BUFFER.default, text),
            ),
        ),
    ],
};

/// These limits apply to sockets in every network namespace.
fn set_socket_limit(of: &BufferLimit, limit: &AtomicU32, text: &[u8]) -> vfs::Result<()> {
    if *Net::current() != Net::INITIAL {
        return Err(abi::Errno::EACCES);
    }
    set_within(limit, of.minimum..=i32::MAX as u32, text)
}

static SYS_NET_NETFILTER: Table = Table {
    id: 20,
    entries: &[
        ("nf_conntrack_acct", connection_number!(Accounting)),
        (
            "nf_conntrack_buckets",
            Entry::NetSetting(netfilter::proc_buckets, |net, text| {
                let count = u32::try_from(conf::parse(text)?).map_err(|_| abi::Errno::EINVAL)?;
                // Of another namespace the file is only for reading.
                netfilter::set_buckets(net, count).map_err(|err| match err {
                    abi::Errno::EOPNOTSUPP => abi::Errno::EPERM,
                    err => err,
                })
            }),
        ),
        ("nf_conntrack_checksum", connection_number!(Checksum)),
        (
            "nf_conntrack_count",
            Entry::NetSetting(netfilter::proc_count, netfilter::set_fixed),
        ),
        ("nf_conntrack_events", connection_number!(Events)),
        ("nf_conntrack_generic_timeout", connection_number!(Generic)),
        ("nf_conntrack_gre_timeout", connection_number!(Gre)),
        (
            "nf_conntrack_gre_timeout_stream",
            connection_number!(GreStream),
        ),
        ("nf_conntrack_icmp_timeout", connection_number!(Icmp)),
        ("nf_conntrack_icmpv6_timeout", connection_number!(Icmpv6)),
        ("nf_conntrack_log_invalid", connection_number!(LogInvalid)),
        ("nf_conntrack_max", connection_number!(Max)),
        (
            "nf_conntrack_tcp_be_liberal",
            connection_number!(TcpLiberal),
        ),
        (
            "nf_conntrack_tcp_ignore_invalid_rst",
            connection_number!(TcpIgnoreInvalidReset),
        ),
        ("nf_conntrack_tcp_loose", connection_number!(TcpLoose)),
        (
            "nf_conntrack_tcp_max_retrans",
            connection_number!(TcpRetransmissions),
        ),
        (
            "nf_conntrack_tcp_timeout_close",
            connection_number!(TcpClose),
        ),
        (
            "nf_conntrack_tcp_timeout_close_wait",
            connection_number!(TcpCloseWait),
        ),
        (
            "nf_conntrack_tcp_timeout_established",
            connection_number!(TcpEstablished),
        ),
        (
            "nf_conntrack_tcp_timeout_fin_wait",
            connection_number!(TcpFinWait),
        ),
        (
            "nf_conntrack_tcp_timeout_last_ack",
            connection_number!(TcpLastAck),
        ),
        (
            "nf_conntrack_tcp_timeout_max_retrans",
            connection_number!(TcpMaxRetransmissions),
        ),
        (
            "nf_conntrack_tcp_timeout_syn_recv",
            connection_number!(TcpSynReceived),
        ),
        (
            "nf_conntrack_tcp_timeout_syn_sent",
            connection_number!(TcpSynSent),
        ),
        (
            "nf_conntrack_tcp_timeout_time_wait",
            connection_number!(TcpTimeWait),
        ),
        (
            "nf_conntrack_tcp_timeout_unacknowledged",
            connection_number!(TcpUnacknowledged),
        ),
        ("nf_conntrack_timestamp", connection_number!(Timestamp)),
        ("nf_conntrack_udp_timeout", connection_number!(Udp)),
        (
            "nf_conntrack_udp_timeout_stream",
            connection_number!(UdpStream),
        ),
    ],
};

static SYS_NET_IPV4: Table = Table {
    id: 9,
    entries: &[
        ("conf", Entry::Confs(conf::Family::V4)),
        (
            "fib_multipath_hash_policy",
            net_number!(hash_policy, (0..=1)),
        ),
        ("icmp_echo_ignore_all", net_number!(ignore_echo, (0..=1))),
        (
            "icmp_echo_ignore_broadcasts",
            net_number!(ignore_broadcast_echo, (0..=1)),
        ),
        ("icmp_msgs_burst", net_number!(icmp_burst, (0..))),
        ("icmp_msgs_per_sec", net_number!(icmp_per_second, (0..))),
        ("icmp_ratelimit", net_number!(icmp_rate, (0..))),
        ("icmp_ratemask", net_number!(icmp_mask, (i32::MIN..))),
        (
            "igmp_max_memberships",
            net_number!(igmp_max_memberships, (0..)),
        ),
        ("igmp_max_msf", net_number!(igmp_max_msf, (0..))),
        ("ip_default_ttl", net_number!(ttl, (1..=255))),
        (
            "ip_forward",
            Entry::NetSetting(conf::ip_forward, conf::set_ip_forward),
        ),
        (
            "ip_local_port_range",
            Entry::NetSetting(inet::proc::port_range, inet::proc::set_port_range),
        ),
        (
            "ip_local_port_step_width",
            Entry::NetSetting(inet::proc::step_width, inet::proc::set_step_width),
        ),
        (
            "ip_unprivileged_port_start",
            Entry::NetSetting(inet::proc::port_start, inet::proc::set_port_start),
        ),
        (
            "ping_group_range",
            Entry::NetSetting(inet::proc::ping_range, inet::proc::set_ping_range),
        ),
        (
            "tcp_abort_on_overflow",
            net_number!(tcp_abort_on_overflow, (0..=255)),
        ),
        (
            "tcp_keepalive_intvl",
            net_number!(tcp_keepalive_intvl, (0..=SECONDS)),
        ),
        (
            "tcp_keepalive_probes",
            net_number!(tcp_keepalive_probes, (0..=255)),
        ),
        (
            "tcp_keepalive_time",
            net_number!(tcp_keepalive_time, (0..=SECONDS)),
        ),
        (
            "tcp_max_orphans",
            Entry::Control(
                || format!("{}\n", orphans::limit().load(Ordering::Relaxed)),
                set_most_orphans,
            ),
        ),
        (
            "tcp_max_tw_buckets",
            net_number!(tcp_max_tw_buckets, (i32::MIN..)),
        ),
        (
            "tcp_mem",
            Entry::Control(
                || {
                    let [low, pressure, high] = sockets::tcp().marks();
                    format!("{low}\t{pressure}\t{high}\n")
                },
                set_tcp_memory,
            ),
        ),
        ("tcp_migrate_req", net_number!(tcp_migrate_req, (0..=1))),
        (
            "tcp_orphan_retries",
            net_number!(tcp_orphan_retries, (0..=255)),
        ),
        ("tcp_rfc1337", net_number!(tcp_rfc1337, (0..=255))),
        ("tcp_tw_reuse", net_number!(tcp_tw_reuse, (0..=2))),
        (
            "tcp_tw_reuse_delay",
            net_number!(tcp_tw_reuse_delay, (1..=60_000)),
        ),
    ],
};

static SYS_NET_IPV6: Table = Table {
    id: 10,
    entries: &[
        ("conf", Entry::Confs(conf::Family::V6)),
        (
            "fib_multipath_hash_policy",
            net_number!(hash_policy6, (0..=1)),
        ),
        ("icmp", Entry::Dir(&SYS_NET_IPV6_ICMP)),
        ("mld_max_msf", net_number!(mld_max_msf, (0..))),
    ],
};

static SYS_NET_IPV6_ICMP: Table = Table {
    id: 11,
    entries: &[
        ("echo_ignore_all", net_number!(ignore_echo6, (0..=255))),
        (
            "echo_ignore_anycast",
            net_number!(ignore_anycast_echo6, (0..=255)),
        ),
        (
            "echo_ignore_multicast",
            net_number!(ignore_multicast_echo6, (0..=255)),
        ),
        ("ratelimit", net_number!(icmp6_rate, (0..))),
    ],
};

const FILE_MAX: u64 = i64::MAX as u64;

/// How many dentries there are. One that nobody uses goes at once, unless the
/// table of names has it, and one for a name that does not exist never comes.
/// So there is nothing to say in the other fields, of which the third is how
/// many seconds Linux says that it keeps one.
fn dentry_state() -> String {
    format!("{}\t0\t45\t0\t0\t0\n", vfs::dentries())
}

/// How many inodes of files on disks are in memory and how many of them
/// nobody uses, then `rest`.
fn inode_state(rest: &str) -> String {
    let inodes = caches::inodes();
    format!("{}\t{}{rest}\n", inodes.all, inodes.unused())
}

static SYS_FS: Table = Table {
    id: 3,
    entries: &[
        (
            "aio-max-nr",
            Entry::Control(
                || limit(&aio::MAX_REQUESTS),
                |text| set_limit(&aio::MAX_REQUESTS, text),
            ),
        ),
        ("aio-nr", Entry::File(|| line(aio::requests().into()))),
        ("file-max", Entry::File(|| line(FILE_MAX))),
        (
            "file-nr",
            Entry::File(|| format!("{}\t0\t{FILE_MAX}\n", vfs::OpenFile::allocated())),
        ),
        ("dentry-state", Entry::File(dentry_state)),
        ("epoll", Entry::Dir(&SYS_FS_EPOLL)),
        ("fanotify", Entry::Dir(&SYS_FS_FANOTIFY)),
        ("inode-nr", Entry::File(|| inode_state(""))),
        (
            "inode-state",
            Entry::File(|| inode_state("\t0\t0\t0\t0\t0")),
        ),
        ("inotify", Entry::Dir(&SYS_FS_INOTIFY)),
        (
            "lease-break-time",
            Entry::Control(
                || signed(&locks::leases::BREAK_TIME),
                |text| set_signed(&locks::leases::BREAK_TIME, text),
            ),
        ),
        (
            "leases-enable",
            Entry::Control(
                || signed(&locks::leases::ENABLED),
                |text| set_signed(&locks::leases::ENABLED, text),
            ),
        ),
        ("mqueue", Entry::Dir(&SYS_FS_MQUEUE)),
        (
            "nr_open",
            Entry::Control(
                || limit(&vfs::NR_OPEN),
                |text| set_within(&vfs::NR_OPEN, 64..=(i32::MAX as u32 & !63), text),
            ),
        ),
        (
            "pipe-max-size",
            Entry::Control(
                || limit(&crate::pipe::MAX_SIZE),
                |text| {
                    let size = core::str::from_utf8(text.trim_ascii())
                        .ok()
                        .and_then(|s| s.parse::<u32>().ok())
                        .ok_or(abi::Errno::EINVAL)?;
                    crate::pipe::MAX_SIZE
                        .store(crate::pipe::capacity_for(size)?, Ordering::Relaxed);
                    Ok(())
                },
            ),
        ),
        (
            "pipe-user-pages-hard",
            Entry::Control(
                || limit(&crate::pipe::USER_PAGES_HARD),
                |text| set_limit(&crate::pipe::USER_PAGES_HARD, text),
            ),
        ),
        (
            "pipe-user-pages-soft",
            Entry::Control(
                || limit(&crate::pipe::USER_PAGES_SOFT),
                |text| set_limit(&crate::pipe::USER_PAGES_SOFT, text),
            ),
        ),
        (
            "protected_fifos",
            Entry::Control(
                || limit(&vfs::PROTECTED_FIFOS),
                |text| set_within(&vfs::PROTECTED_FIFOS, 0..=2, text),
            ),
        ),
        (
            "protected_hardlinks",
            Entry::Control(
                || limit(&vfs::PROTECTED_HARDLINKS),
                |text| set_within(&vfs::PROTECTED_HARDLINKS, 0..=1, text),
            ),
        ),
        (
            "protected_regular",
            Entry::Control(
                || limit(&vfs::PROTECTED_REGULAR),
                |text| set_within(&vfs::PROTECTED_REGULAR, 0..=2, text),
            ),
        ),
        (
            "protected_symlinks",
            Entry::Control(
                || limit(&vfs::PROTECTED_SYMLINKS),
                |text| set_within(&vfs::PROTECTED_SYMLINKS, 0..=1, text),
            ),
        ),
        (
            "suid_dumpable",
            Entry::Control(
                || line(coredump::guard().into()),
                |text| coredump::set_guard(number(text)?),
            ),
        ),
    ],
};

static SYS_FS_EPOLL: Table = Table {
    id: 24,
    entries: &[(
        "max_user_watches",
        Entry::Control(
            || line(epoll::MAX_INTERESTS.load(Ordering::Relaxed)),
            |text| {
                let number = core::str::from_utf8(text.trim_ascii()).ok();
                let number = number.and_then(|number| number.parse::<i64>().ok());
                let number = number.and_then(|number| u64::try_from(number).ok());
                let number = number.ok_or(abi::Errno::EINVAL)?;
                epoll::MAX_INTERESTS.store(number, Ordering::Relaxed);
                Ok(())
            },
        ),
    )],
};

static SYS_FS_FANOTIFY: Table = Table {
    id: 25,
    entries: &[
        (
            "max_queued_events",
            Entry::Control(
                || limit(&GROUP_LIMITS.queued_events),
                |text| set_limit(&GROUP_LIMITS.queued_events, text),
            ),
        ),
        (
            "max_user_groups",
            Entry::Control(
                || limit(&GROUP_LIMITS.user_groups),
                |text| set_limit(&GROUP_LIMITS.user_groups, text),
            ),
        ),
        (
            "max_user_marks",
            Entry::Control(
                || limit(&GROUP_LIMITS.user_marks),
                |text| set_limit(&GROUP_LIMITS.user_marks, text),
            ),
        ),
    ],
};

static SYS_FS_INOTIFY: Table = Table {
    id: 13,
    entries: &[
        (
            "max_queued_events",
            Entry::Control(
                || limit(&LIMITS.queued_events),
                |text| set_limit(&LIMITS.queued_events, text),
            ),
        ),
        (
            "max_user_instances",
            Entry::Control(
                || limit(&LIMITS.user_instances),
                |text| set_limit(&LIMITS.user_instances, text),
            ),
        ),
        (
            "max_user_watches",
            Entry::Control(
                || limit(&LIMITS.user_watches),
                |text| set_limit(&LIMITS.user_watches, text),
            ),
        ),
    ],
};

static SYS_FS_MQUEUE: Table = Table {
    id: 16,
    entries: &[
        (
            "msg_default",
            Entry::Control(ipc::mq_msg_default, ipc::set_mq_msg_default),
        ),
        (
            "msg_max",
            Entry::Control(ipc::mq_msg_max, ipc::set_mq_msg_max),
        ),
        (
            "msgsize_default",
            Entry::Control(ipc::mq_msgsize_default, ipc::set_mq_msgsize_default),
        ),
        (
            "msgsize_max",
            Entry::Control(ipc::mq_msgsize_max, ipc::set_mq_msgsize_max),
        ),
        (
            "queues_max",
            Entry::Control(ipc::mq_queues_max, ipc::set_mq_queues_max),
        ),
    ],
};

/// Who sees addresses of the kernel's: with 2 nobody, with 1 who has
/// `CAP_SYSLOG`, and with 0 also who may watch what the kernel does.
static KPTR_RESTRICT: AtomicU32 = AtomicU32::new(0);

/// Whether files show 0 for each address of the kernel's.
pub(super) fn hides_addresses() -> bool {
    KPTR_RESTRICT.load(Ordering::Relaxed) == 2
}

/// `/proc/kallsyms`: the kernel's functions, by their addresses if `opener` may
/// know them, and around them the names by which programs find where its code
/// starts and ends.
fn kallsyms(opener: &Cred, piece: &mut Piece) {
    let is_shown = match KPTR_RESTRICT.load(Ordering::Relaxed) {
        0 => opener.capable(Capability::Syslog) || perf::PARANOID.load(Ordering::Relaxed) <= 1,
        1 => opener.capable(Capability::Syslog),
        _ => false,
    };
    let line = |lines: &mut Lines, address: u64, name: fmt::Arguments<'_>| {
        let address = if is_shown { address } else { 0 };
        lines.push(&format!("{address:016x} T {name}\n"));
    };
    let text = calls::text();
    let first = piece.from() as usize;
    if piece.takes(0) {
        for name in ["_text", "_stext"] {
            line(&mut piece.lines, text.base, format_args!("{name}"));
        }
    }
    let functions = calls::names().into_iter();
    let functions = functions.flat_map(|names| names.from(first.saturating_sub(1)));
    for (number, function) in (first.max(1) as u64..).zip(functions) {
        if !piece.takes(number) {
            return;
        }
        let name = format_args!("{}", function.name);
        line(&mut piece.lines, function.address, name);
    }
    // Behind them all, whatever number the last one has.
    if piece.takes(u64::from(u32::MAX)) {
        let end = text.base + text.bytes.len() as u64;
        line(&mut piece.lines, end, format_args!("_etext"));
    }
}

static SYS_KERNEL: Table = Table {
    id: 4,
    entries: &[
        ("cap_last_cap", Entry::File(|| line(40))),
        ("core_modes", Entry::File(|| text("file\npipe\nsocket"))),
        (
            "core_pattern",
            Entry::NamesControl(
                |out| {
                    out.push_bytes(&coredump::pattern());
                    out.push("\n");
                },
                coredump::set_pattern,
            ),
        ),
        (
            "core_pipe_limit",
            Entry::Control(
                || limit(&coredump::PIPE_LIMIT),
                |text| set_limit(&coredump::PIPE_LIMIT, text),
            ),
        ),
        (
            "core_uses_pid",
            Entry::Control(
                || line(coredump::USES_PID.load(Ordering::Relaxed).into()),
                |text| {
                    coredump::USES_PID.store(number(text)? != 0, Ordering::Relaxed);
                    Ok(())
                },
            ),
        ),
        (
            "ctrl-alt-del",
            Entry::Control(
                || format!("{}\n", keyboard::REBOOT.load(Ordering::Relaxed)),
                |text| {
                    keyboard::REBOOT.store(policy_value(text)?, Ordering::Release);
                    Ok(())
                },
            ),
        ),
        (
            "dmesg_restrict",
            Entry::Control(|| limit(&log::RESTRICTED), set_dmesg_restrict),
        ),
        ("domainname", Entry::Name(|uts| &uts.domain)),
        ("epitaph_trial", Entry::Control(trial::left, set_trial)),
        (
            "epitaph_watchdog",
            Entry::Control(trial::watchdog_left, set_watchdog),
        ),
        ("hostname", Entry::Name(|uts| &uts.host)),
        (
            "io_uring_disabled",
            Entry::Control(
                || limit(&uring::DISABLED),
                |text| match text.trim_ascii() {
                    b"0" | b"1" | b"2" => set_limit(&uring::DISABLED, text),
                    _ => Err(abi::Errno::EINVAL),
                },
            ),
        ),
        (
            "io_uring_group",
            Entry::Control(io_uring_group, set_io_uring_group),
        ),
        (
            "kexec_load_disabled",
            // Nobody takes it back, and Linux refuses the 0 that is there too.
            Entry::Control(
                || limit(&kexec::DISABLED),
                |text| set_within(&kexec::DISABLED, 1..=1, text),
            ),
        ),
        ("keys", Entry::Dir(&SYS_KERNEL_KEYS)),
        (
            "kptr_restrict",
            Entry::Control(
                || limit(&KPTR_RESTRICT),
                |text| set_within(&KPTR_RESTRICT, 0..=2, text),
            ),
        ),
        ("modprobe", Entry::Command(Command::Modprobe)),
        (
            "msg_next_id",
            Entry::NextId(NextId::Ipc(ipc::Object::Message)),
        ),
        ("msgmax", Entry::Control(ipc::msgmax, ipc::set_msgmax)),
        ("msgmnb", Entry::Control(ipc::msgmnb, ipc::set_msgmnb)),
        ("msgmni", Entry::Control(ipc::msgmni, ipc::set_msgmni)),
        ("ngroups_max", Entry::File(|| line(65536))),
        ("osrelease", Entry::File(|| text(crate::release()))),
        ("ostype", Entry::File(|| text("Linux"))),
        ("overflowgid", Entry::File(|| line(OVERFLOW_ID.into()))),
        ("overflowuid", Entry::File(|| line(OVERFLOW_ID.into()))),
        ("panic", Entry::Control(panic_timeout, set_panic_timeout)),
        // There is nothing that the kernel goes on after.
        ("panic_on_oops", Entry::Control(|| line(1), ignore)),
        ("ns_last_pid", Entry::NextId(NextId::Pid)),
        (
            "perf_event_max_sample_rate",
            Entry::Control(
                || line(perf::MOST_IN_A_SECOND.load(Ordering::Relaxed).into()),
                |text| set_policy(&perf::MOST_IN_A_SECOND, 1..=i32::MAX as u32, text),
            ),
        ),
        (
            "perf_event_mlock_kb",
            Entry::Control(
                || line(perf::RING_KIB.load(Ordering::Relaxed).into()),
                |text| set_policy(&perf::RING_KIB, 0..=i32::MAX as u32, text),
            ),
        ),
        (
            "perf_event_max_stack",
            Entry::File(|| line(perf::DEEPEST as u64)),
        ),
        (
            "perf_event_paranoid",
            Entry::Control(
                || format!("{}\n", perf::PARANOID.load(Ordering::Relaxed)),
                |text| {
                    perf::PARANOID.store(policy_value(text)?, Ordering::Relaxed);
                    Ok(())
                },
            ),
        ),
        (
            "pid_max",
            Entry::Control(
                || line(PID_MAX as u64),
                |text| match policy_value(text)? {
                    PID_MAX => Ok(()),
                    _ => Err(abi::Errno::EINVAL),
                },
            ),
        ),
        ("poweroff_cmd", Entry::Command(Command::Poweroff)),
        ("printk", Entry::Control(printk, set_printk)),
        (
            "printk_devkmsg",
            Entry::Control(kmsg::shown_writers, kmsg::set_writers),
        ),
        ("pty", Entry::Dir(&SYS_KERNEL_PTY)),
        ("random", Entry::Dir(&SYS_KERNEL_RANDOM)),
        (
            "randomize_va_space",
            Entry::Control(
                || limit(&layout::RANDOMIZE),
                |text| set_limit(&layout::RANDOMIZE, text),
            ),
        ),
        (
            "sched_rr_timeslice_ms",
            Entry::Control(|| limit(&sched::ROUND_MS), set_round),
        ),
        ("sem", Entry::Control(ipc::sem_limits, ipc::set_sem_limits)),
        (
            "sem_next_id",
            Entry::NextId(NextId::Ipc(ipc::Object::Semaphore)),
        ),
        (
            "shm_next_id",
            Entry::NextId(NextId::Ipc(ipc::Object::Segment)),
        ),
        ("shmall", Entry::Control(ipc::shmall, ipc::set_shmall)),
        ("shmmax", Entry::Control(ipc::shmmax, ipc::set_shmmax)),
        ("shmmni", Entry::Control(ipc::shmmni, ipc::set_shmmni)),
        (
            "sysrq",
            Entry::Control(
                || limit(&sysrq::ENABLED),
                |text| set_limit(&sysrq::ENABLED, text),
            ),
        ),
        ("tainted", Entry::File(|| line(0))),
        (
            "threads-max",
            Entry::Control(
                || limit(&MOST_THREADS),
                |text| set_within(&MOST_THREADS, MOST_THREADS_RANGE, text),
            ),
        ),
        (
            "unprivileged_bpf_disabled",
            Entry::Control(
                || line(bpf::unprivileged_disabled().into()),
                set_unprivileged_bpf_disabled,
            ),
        ),
        ("version", Entry::File(|| text(VERSION))),
        ("yama", Entry::Dir(&SYS_KERNEL_YAMA)),
    ],
};

static SYS_KERNEL_YAMA: Table = Table {
    id: 19,
    entries: &[(
        "ptrace_scope",
        Entry::Control(|| line(access::scope() as u64), set_ptrace_scope),
    )],
};

fn set_ptrace_scope(text: &[u8]) -> vfs::Result<()> {
    let scope = core::str::from_utf8(text)
        .ok()
        .and_then(|text| text.trim().parse().ok())
        .ok_or(abi::Errno::EINVAL)?;
    access::set_scope(scope)
}
static SYS_KERNEL_KEYS: Table = Table {
    id: 18,
    entries: &[
        (
            "gc_delay",
            Entry::Control(
                || limit(&keys::ALL.limits.delay),
                |text| set_limit(&keys::ALL.limits.delay, text),
            ),
        ),
        (
            "maxbytes",
            Entry::Control(
                || limit(&keys::ALL.limits.bytes),
                |text| set_limit(&keys::ALL.limits.bytes, text),
            ),
        ),
        (
            "maxkeys",
            Entry::Control(
                || limit(&keys::ALL.limits.keys),
                |text| set_limit(&keys::ALL.limits.keys, text),
            ),
        ),
        (
            "root_maxbytes",
            Entry::Control(
                || limit(&keys::ALL.limits.root_bytes),
                |text| set_limit(&keys::ALL.limits.root_bytes, text),
            ),
        ),
        (
            "root_maxkeys",
            Entry::Control(
                || limit(&keys::ALL.limits.root_keys),
                |text| set_limit(&keys::ALL.limits.root_keys, text),
            ),
        ),
    ],
};

static SYS_KERNEL_PTY: Table = Table {
    id: 14,
    entries: &[
        ("max", Entry::File(|| line(devpts::MAX.into()))),
        ("nr", Entry::File(|| line(devpts::count().into()))),
        ("reserve", Entry::File(|| line(devpts::RESERVE.into()))),
    ],
};

static SYS_KERNEL_RANDOM: Table = Table {
    id: 5,
    entries: &[
        ("boot_id", Entry::File(boot_id)),
        ("entropy_avail", Entry::File(|| line(random::bits().into()))),
        ("poolsize", Entry::File(|| line(NEEDED.into()))),
        (
            "urandom_min_reseed_secs",
            Entry::Control(|| line(60), ignore),
        ),
        ("uuid", Entry::File(uuid)),
        (
            "write_wakeup_threshold",
            Entry::Control(|| line(NEEDED.into()), ignore),
        ),
    ],
};

/// Linux parses an unsigned long before trying to grow the pool. There
/// are no huge pages to allocate, so a valid request leaves it empty.
fn set_huge_pages(text: &[u8]) -> vfs::Result<()> {
    let value = ::cgroup::number::trimmed(text)?;
    let (digits, radix) = match value.as_bytes() {
        [b'0', b'x' | b'X', ..] => (&value[2..], 16),
        [b'0', ..] => (value, 8),
        _ => (value, 10),
    };
    if digits.starts_with('+') {
        return Err(abi::Errno::EINVAL);
    }
    u64::from_str_radix(digits, radix)
        .map(drop)
        .map_err(|_| abi::Errno::EINVAL)
}

static SYS_VM: Table = Table {
    id: 6,
    entries: &[
        (
            "dirty_background_bytes",
            Entry::Control(
                || line(DIRTY_LIMITS.background_bytes()),
                |text| DIRTY_LIMITS.set_background_bytes(positive(text)?),
            ),
        ),
        (
            "dirty_background_ratio",
            Entry::Control(
                || line(DIRTY_LIMITS.background_ratio()),
                |text| DIRTY_LIMITS.set_background_ratio(positive(text)?),
            ),
        ),
        (
            "dirty_bytes",
            Entry::Control(
                || line(DIRTY_LIMITS.bytes()),
                |text| DIRTY_LIMITS.set_bytes(positive(text)?),
            ),
        ),
        (
            "dirty_expire_centisecs",
            Entry::Control(
                || limit(&DIRTY_PERIODS.expire),
                |text| set_period(&DIRTY_PERIODS.expire, text),
            ),
        ),
        (
            "dirty_ratio",
            Entry::Control(
                || line(DIRTY_LIMITS.ratio()),
                |text| DIRTY_LIMITS.set_ratio(positive(text)?),
            ),
        ),
        (
            "dirty_writeback_centisecs",
            Entry::Control(
                || limit(&DIRTY_PERIODS.writeback),
                |text| set_period(&DIRTY_PERIODS.writeback, text),
            ),
        ),
        (
            "dirtytime_expire_seconds",
            Entry::Control(
                || limit(&DIRTY_PERIODS.times),
                |text| set_period(&DIRTY_PERIODS.times, text),
            ),
        ),
        ("drop_caches", Entry::Control(|| line(0), drop_caches)),
        (
            "max_map_count",
            Entry::Control(
                || line(mm::user::MAP_COUNT.load(Ordering::Relaxed) as u64),
                set_map_count,
            ),
        ),
        (
            "memfd_noexec",
            Entry::Control(
                || limit(&MEMFD_NOEXEC),
                |text| set_policy(&MEMFD_NOEXEC, 0..=2, text),
            ),
        ),
        (
            "min_free_kbytes",
            Entry::Control(
                || line((mm::frame::kept() * KIB_OF_PAGE) as u64),
                set_kept_free,
            ),
        ),
        ("mmap_min_addr", Entry::File(|| line(mm::user::MMAP_MIN))),
        (
            "mmap_rnd_bits",
            Entry::Control(
                || limit(&layout::RANDOM_BITS),
                |text| set_within(&layout::RANDOM_BITS, layout::RANDOM_BITS_RANGE, text),
            ),
        ),
        (
            "mmap_rnd_compat_bits",
            Entry::Private(
                || Ok(limit(&COMPAT_BITS)),
                |text| set_policy(&COMPAT_BITS, COMPAT_MIN..=16, text),
            ),
        ),
        ("nr_hugepages", Entry::Control(|| line(0), set_huge_pages)),
        (
            "page-cluster",
            Entry::Control(
                || limit(&mm::swap::CLUSTER),
                |text| set_within(&mm::swap::CLUSTER, 0..=31, text),
            ),
        ),
        (
            "oom_kill_allocating_task",
            Entry::Control(
                || limit(&cgroup::memory::END_CALLER),
                |text| set_policy(&cgroup::memory::END_CALLER, 0..=i32::MAX as u32, text),
            ),
        ),
        (
            "overcommit_memory",
            Entry::Control(
                || line(promise::ALWAYS.load(Ordering::Relaxed).into()),
                set_overcommit,
            ),
        ),
        (
            "panic_on_oom",
            Entry::Control(
                || limit(&cgroup::memory::PANIC),
                |text| set_within(&cgroup::memory::PANIC, 0..=2, text),
            ),
        ),
        (
            "swappiness",
            Entry::Control(
                || limit(&mm::swap::SWAPPINESS),
                |text| set_policy(&mm::swap::SWAPPINESS, 0..=Swappiness::MOST, text),
            ),
        ),
        (
            "vfs_cache_pressure",
            Entry::Control(
                || limit(&caches::PRESSURE),
                |text| set_policy(&caches::PRESSURE, 0..=i32::MAX as u32, text),
            ),
        ),
        (
            "watermark_scale_factor",
            Entry::Control(
                || line(mm::frame::ahead().into()),
                |text| match policy_value(text)? {
                    part @ 1..=3000 => {
                        mm::frame::set_ahead(part as u32);
                        Ok(())
                    }
                    _ => Err(abi::Errno::EINVAL),
                },
            ),
        ),
    ],
};

/// The inode number of `/proc/swaps`, whose changes `poll` tells.
pub(super) fn is_swaps(ino: u64) -> bool {
    let at = ROOT.entries.iter().position(|(name, _)| *name == "swaps");
    at.is_some_and(|at| ino == (ROOT.id << 8) | (at as u64 + 1))
}

/// `/proc/swaps`: each swap area, with its size and use in KiB.
fn swaps(out: &mut Lines) {
    let root = super::pid::caller_root();
    out.push("Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n");
    mm::swap::for_each_area_in_place(|area| {
        let (size, used) = area.size();
        let (size, used) = (size * 4, used * 4);
        let pad = |kib: u64| if kib < 10_000_000 { "\t" } else { "" };
        let kind = if area.is_file { "file\t" } else { "partition" };
        let start = out.len();
        out.push_name(&super::pid::path_name(&area.path, &root), FIELD);
        let named = out.len() - start;
        let _ = writeln!(
            out,
            "{:>width$}{kind}\t{size}\t{}{used}\t{}{}",
            " ",
            pad(size),
            pad(used),
            area.priority,
            width = 40usize.saturating_sub(named).max(1),
        );
    });
}

/// Nobody counts what all programs together asked for, which the third way
/// of Linux is about.
fn set_overcommit(text: &[u8]) -> vfs::Result<()> {
    let always = match number(text)? {
        0 => false,
        1 => true,
        2 => return Err(abi::Errno::EOPNOTSUPP),
        _ => return Err(abi::Errno::EINVAL),
    };
    promise::ALWAYS.store(always, Ordering::Relaxed);
    Ok(())
}

/// `/proc/sys/kernel/panic`: how many seconds after a panic the machine
/// resets.
fn panic_timeout() -> String {
    format!("{}\n", fatal::RESET_AFTER.load(Ordering::Relaxed))
}

fn set_panic_timeout(text: &[u8]) -> vfs::Result<()> {
    let seconds = core::str::from_utf8(text).ok();
    let seconds = seconds.and_then(|seconds| seconds.trim().parse().ok());
    fatal::RESET_AFTER.store(seconds.ok_or(abi::Errno::EINVAL)?, Ordering::Relaxed);
    Ok(())
}

fn set_trial(text: &[u8]) -> vfs::Result<()> {
    process::require(Capability::SysAdmin)?;
    trial::set(number(text)?);
    Ok(())
}

fn set_watchdog(text: &[u8]) -> vfs::Result<()> {
    process::require(Capability::SysAdmin)?;
    trial::set_watchdog(number(text)?);
    Ok(())
}

/// Takes a write to a file whose value stays as it is, as Linux does for
/// the settings its random number generator has outgrown.
fn ignore(_text: &[u8]) -> vfs::Result<()> {
    Ok(())
}

const KIB_OF_PAGE: usize = mm::PAGE_SIZE / 1024;

/// `/proc/sys/vm/min_free_kbytes`: with less free memory the machine is short of
/// it.
fn set_kept_free(text: &[u8]) -> vfs::Result<()> {
    let kib = usize::try_from(policy_value(text)?).map_err(|_| abi::Errno::EINVAL)?;
    match mm::frame::keep_free(kib / KIB_OF_PAGE) {
        true => Ok(()),
        false => Err(abi::Errno::EINVAL),
    }
}

/// Zero or less stands for the usual time.
fn set_round(text: &[u8]) -> vfs::Result<()> {
    let time = match policy_value(text)? {
        ..=0 => sched::USUAL_ROUND_MS,
        time => time as u32,
    };
    sched::ROUND_MS.store(time, Ordering::Relaxed);
    Ok(())
}

/// `/proc/sys/vm/drop_caches`: 1, 2 or 3 drops the cached pages no one
/// uses. Inodes go with their pages, so every value does the same.
fn drop_caches(text: &[u8]) -> vfs::Result<()> {
    let text = core::str::from_utf8(text).map_err(|_| abi::Errno::EINVAL)?;
    match text.trim().parse::<u32>() {
        Ok(1..=3) => {
            fs::drop_caches();
            Ok(())
        }
        _ => Err(abi::Errno::EINVAL),
    }
}

/// Programs named in /proc/sys/kernel. The kernel has neither modules nor
/// a request for an orderly shutdown, so it never runs either one.
#[derive(Clone, Copy)]
pub(super) enum Command {
    Modprobe,
    Poweroff,
}

static COMMANDS: IrqSpinLock<[Option<Vec<u8>>; 2]> = IrqSpinLock::new([None, None]);

impl Command {
    fn default_path(self) -> &'static [u8] {
        match self {
            Self::Modprobe => b"/sbin/modprobe",
            Self::Poweroff => b"/sbin/poweroff",
        }
    }

    pub(super) fn line(self) -> Vec<u8> {
        let mut line = COMMANDS.lock()[self as usize]
            .clone()
            .unwrap_or_else(|| self.default_path().to_vec());
        line.push(b'\n');
        line
    }

    /// Continue at the file position, dropping the old tail. Both
    /// KMOD_PATH_LEN and POWEROFF_CMD_PATH_LEN include the final NUL.
    pub(super) fn write(self, offset: u64, buf: &[u8]) {
        const MAX: usize = 256 - 1;
        let mut commands = COMMANDS.lock();
        let path = commands[self as usize].get_or_insert_with(|| self.default_path().to_vec());
        if buf.is_empty() || offset > path.len() as u64 {
            return;
        }
        path.truncate(offset as usize);
        let room = MAX - path.len();
        let bytes = &buf[..buf.len().min(room)];
        let end = bytes.iter().position(|b| matches!(b, 0 | b'\n'));
        path.extend_from_slice(&bytes[..end.unwrap_or(bytes.len())]);
    }
}

fn set_dmesg_restrict(text: &[u8]) -> vfs::Result<()> {
    process::require(Capability::SysAdmin)?;
    set_within(&log::RESTRICTED, 0..=1, text)
}

fn set_unprivileged_bpf_disabled(text: &[u8]) -> vfs::Result<()> {
    process::require(Capability::SysAdmin)?;
    bpf::set_unprivileged_disabled(number(text)?)
}

/// `/proc/sys/kernel/printk`.
fn printk() -> String {
    let levels = LEVELS.all().map(|level| level.load(Ordering::Relaxed));
    let [console, message, least, first] = levels;
    format!("{console}\t{message}\t{least}\t{first}\n")
}

/// Sets as many of the levels as `text` has numbers.
fn set_printk(text: &[u8]) -> vfs::Result<()> {
    let text = core::str::from_utf8(text).map_err(|_| abi::Errno::EINVAL)?;
    let numbers: Vec<u32> = text
        .split_whitespace()
        .map(|number| number.parse().map_err(|_| abi::Errno::EINVAL))
        .collect::<vfs::Result<_>>()?;
    for (level, number) in LEVELS.all().into_iter().zip(numbers) {
        level.store(number, Ordering::Relaxed);
    }
    Ok(())
}

/// `/proc/sys/vm/max_map_count`: how many mappings a process may have.
fn set_map_count(text: &[u8]) -> vfs::Result<()> {
    let count = core::str::from_utf8(text)
        .ok()
        .and_then(|text| text.trim().parse::<i32>().ok())
        .and_then(|count| usize::try_from(count).ok())
        .ok_or(abi::Errno::EINVAL)?;
    mm::user::MAP_COUNT.store(count, Ordering::Relaxed);
    Ok(())
}

fn signed(value: &AtomicI32) -> String {
    format!("{}\n", value.load(Ordering::Relaxed))
}

fn set_signed(value: &AtomicI32, text: &[u8]) -> vfs::Result<()> {
    let number = core::str::from_utf8(text.trim_ascii())
        .ok()
        .and_then(|s| s.parse().ok())
        .ok_or(abi::Errno::EINVAL)?;
    value.store(number, Ordering::Relaxed);
    Ok(())
}

fn limit(limit: &AtomicU32) -> String {
    line(limit.load(Ordering::Relaxed).into())
}

/// Sets `limit` to the number in `text`.
fn set_limit(limit: &AtomicU32, text: &[u8]) -> vfs::Result<()> {
    set_within(limit, 0..=i32::MAX as u32, text)
}

/// Sets one of [`DIRTY_PERIODS`] to the number in `text`.
fn set_period(period: &AtomicU32, text: &[u8]) -> vfs::Result<()> {
    set_limit(period, text)?;
    caches::periods_changed();
    Ok(())
}

/// Sets `limit` to the number in `text`, which has to be in `range`.
fn set_within(limit: &AtomicU32, range: RangeInclusive<u32>, text: &[u8]) -> vfs::Result<()> {
    let number = number(text)?;
    if !range.contains(&number) {
        return Err(abi::Errno::EINVAL);
    }
    limit.store(number, Ordering::Relaxed);
    Ok(())
}

/// The number in `text`, which Linux keeps in an `int` that is not negative.
pub(super) fn number(text: &[u8]) -> vfs::Result<u32> {
    let number = core::str::from_utf8(text).ok().map(str::trim);
    let number = number.and_then(|number| number.parse::<u32>().ok());
    let number = number.filter(|&number| number <= i32::MAX as u32);
    number.ok_or(abi::Errno::EINVAL)
}

/// The number in `text`, in any of the bases that C has, which Linux keeps in
/// an unsigned `long`.
fn positive(text: &[u8]) -> vfs::Result<u64> {
    let number = ::cgroup::number::integer(::cgroup::number::trimmed(text)?)?;
    u64::try_from(number).map_err(|_| abi::Errno::EINVAL)
}

/// The group that may make rings where others may not, -1 for none.
fn io_uring_group() -> String {
    format!("{}\n", uring::GROUP.load(Ordering::Relaxed) as i32)
}

fn set_io_uring_group(text: &[u8]) -> vfs::Result<()> {
    match text.trim_ascii() {
        b"-1" => uring::GROUP.store(u32::MAX, Ordering::Relaxed),
        _ => set_limit(&uring::GROUP, text)?,
    }
    Ok(())
}

fn line(value: u64) -> String {
    format!("{value}\n")
}

fn text(value: &str) -> String {
    format!("{value}\n")
}

/// The time of a change to a file, which every procfs inode reports as its
/// times.
pub(super) fn now() -> Timespec {
    super::timespec(time::timestamp().as_nanos() as u64)
}

fn uptime_seconds() -> (u64, u32) {
    let uptime = Clock::Boottime.now();
    (uptime.as_secs(), uptime.subsec_millis() / 10)
}

fn vmstat(out: &mut Lines) {
    let faults = process::faults();
    let [input, output] = block::paging();
    let dirty = caches::dirty_thresholds();
    let known = caches::Known::now();
    let shared = memory::in_use(Kind::Shared);
    let buffers: usize = block::devices().iter().map(|disk| disk.cache.len()).sum();
    for (name, value) in [
        (
            "nr_free_pages",
            mm::stats().free_bytes / mm::PAGE_SIZE as u64,
        ),
        ("nr_anon_pages", memory::in_use(Kind::Private)),
        (
            "nr_file_pages",
            memory::in_use(Kind::File) + shared + buffers as u64,
        ),
        ("nr_shmem", shared),
        ("nr_dirty", caches::dirty_pages() as u64),
        ("nr_writeback", caches::writeback_pages() as u64),
        ("nr_dirty_threshold", dirty.most as u64),
        ("nr_dirty_background_threshold", dirty.background as u64),
        ("nr_slab_reclaimable", known.reclaimable()),
        ("nr_slab_unreclaimable", known.slabs_that_stay()),
        (
            "nr_kernel_stack",
            tally::pages(Use::Stacks) * (mm::PAGE_SIZE as u64 / 1024),
        ),
        ("nr_page_table_pages", tally::pages(Use::Tables)),
        ("pgpgin", input),
        ("pgpgout", output),
        ("pswpin", mm::swap::stats().pages_in),
        ("pswpout", mm::swap::stats().pages_out),
        ("pgfault", faults.minor + faults.major),
        ("pgmajfault", faults.major),
        ("oom_kill", cgroup::with_tree(|tree| tree.oom_kills())),
    ] {
        let _ = writeln!(out, "{name} {value}");
    }
    let [private, files] = memory::reclaimed();
    let both = private.and(&files);
    for (name, value) in both.named().into_iter().chain([
        ("pgsteal_anon", private.taken()),
        ("pgsteal_file", files.taken()),
        ("pgscan_anon", private.scanned()),
        ("pgscan_file", files.scanned()),
        ("pgrefill", both.aged),
    ]) {
        let _ = writeln!(out, "{name} {value}");
    }
}

/// How many pages programs asked for. Whoever may write to a private mapping
/// can need a copy of each of its pages. Those that are shared count once,
/// however often they are mapped.
fn committed(shared: u64) -> u64 {
    shared.saturating_add_signed(promise::asked().max(0))
}

fn meminfo(out: &mut Lines) {
    let stats = mm::stats();
    let swap = mm::swap::stats();
    let kib = |bytes: u64| bytes / 1024;
    let pages = |pages: u64| pages * (mm::PAGE_SIZE as u64 / 1024);
    let shared = memory::in_use(Kind::Shared);
    let buffers: usize = block::devices().iter().map(|disk| disk.cache.len()).sum();
    let known = caches::Known::now();
    let (reclaimable, stays) = (known.reclaimable(), known.slabs_that_stay());
    // The fixed block of each online CPU occupies whole pages of the heap.
    // Its interrupt stack has its own allocation under KernelStack.
    let per_cpu = size_of::<percpu::PerCpu>().div_ceil(mm::PAGE_SIZE);
    for (name, value) in [
        ("MemTotal", kib(stats.total_bytes)),
        ("MemFree", kib(stats.free_bytes)),
        ("MemAvailable", pages(memory::available())),
        ("Buffers", pages(buffers as u64)),
        ("Cached", pages(memory::in_use(Kind::File) + shared)),
        ("SwapCached", pages(swap.cached)),
        ("SwapTotal", pages(swap.total)),
        ("SwapFree", pages(swap.free)),
        ("Zswap", 0),
        ("Zswapped", 0),
        ("Dirty", pages(caches::dirty_pages() as u64)),
        ("Writeback", pages(caches::writeback_pages() as u64)),
        ("AnonPages", pages(memory::in_use(Kind::Private))),
        ("Shmem", pages(shared)),
        ("KReclaimable", pages(reclaimable)),
        ("Slab", pages(stays + reclaimable)),
        ("SReclaimable", pages(reclaimable)),
        ("SUnreclaim", pages(stays)),
        ("KernelStack", pages(tally::pages(Use::Stacks))),
        ("PageTables", pages(tally::pages(Use::Tables))),
        ("SecPageTables", 0),
        ("NFS_Unstable", 0),
        ("Bounce", 0),
        ("WritebackTmp", 0),
        ("CommitLimit", kib(stats.total_bytes) + pages(swap.total)),
        ("Committed_AS", pages(committed(shared))),
        (
            "VmallocTotal",
            kib(mm::SCATTERED_END - mm::KERNEL_DYNAMIC_START),
        ),
        ("VmallocUsed", pages(known.buffers_that_stay())),
        ("VmallocChunk", 0),
        ("Percpu", pages((per_cpu * percpu::all().count()) as u64)),
        // There is no reserved contiguous memory area.
        ("CmaTotal", 0),
        ("CmaFree", 0),
        ("HardwareCorrupted", 0),
        ("AnonHugePages", 0),
        ("ShmemHugePages", 0),
        ("ShmemPmdMapped", 0),
        ("FileHugePages", 0),
        ("FilePmdMapped", 0),
        ("HugePages_Total", 0),
        ("HugePages_Free", 0),
        ("HugePages_Rsvd", 0),
        ("HugePages_Surp", 0),
        ("Hugetlb", 0),
        ("Hugepagesize", 2048),
    ] {
        let unit = if name.starts_with("HugePages_") {
            ""
        } else {
            " kB"
        };
        let _ = writeln!(out, "{:<16}{value:>8}{unit}", format!("{name}:"));
    }
}

/// Linux's version 17 of the scheduler's counts: for each CPU that is up,
/// the nanoseconds it ran tasks, the nanoseconds tasks waited in its queue
/// before they ran, and how many times one did. The five counts before
/// them, which Linux keeps only while `kernel.sched_schedstats` is set,
/// are zero as they are there by default. There are no scheduling domains
/// to list.
fn schedstat(out: &mut Lines) {
    let _ = write!(out, "version 17\ntimestamp {}\n", time::jiffies());
    for cpu in percpu::all() {
        let times = sched::queue_times(cpu);
        let _ = writeln!(
            out,
            "cpu{} 0 0 0 0 0 0 {} {} {}",
            cpu.id, times.ran, times.waited, times.runs
        );
    }
}

/// Ticks in user mode, of nice tasks, in the kernel, idle, waiting for a
/// disk, of interrupts and of their deferred work, and what the host of a
/// virtual machine took, then the two of machines that run on this one, which
/// are zero.
fn cpu_line(ticks: [u64; 8]) -> String {
    let [user, nice, system, idle, iowait, irq, softirq, steal] = ticks;
    format!("{user} {nice} {system} {idle} {iowait} {irq} {softirq} {steal} 0 0")
}

/// CPU time in the clock ticks of `/proc/stat`, 100 a second.
fn stat(out: &mut Lines) {
    let boot = (time::realtime().as_secs()).saturating_sub(Clock::Boottime.now().as_secs());
    let processes = process::forks();
    let online = percpu::online();
    let times: alloc::vec::Vec<_> = online
        .iter()
        .filter_map(percpu::get)
        .map(|cpu| {
            let times = sched::cpu_times(cpu);
            (
                cpu.id,
                [
                    times.user,
                    0,
                    times.system,
                    times.idle,
                    times.iowait,
                    times.irq,
                    times.softirq,
                    sched::stolen(cpu),
                ]
                .map(user_hz_ticks),
            )
        })
        .collect();
    let all = array::from_fn(|kind| times.iter().map(|(_, ticks)| ticks[kind]).sum());
    let _ = writeln!(out, "cpu  {}", cpu_line(all));
    for (id, ticks) in times {
        let _ = writeln!(out, "cpu{id} {}", cpu_line(ticks));
    }
    crate::irq::count::stat(out, false);
    let switches: u64 = online
        .iter()
        .filter_map(percpu::get)
        .map(sched::context_switches)
        .sum();
    let tasks = sched::load::tasks();
    let _ = write!(
        out,
        "ctxt {switches}\n\
         btime {boot}\n\
         processes {processes}\n\
         procs_running {}\n\
         procs_blocked {}\n",
        tasks.runnable, tasks.waiting_for_io
    );
    crate::irq::count::stat(out, true);
}

fn uptime() -> String {
    let (seconds, hundredths) = uptime_seconds();
    let idle: u64 = percpu::online()
        .iter()
        .filter_map(percpu::get)
        .map(|cpu| sched::cpu_times(cpu).idle)
        .sum();
    let ticks = user_hz_ticks(idle);
    format!(
        "{seconds}.{hundredths:02} {}.{:02}\n",
        ticks / 100,
        ticks % 100
    )
}

/// The load averages, then the tasks that run or wait to run out of all
/// threads, kernel threads included, and the last process id given out.
fn loadavg() -> String {
    let runnable = sched::load::tasks().runnable;
    let threads = sched::load::threads();
    let last = process::current()
        .process()
        .pid_ns()
        .last()
        .unwrap_or_else(process::pid::last);
    let loads = sched::load::averages();
    format!("{loads} {runnable}/{threads} {last}\n")
}

fn version() -> String {
    format!("Linux version {} (epitaph) {VERSION}\n", crate::release())
}

fn cmdline() -> String {
    format!("{}\n", String::from_utf8_lossy(crate::cmdline::get()))
}

fn filesystems() -> String {
    let names = crate::fs::TYPES.iter();
    let mut out: String = names.map(|name| format!("nodev\t{name}\n")).collect();
    out.push_str("\tcairn\n\text4\n\tvfat\n\tfuseblk\n");
    out
}

/// Device majors with names for the drivers that have them.
fn devices() -> String {
    let serial = crate::terminal::console::names().map(|names| {
        let name = names.terminal;
        let name = name.trim_end_matches(|c: char| c.is_ascii_digit());
        (names.number.0, name)
    });
    let mut character = vec![
        (1, "mem"),
        (4, "/dev/vc/0"),
        (4, "tty"),
        (5, "/dev/tty"),
        (5, "/dev/console"),
        (5, "/dev/ptmx"),
        (7, "vcs"),
        (10, "misc"),
        (13, "input"),
        (crate::terminal::pty::MAJOR, "pts"),
        (crate::dev::USB_MAJOR, "usb_device"),
        (crate::dev::rtc::DEV.major, "rtc"),
    ];
    character.extend(serial);
    if crate::terminal::hvc::get().is_some() {
        character.push((crate::terminal::hvc::DEV.major, "hvc"));
    }
    // Order by major and, within one major, by minor range (matching Linux's
    // chrdev_show); the serial port's minor (64) follows lower minors on major 4.
    character.sort_by_key(|&(major, _)| major);
    let mut out = String::from("Character devices:\n");
    for (major, name) in character {
        let _ = writeln!(out, "{major:3} {name}");
    }
    out.push_str("\nBlock devices:\n");
    let _ = writeln!(out, "{:3} loop", block::loop_device::MAJOR);
    for major in block::SCSI_MAJORS {
        let _ = writeln!(out, "{major:3} sd");
    }
    let _ = writeln!(out, "{:3} zram", block::zram::MAJOR);
    let _ = writeln!(out, "{:3} device-mapper", block::mapper::MAJOR);
    let _ = writeln!(out, "{:3} virtblk", block::VIRTIO_MAJOR);
    let _ = writeln!(out, "{:3} blkext", block::EXTENDED_MAJOR);
    out
}

/// Minor numbers served by the miscellaneous character driver.
fn misc() -> String {
    let mut out = String::new();
    for node in crate::dev::nodes() {
        if node.class == "misc" {
            let _ = writeln!(out, "{:3} {}", node.dev.minor, node.device());
        }
    }
    out
}

/// Every block device and its size in KiB.
fn partitions(out: &mut Lines) {
    out.push("major minor  #blocks  name\n\n");
    for device in block::devices() {
        if device.sectors() == 0 {
            continue;
        }
        let _ = writeln!(
            out,
            "{:4}  {:7} {:10} {}",
            device.dev.major,
            device.dev.minor,
            device.bytes() / 1024,
            device.name,
        );
    }
}

/// Every block device's requests, in Linux's 17 columns after the name.
fn diskstats(out: &mut Lines) {
    for device in block::devices() {
        let _ = write!(
            out,
            "{:4} {:7} {} {}",
            device.dev.major,
            device.dev.minor,
            device.name,
            device.stats().line()
        );
    }
}

/// A random UUID in its text form, as `uuid` gives a new one per read.
fn uuid() -> String {
    let mut bytes = [0u8; 16];
    random::fill(&mut bytes);
    format_uuid(bytes)
}

/// The boot's UUID, the same on every read.
fn boot_id() -> String {
    format_uuid(random::boot_id())
}

fn format_uuid(mut bytes: [u8; 16]) -> String {
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let mut out = String::new();
    for (index, byte) in bytes.iter().enumerate() {
        if matches!(index, 4 | 6 | 8 | 10) {
            out.push('-');
        }
        let _ = write!(out, "{byte:02x}");
    }
    out.push('\n');
    out
}
