//! The numbers of `/proc/sys/net` that are about a network namespace and not
//! one of its interfaces.

use core::{
    sync::atomic::{AtomicI32, AtomicU64, Ordering},
    time::Duration,
};

use net::icmp::Rates;

pub struct Settings {
    /// The most memory that the options of a socket take.
    pub optmem_max: AtomicI32,
    pub igmp_max_memberships: AtomicI32,
    pub igmp_max_msf: AtomicI32,
    pub mld_max_msf: AtomicI32,
    /// `icmp_ratelimit` and `icmp_ratemask`, `icmp.ratelimit` of IPv6, and
    /// `icmp_msgs_per_sec` and `icmp_msgs_burst`.
    pub icmp_rate: AtomicI32,
    pub icmp_mask: AtomicI32,
    pub icmp6_rate: AtomicI32,
    pub icmp_per_second: AtomicI32,
    pub icmp_burst: AtomicI32,
    /// `icmp_echo_ignore_all` and `icmp_echo_ignore_broadcasts`.
    pub ignore_echo: AtomicI32,
    pub ignore_broadcast_echo: AtomicI32,
    /// `icmp.echo_ignore_all`, `icmp.echo_ignore_multicast` and
    /// `icmp.echo_ignore_anycast` of IPv6.
    pub ignore_echo6: AtomicI32,
    pub ignore_multicast_echo6: AtomicI32,
    pub ignore_anycast_echo6: AtomicI32,
    /// `fib_multipath_hash_policy`: 1 to choose among the hops of a route by
    /// the ports too.
    pub hash_policy: AtomicI32,
    pub hash_policy6: AtomicI32,
    /// `ip_default_ttl`.
    pub ttl: AtomicI32,
    /// `tcp_abort_on_overflow`: not 0 to reset a connection that finds the
    /// accept queue full, instead of having it try again.
    pub tcp_abort_on_overflow: AtomicI32,
    /// `tcp_keepalive_time` and `tcp_keepalive_intvl` in seconds, and
    /// `tcp_keepalive_probes`, for sockets that do not set their own.
    pub tcp_keepalive_time: AtomicI32,
    pub tcp_keepalive_intvl: AtomicI32,
    pub tcp_keepalive_probes: AtomicI32,
    /// `tcp_migrate_req`: 1 to migrate queued and half-open connections of a
    /// closed or shut down `SO_REUSEPORT` listener to another in its group.
    pub tcp_migrate_req: AtomicI32,
    /// `tcp_orphan_retries`: how often a connection that no program has any more
    /// tries again without an answer, 0 for as often as the stack finds right.
    pub tcp_orphan_retries: AtomicI32,
    /// `tcp_max_tw_buckets`: how many closed connections may wait for late
    /// segments.
    pub tcp_max_tw_buckets: AtomicI32,
    /// `tcp_tw_reuse`: whether `connect` may have the addresses of one, 2 for
    /// only those of this machine, and `tcp_tw_reuse_delay`: after how many
    /// milliseconds.
    pub tcp_tw_reuse: AtomicI32,
    pub tcp_tw_reuse_delay: AtomicI32,
    /// `tcp_rfc1337`: not 0 if a reset does not end the wait.
    pub tcp_rfc1337: AtomicI32,
    /// `ping_group_range`, the first group in the low half; none by default.
    pub ping_groups: AtomicU64,
}

impl Default for Settings {
    fn default() -> Settings {
        let rates = Rates::default();
        Settings {
            optmem_max: AtomicI32::new(128 << 10),
            igmp_max_memberships: AtomicI32::new(20),
            igmp_max_msf: AtomicI32::new(10),
            mld_max_msf: AtomicI32::new(64),
            icmp_rate: AtomicI32::new(rates.v4),
            icmp_mask: AtomicI32::new(rates.v4_mask),
            icmp6_rate: AtomicI32::new(rates.v6),
            icmp_per_second: AtomicI32::new(rates.per_second),
            icmp_burst: AtomicI32::new(rates.burst),
            ignore_echo: AtomicI32::new(0),
            ignore_broadcast_echo: AtomicI32::new(1),
            ignore_echo6: AtomicI32::new(0),
            ignore_multicast_echo6: AtomicI32::new(0),
            ignore_anycast_echo6: AtomicI32::new(0),
            hash_policy: AtomicI32::new(0),
            hash_policy6: AtomicI32::new(0),
            ttl: AtomicI32::new(super::DEFAULT_TTL.into()),
            tcp_abort_on_overflow: AtomicI32::new(0),
            tcp_keepalive_time: AtomicI32::new(7200),
            tcp_keepalive_intvl: AtomicI32::new(75),
            tcp_keepalive_probes: AtomicI32::new(9),
            tcp_migrate_req: AtomicI32::new(0),
            tcp_orphan_retries: AtomicI32::new(0),
            tcp_max_tw_buckets: AtomicI32::new(super::tcp::default_limit()),
            tcp_tw_reuse: AtomicI32::new(2),
            tcp_tw_reuse_delay: AtomicI32::new(1000),
            tcp_rfc1337: AtomicI32::new(0),
            ping_groups: AtomicU64::new(1),
        }
    }
}

impl Settings {
    pub fn rates(&self) -> Rates {
        let load = |value: &AtomicI32| value.load(Ordering::Relaxed);
        Rates {
            v4: load(&self.icmp_rate),
            v6: load(&self.icmp6_rate),
            v4_mask: load(&self.icmp_mask),
            per_second: load(&self.icmp_per_second),
            burst: load(&self.icmp_burst),
        }
    }

    pub fn hashes_ports(&self, v6: bool) -> bool {
        let policy = if v6 {
            &self.hash_policy6
        } else {
            &self.hash_policy
        };
        policy.load(Ordering::Relaxed) == 1
    }

    /// The hop limit of a packet whose socket sets none.
    pub fn default_ttl(&self) -> u8 {
        self.ttl.load(Ordering::Relaxed) as u8
    }

    /// Whether `net.ipv4.tcp_migrate_req` is enabled for this namespace.
    pub fn migrate_req(&self) -> bool {
        self.tcp_migrate_req.load(Ordering::Relaxed) != 0
    }

    /// The groups whose members may open a ping socket, the first and the
    /// last.
    pub fn ping_range(&self) -> (u32, u32) {
        let both = self.ping_groups.load(Ordering::Relaxed);
        (both as u32, (both >> 32) as u32)
    }

    pub fn set_ping_range(&self, first: u32, last: u32) {
        let both = u64::from(first) | u64::from(last) << 32;
        self.ping_groups.store(both, Ordering::Relaxed);
    }
}

/// A rate in milliseconds between two messages.
pub fn spacing(rate: i32) -> Duration {
    Duration::from_millis(rate.max(0) as u64)
}
