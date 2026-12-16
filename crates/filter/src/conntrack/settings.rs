//! `/proc/sys/net/netfilter`: how many connections there may be and how long
//! each is remembered.

use core::{
    sync::atomic::{AtomicU32, Ordering::Relaxed},
    time::Duration,
};

use net::wire::protocol;

use super::{
    tcp::{self, Wait},
    tuple,
};

/// One number that a file of `/proc/sys/net/netfilter` holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
pub enum Setting {
    Max,
    Accounting,
    Checksum,
    Events,
    Timestamp,
    LogInvalid,
    Generic,
    Icmp,
    Icmpv6,
    Udp,
    UdpStream,
    TcpSynSent,
    TcpSynReceived,
    TcpEstablished,
    TcpFinWait,
    TcpCloseWait,
    TcpLastAck,
    TcpTimeWait,
    TcpClose,
    TcpMaxRetransmissions,
    TcpUnacknowledged,
    TcpLoose,
    TcpLiberal,
    TcpIgnoreInvalidReset,
    TcpRetransmissions,
    Gre,
    GreStream,
}

impl Setting {
    pub const COUNT: usize = 27;

    /// The files after `nf_conntrack_`, what each holds and its first value.
    pub const ALL: [(&'static str, Setting, u32); 27] = [
        ("acct", Setting::Accounting, 0),
        ("checksum", Setting::Checksum, 1),
        ("events", Setting::Events, 2),
        ("generic_timeout", Setting::Generic, 600),
        ("gre_timeout", Setting::Gre, 30),
        ("gre_timeout_stream", Setting::GreStream, 180),
        ("icmp_timeout", Setting::Icmp, 30),
        ("icmpv6_timeout", Setting::Icmpv6, 30),
        ("log_invalid", Setting::LogInvalid, 0),
        ("max", Setting::Max, 65536),
        ("tcp_be_liberal", Setting::TcpLiberal, 0),
        ("tcp_ignore_invalid_rst", Setting::TcpIgnoreInvalidReset, 0),
        ("tcp_loose", Setting::TcpLoose, 1),
        ("tcp_max_retrans", Setting::TcpRetransmissions, 3),
        ("tcp_timeout_close", Setting::TcpClose, 10),
        ("tcp_timeout_close_wait", Setting::TcpCloseWait, 60),
        ("tcp_timeout_established", Setting::TcpEstablished, 432_000),
        ("tcp_timeout_fin_wait", Setting::TcpFinWait, 120),
        ("tcp_timeout_last_ack", Setting::TcpLastAck, 30),
        (
            "tcp_timeout_max_retrans",
            Setting::TcpMaxRetransmissions,
            300,
        ),
        ("tcp_timeout_syn_recv", Setting::TcpSynReceived, 60),
        ("tcp_timeout_syn_sent", Setting::TcpSynSent, 120),
        ("tcp_timeout_time_wait", Setting::TcpTimeWait, 120),
        (
            "tcp_timeout_unacknowledged",
            Setting::TcpUnacknowledged,
            300,
        ),
        ("timestamp", Setting::Timestamp, 0),
        ("udp_timeout", Setting::Udp, 30),
        ("udp_timeout_stream", Setting::UdpStream, 120),
    ];

    /// The largest value its file takes.
    pub fn most(self) -> u32 {
        match self {
            Setting::Accounting
            | Setting::Checksum
            | Setting::Timestamp
            | Setting::TcpLoose
            | Setting::TcpLiberal
            | Setting::TcpIgnoreInvalidReset => 1,
            Setting::Events => 2,
            Setting::LogInvalid | Setting::TcpRetransmissions => 255,
            _ => i32::MAX as u32,
        }
    }
}

pub struct Settings([AtomicU32; Setting::COUNT]);

impl Default for Settings {
    fn default() -> Settings {
        let settings = Settings([const { AtomicU32::new(0) }; Setting::COUNT]);
        for (_, setting, value) in Setting::ALL {
            settings.set(setting, value);
        }
        settings
    }
}

impl Settings {
    #[inline]
    pub fn get(&self, setting: Setting) -> u32 {
        self.0[setting as usize].load(Relaxed)
    }

    pub fn set(&self, setting: Setting, value: u32) {
        self.0[setting as usize].store(value, Relaxed);
    }

    pub fn is_on(&self, setting: Setting) -> bool {
        self.get(setting) != 0
    }

    pub fn timeout(&self, setting: Setting) -> Duration {
        Duration::from_secs(self.get(setting).into())
    }

    /// How long a connection that is no TCP one is remembered; `stream` when
    /// both ends keep talking.
    pub fn idle(&self, protocol: u8, stream: bool) -> Duration {
        self.timeout(match (protocol, stream) {
            (protocol::UDP | tuple::UDP_LITE, false) => Setting::Udp,
            (protocol::UDP | tuple::UDP_LITE, true) => Setting::UdpStream,
            (tuple::GRE, false) => Setting::Gre,
            (tuple::GRE, true) => Setting::GreStream,
            (protocol::ICMP, _) => Setting::Icmp,
            (protocol::ICMPV6, _) => Setting::Icmpv6,
            _ => Setting::Generic,
        })
    }

    /// How long a connection of TCP is remembered that is in a state and may
    /// be silent as `wait` says.
    pub fn of_tcp(&self, state: tcp::State, wait: Wait) -> Duration {
        let usual = self.of_state(state);
        match wait {
            Wait::Usual => usual,
            Wait::Retransmitted => usual.min(self.timeout(Setting::TcpMaxRetransmissions)),
            Wait::Unacknowledged => usual.min(self.timeout(Setting::TcpUnacknowledged)),
            Wait::Reset => self.timeout(Setting::TcpClose),
        }
    }

    pub fn of_state(&self, state: tcp::State) -> Duration {
        self.timeout(match state {
            tcp::State::None | tcp::State::SynSent | tcp::State::SynSentBoth => Setting::TcpSynSent,
            tcp::State::SynReceived => Setting::TcpSynReceived,
            tcp::State::Established => Setting::TcpEstablished,
            tcp::State::FinWait => Setting::TcpFinWait,
            tcp::State::CloseWait => Setting::TcpCloseWait,
            tcp::State::LastAck => Setting::TcpLastAck,
            tcp::State::TimeWait => Setting::TcpTimeWait,
            tcp::State::Close => Setting::TcpClose,
        })
    }

    pub fn rules(&self) -> tcp::Rules {
        tcp::Rules {
            liberal: self.is_on(Setting::TcpLiberal),
            loose: self.is_on(Setting::TcpLoose),
            ignore_invalid_reset: self.is_on(Setting::TcpIgnoreInvalidReset),
            retransmissions: self.get(Setting::TcpRetransmissions),
        }
    }
}
