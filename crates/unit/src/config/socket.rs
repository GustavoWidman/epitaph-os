//! `[Socket]`: `systemd.socket(5)`.

use super::exec::{commands, Command, Exec};
use super::service::Kill;
use super::trigger::TriggerLimit;
use super::{flag, number, span, timeout, Outcome, Scope};
use crate::value::{self, Usec, INFINITY};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Address {
    /// A path, or `@name` in the abstract namespace.
    Unix(String),
    /// Any IPv6 and IPv4 address at a port.
    Any(u16),
    Ip(std::net::SocketAddr),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Listen {
    Stream(Address),
    Datagram(Address),
    Sequential(Address),
    Fifo(String),
    /// A file or device opened read-only, or for writing too.
    Special(String),
    /// A netlink family and its multicast groups.
    Netlink {
        family: String,
        groups: u32,
    },
}

impl std::fmt::Display for Listen {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Listen::Stream(address) | Listen::Datagram(address) | Listen::Sequential(address) => {
                match address {
                    Address::Unix(path) => f.write_str(path),
                    Address::Any(port) => write!(f, "[::]:{port}"),
                    Address::Ip(address) => write!(f, "{address}"),
                }
            }
            Listen::Fifo(path) | Listen::Special(path) => f.write_str(path),
            Listen::Netlink { family, groups } => write!(f, "{family} {groups}"),
        }
    }
}

impl Listen {
    /// The end of the setting's name, as systemd's tools print it.
    pub fn kind(&self) -> &'static str {
        match self {
            Listen::Stream(_) => "Stream",
            Listen::Datagram(_) => "Datagram",
            Listen::Sequential(_) => "SequentialPacket",
            Listen::Fifo(_) => "FIFO",
            Listen::Special(_) => "Special",
            Listen::Netlink { .. } => "Netlink",
        }
    }

    pub fn is_ip(&self) -> bool {
        matches!(
            self,
            Listen::Stream(Address::Ip(_) | Address::Any(_))
                | Listen::Datagram(Address::Ip(_) | Address::Any(_))
        )
    }

    /// The path in the filesystem it makes, if any.
    pub fn path(&self) -> Option<&str> {
        match self {
            Listen::Stream(Address::Unix(path))
            | Listen::Datagram(Address::Unix(path))
            | Listen::Sequential(Address::Unix(path))
            | Listen::Fifo(path) => Some(path)
                .filter(|path| path.starts_with('/'))
                .map(|p| &**p),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Defer {
    No,
    Yes,
    Patient,
}

#[derive(Clone, Debug)]
pub struct Socket {
    pub listen: Vec<Listen>,
    pub accept: bool,
    pub defer: Defer,
    pub defer_max: Usec,
    pub service: Option<String>,
    pub mode: u32,
    pub directory_mode: u32,
    pub user: Option<String>,
    pub group: Option<String>,
    pub backlog: i32,
    pub max_connections: u32,
    pub max_connections_per_source: u32,
    pub pass_credentials: bool,
    /// Whether a message comes with the address and the interface, or the
    /// netlink group, that it was sent to.
    pub pass_packet_info: bool,
    pub receive_buffer: Option<u64>,
    pub send_buffer: Option<u64>,
    pub keep_alive: bool,
    pub no_delay: bool,
    pub reuse_port: bool,
    pub free_bind: bool,
    /// The network interface that an IP socket is for, if only one.
    pub interface: Option<String>,
    pub v6_only: Option<bool>,
    pub xattr_listen: Vec<(String, String)>,
    pub xattr_accept: Vec<(String, String)>,
    pub xattr_entry_point: Vec<(String, String)>,
    pub writable: bool,
    pub remove_on_stop: bool,
    /// Whether what waits when the service ends is dropped.
    pub flush_pending: bool,
    pub symlinks: Vec<String>,
    pub fd_name: Option<String>,
    pub trigger_limit: TriggerLimit,
    /// How often it is looked at before it rests for the interval's rest.
    pub poll_limit: TriggerLimit,
    pub start_pre: Vec<Command>,
    pub start_post: Vec<Command>,
    pub stop_pre: Vec<Command>,
    pub stop_post: Vec<Command>,
    pub timeout: Usec,
    pub kill: Kill,
    pub exec: Exec,
}

impl Default for Socket {
    fn default() -> Self {
        Socket {
            listen: Vec::new(),
            accept: false,
            defer: Defer::No,
            defer_max: value::INFINITY,
            service: None,
            mode: 0o666,
            directory_mode: 0o755,
            user: None,
            group: None,
            backlog: 4096,
            max_connections: 64,
            max_connections_per_source: 0,
            pass_credentials: false,
            pass_packet_info: false,
            receive_buffer: None,
            send_buffer: None,
            keep_alive: false,
            no_delay: false,
            reuse_port: false,
            free_bind: false,
            interface: None,
            v6_only: None,
            xattr_listen: Vec::new(),
            xattr_accept: Vec::new(),
            xattr_entry_point: Vec::new(),
            writable: false,
            remove_on_stop: false,
            flush_pending: false,
            symlinks: Vec::new(),
            fd_name: None,
            trigger_limit: TriggerLimit::new(20),
            poll_limit: TriggerLimit::new(15),
            start_pre: Vec::new(),
            start_post: Vec::new(),
            stop_pre: Vec::new(),
            stop_post: Vec::new(),
            timeout: super::service::DEFAULT_TIMEOUT,
            kill: Kill::default(),
            exec: Exec::default(),
        }
    }
}

impl Socket {
    pub(super) fn set(
        &mut self,
        key: &str,
        value: &str,
        scope: &Scope<'_>,
    ) -> Result<Outcome, String> {
        match key {
            "ListenStream"
            | "ListenDatagram"
            | "ListenSequentialPacket"
            | "ListenFIFO"
            | "ListenSpecial"
            | "ListenNetlink"
                if value.is_empty() =>
            {
                self.listen.clear();
            }
            "ListenStream" => self.listen.push(Listen::Stream(address(value, scope)?)),
            "ListenDatagram" => self.listen.push(Listen::Datagram(address(value, scope)?)),
            "ListenSequentialPacket" => {
                self.listen.push(Listen::Sequential(address(value, scope)?));
            }
            "ListenFIFO" => self.listen.push(Listen::Fifo(path(value, scope)?)),
            "ListenSpecial" => self.listen.push(Listen::Special(path(value, scope)?)),
            "ListenNetlink" => {
                let mut words = value.split_whitespace();
                self.listen.push(Listen::Netlink {
                    family: words.next().unwrap_or_default().to_string(),
                    groups: match words.next() {
                        Some(groups) => groups.parse().map_err(|_| "not a multicast group")?,
                        None => 0,
                    },
                });
            }
            "DeferTrigger" => {
                self.defer = match value {
                    "patient" => Defer::Patient,
                    _ if flag(value)? => Defer::Yes,
                    _ => Defer::No,
                };
            }
            "DeferTriggerMaxSec" => self.defer_max = timeout(value)?,
            "Accept" => self.accept = flag(value)?,
            "Service" => self.service = Some(scope.expand(value)?),
            "SocketMode" => self.mode = value::mode(value).ok_or("not a file mode")?,
            "DirectoryMode" => {
                self.directory_mode = value::mode(value).ok_or("not a file mode")?;
            }
            "SocketUser" => self.user = Some(scope.expand(value)?).filter(|name| !name.is_empty()),
            "SocketGroup" => {
                self.group = Some(scope.expand(value)?).filter(|name| !name.is_empty());
            }
            "Backlog" => self.backlog = number(value, 0, i32::MAX)?,
            "MaxConnections" => self.max_connections = number(value, 0, i32::MAX)? as u32,
            "MaxConnectionsPerSource" => {
                self.max_connections_per_source =
                    value.parse().map_err(|_| "not an unsigned limit")?;
            }
            "PassCredentials" => self.pass_credentials = flag(value)?,
            "PassPacketInfo" => self.pass_packet_info = flag(value)?,
            "ReceiveBuffer" => self.receive_buffer = Some(buffer(value)?),
            "SendBuffer" => self.send_buffer = Some(buffer(value)?),
            "KeepAlive" => self.keep_alive = flag(value)?,
            "NoDelay" => self.no_delay = flag(value)?,
            "ReusePort" => self.reuse_port = flag(value)?,
            "FreeBind" => self.free_bind = flag(value)?,
            "BindToDevice" => {
                self.interface = Some(scope.expand(value)?).filter(|name| !name.is_empty());
            }
            "BindIPv6Only" => {
                self.v6_only = match value {
                    "both" => Some(false),
                    "ipv6-only" => Some(true),
                    "default" | "" => None,
                    _ => return Err("not an IPv6 binding".to_string()),
                };
            }
            "XAttrListen" | "XAttrAccept" | "XAttrEntryPoint" => {
                let list = match key {
                    "XAttrListen" => &mut self.xattr_listen,
                    "XAttrAccept" => &mut self.xattr_accept,
                    _ => &mut self.xattr_entry_point,
                };
                if value.is_empty() {
                    list.clear();
                } else {
                    let (name, value) = value.split_once('=').ok_or("expected name=value")?;
                    let name = scope.expand(name)?;
                    if !name.starts_with("user.") {
                        return Err("expected a user.* attribute".to_string());
                    }
                    list.push((name, scope.expand(value)?));
                }
            }
            "Writable" => self.writable = flag(value)?,
            "FlushPending" => self.flush_pending = flag(value)?,
            "RemoveOnStop" => self.remove_on_stop = flag(value)?,
            "Symlinks" => super::list(&mut self.symlinks, value, scope)?,
            "FileDescriptorName" => self.fd_name = Some(scope.expand(value)?),
            "TriggerLimitIntervalSec" => self.trigger_limit.interval = span(value)?,
            "TriggerLimitBurst" => {
                self.trigger_limit.burst = Some(number(value, 0, i32::MAX)? as usize);
            }
            "PollLimitIntervalSec" => self.poll_limit.interval = span(value)?,
            "PollLimitBurst" => {
                self.poll_limit.burst = Some(number(value, 0, i32::MAX)? as usize);
            }
            "ExecStartPre" => return commands(&mut self.start_pre, value, scope),
            "ExecStartPost" => return commands(&mut self.start_post, value, scope),
            "ExecStopPre" => return commands(&mut self.stop_pre, value, scope),
            "ExecStopPost" => return commands(&mut self.stop_post, value, scope),
            "TimeoutSec" => self.timeout = timeout(value)?,
            "ListenMessageQueue" | "ListenUSBFunction" => {
                return Ok(Outcome::Refused(format!("{key}= is not supported")));
            }
            "AcceptFileDescriptors"
            | "Broadcast"
            | "DeferAcceptSec"
            | "IPTOS"
            | "IPTTL"
            | "KeepAliveIntervalSec"
            | "KeepAliveProbes"
            | "KeepAliveTimeSec"
            | "Mark"
            | "MessageQueueMaxMessages"
            | "MessageQueueMessageSize"
            | "PassFileDescriptorsToExec"
            | "PassPIDFD"
            | "PassSecurity"
            | "PipeSize"
            | "Priority"
            | "SELinuxContextFromNet"
            | "SmackLabel"
            | "SmackLabelIPIn"
            | "SmackLabelIPOut"
            | "SocketProtocol"
            | "TCPCongestion"
            | "Timestamping"
            | "Transparent" => {
                return Ok(match value {
                    "" | "off" | "no" | "0" => Outcome::Applied,
                    _ => Outcome::NotApplied,
                });
            }
            _ => {
                return match self.kill.set(key, value)? {
                    Outcome::Unknown => self.exec.set(key, value, scope),
                    outcome => Ok(outcome),
                }
            }
        }
        Ok(Outcome::Applied)
    }

    pub(super) fn check(&mut self) -> Option<String> {
        if self.listen.is_empty() {
            return Some("no Listen setting".to_string());
        }
        if self.max_connections == 0 {
            return Some("MaxConnections= allows none".to_string());
        }
        if self.accept {
            // Each connection counts.
            self.trigger_limit.default_burst = 200;
            self.poll_limit.default_burst = 150;
        }
        if self.accept && self.defer != Defer::No {
            return Some("Accept=yes with DeferTrigger=".to_string());
        }
        if self.accept && self.service.is_some() {
            return Some("Accept=yes with Service=".to_string());
        }
        let connects =
            |listen: &Listen| matches!(listen, Listen::Stream(_) | Listen::Sequential(_));
        if self.accept && !self.listen.iter().all(connects) {
            return Some("Accept=yes on a socket without connections".to_string());
        }
        if !self.symlinks.is_empty() && self.listen.iter().filter_map(Listen::path).count() != 1 {
            return Some("Symlinks= without exactly one path to link to".to_string());
        }
        None
    }
}

/// The size of a buffer, which has to be a number.
fn buffer(value: &str) -> Result<u64, String> {
    value::size(value)
        .filter(|&size| size != INFINITY)
        .ok_or_else(|| "not a size".to_string())
}

fn path(value: &str, scope: &Scope<'_>) -> Result<String, String> {
    let path = scope.expand(value)?;
    if path.starts_with('/') {
        Ok(path)
    } else {
        Err("not an absolute path".to_string())
    }
}

/// `/path`, `@abstract`, a port, `address:port` or `[v6]:port`.
fn address(value: &str, scope: &Scope<'_>) -> Result<Address, String> {
    let text = scope.expand(value)?;
    if text.starts_with(['/', '@']) {
        return Ok(Address::Unix(text));
    }
    if let Ok(port) = text.parse::<u16>() {
        return Ok(Address::Any(port));
    }
    if text.starts_with("vsock:") {
        return Err("vsock sockets are not supported".to_string());
    }
    text.parse()
        .map(Address::Ip)
        .map_err(|_| format!("not an address: {text}"))
}
