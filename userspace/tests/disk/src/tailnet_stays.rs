//! Has Tailscale go on under one kernel after another. Headscale is its
//! control server and relay. Two daemons join that: one with a TUN interface,
//! routes, rules and a packet filter of the kernel, the other with a network
//! stack in its own memory. All three are programs of Go from nixpkgs.
//!
//! The first process of the machine has a connection through the tunnel in each
//! direction since before the first change, and half a message in each while a
//! kernel starts. Under each kernel it makes new ones, has both daemons ask
//! each other, and asks the control server who is there.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Output, Stdio};
use std::thread::{self, sleep};
use std::time::{Duration, Instant};

use cases::fail;
use cases::identity::{expect, must};
use cases::networks::{eventually, Machine};
use disk::next::{self, say, Next};
use disk::stay::{compare, make, mount, NODEV, NOEXEC, NOSUID};

/// How many kernels they go on under.
const KERNELS: u32 = 6;
/// How long anything here may take.
const PATIENCE: Duration = Duration::from_secs(60);
const CARD: &str = "eth0";
const PROGRAMS: &str = "/nix/profile/tailnet";
const NFT: &str = "/nix/profile/filter/nft";
const SURVEY: &str = "/sys/kernel/epitaph_handover";
const CONTROL: &str = "http://127.0.0.1:8085";
const CONFIG: &str = "/run/headscale/config.yaml";
/// Where the one without an interface takes connections into the network.
const PROXY: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 11080);
/// Where this program sends back whatever comes, on every address.
const PORT: u16 = 7000;
/// What goes through a connection at a time, of which one half waits while a
/// kernel starts.
const MESSAGE: usize = 256 * 1024;

/// Its relay and STUN server keep the search for a way inside the machine.
const SETTINGS: &str = "\
server_url: http://127.0.0.1:8085
listen_addr: 127.0.0.1:8085
grpc_listen_addr: 127.0.0.1:50443
grpc_allow_insecure: false
noise:
  private_key_path: /run/headscale/noise.key
prefixes:
  v4: 100.64.0.0/10
  v6: fd7a:115c:a1e0::/48
  allocation: sequential
derp:
  server:
    enabled: true
    region_id: 999
    region_code: guest
    region_name: Guest
    stun_listen_addr: 127.0.0.1:3478
    private_key_path: /run/headscale/derp.key
    automatically_add_embedded_derp_region: true
    ipv4: 127.0.0.1
  urls: []
  paths: []
  auto_update_enabled: false
disable_check_updates: true
database:
  type: sqlite
  sqlite:
    path: /run/headscale/db.sqlite
    write_ahead_log: true
log:
  level: info
dns:
  magic_dns: false
  override_local_dns: false
  base_domain: guest.test
  nameservers:
    global: []
unix_socket: /run/headscale/headscale.sock
unix_socket_permission: \"0770\"
";

fn main() -> ! {
    let next = Next::on_disk();
    mount_all();
    // What a service manager has set by then.
    std::env::set_var("PATH", format!("{PROGRAMS}:/nix/profile/filter:/bin"));
    std::env::set_var("HOME", "/run");
    set_up_card();
    let listener = must(TcpListener::bind(("0.0.0.0", PORT)), "a listener");
    thread::spawn(move || answer_all(&listener));

    let mut tailnet = Tailnet::begun();
    let kernel = tailnet.address("kernel");
    let peer = tailnet.address("peer");
    let mut ways = [
        Way::new("into the interface", move || {
            TcpStream::connect(SocketAddr::new(peer, PORT))
        }),
        Way::new("out of the interface", move || through_proxy(kernel)),
    ];
    for way in &mut ways {
        way.sends(MESSAGE);
        way.hears(MESSAGE);
    }
    tailnet.is_whole();
    for number in 1..=KERNELS {
        // Neither the last kernel nor the one before it has more memory to go on
        // with than was counted.
        let options = match number {
            0..5 => "",
            _ => "epitaph.handover=tight",
        };
        next.load_with(number, options);
        for way in &mut ways {
            way.sends(MESSAGE / 2);
        }
        let before = tailnet.describe();
        let started = next::reboot();
        if started != Ok(0) {
            let survey = fs::read_to_string(SURVEY).unwrap_or_default();
            fail(format!(
                "kernel {number} does not start: {started:?}\n{survey}"
            ));
        }
        next::look_at_count(number);
        compare(&before, &tailnet.describe());
        for way in &mut ways {
            way.sends(MESSAGE - MESSAGE / 2);
            way.hears(MESSAGE);
            let mut another = way.another();
            another.sends(MESSAGE);
            another.hears(MESSAGE);
        }
        tailnet.is_whole();
        say(&format!("Tailscale goes on under kernel {number}"));
    }
    say(&format!("Tailscale went on under {KERNELS} kernels"));
    loop {
        thread::park();
    }
}

fn mount_all() {
    let bare = NOSUID | NODEV | NOEXEC;
    mount("devtmpfs", "/dev", "devtmpfs", NOSUID, "");
    mount("proc", "/proc", "proc", bare, "");
    mount("sysfs", "/sys", "sysfs", bare, "");
    mount("cgroup2", "/sys/fs/cgroup", "cgroup2", bare, "");
    for directory in ["/run", "/tmp", "/var"] {
        make(directory);
        mount("run", directory, "tmpfs", NOSUID | NODEV, "");
    }
}

/// Gives the first card an address. Tailscale waits while no interface but
/// `lo` has one.
fn set_up_card() {
    let machine = Machine::of(std::process::id() as i32);
    eventually("a card", || machine.names().iter().any(|name| name == CARD));
    machine.raise("lo");
    // A router would set the lifetimes of its addresses anew at any time.
    machine.set(&format!("ipv6/conf/{CARD}/accept_ra"), 0);
    machine.raise(CARD);
    machine.address(CARD, "10.0.2.15/24");
    machine.route("default", "10.0.2.2");
}

/// Sends back whatever comes over each connection.
fn answer_all(listener: &TcpListener) {
    for stream in listener.incoming() {
        let mut stream = must(stream, "a connection");
        thread::spawn(move || {
            let mut buffer = vec![0; 64 * 1024];
            while let Ok(read @ 1..) = stream.read(&mut buffer) {
                if stream.write_all(&buffer[..read]).is_err() {
                    break;
                }
            }
        });
    }
}

/// Connects to this program over `to` with SOCKS5, so that the daemon without
/// an interface sends what comes from here into the network.
fn through_proxy(to: IpAddr) -> std::io::Result<TcpStream> {
    let IpAddr::V4(to) = to else {
        fail("an IPv6 address");
    };
    let mut stream = TcpStream::connect(PROXY)?;
    // Version 5 and one way to log in, without a password. Then a connection
    // to an IPv4 address.
    stream.write_all(&[5, 1, 0])?;
    let mut chosen = [0; 2];
    stream.read_exact(&mut chosen)?;
    let mut request = vec![5, 1, 0, 1];
    request.extend(to.octets());
    request.extend(PORT.to_be_bytes());
    stream.write_all(&request)?;
    let mut answer = [0; 10];
    stream.read_exact(&mut answer)?;
    match (chosen, answer[1]) {
        ([5, 0], 0) => Ok(stream),
        _ => Err(std::io::Error::other(format!(
            "the proxy says {chosen:?} and {answer:?}"
        ))),
    }
}

/// A connection through the tunnel to this program itself.
struct Way {
    name: &'static str,
    connect: std::sync::Arc<dyn Fn() -> std::io::Result<TcpStream>>,
    stream: TcpStream,
    sent: usize,
    heard: usize,
}

impl Way {
    fn new(name: &'static str, connect: impl Fn() -> std::io::Result<TcpStream> + 'static) -> Self {
        Self::by(name, std::sync::Arc::new(connect))
    }

    fn by(
        name: &'static str,
        connect: std::sync::Arc<dyn Fn() -> std::io::Result<TcpStream>>,
    ) -> Self {
        let stream = until(&format!("a connection {name}"), || {
            connect().map_err(|why| why.to_string())
        });
        must(stream.set_read_timeout(Some(PATIENCE)), "a limit");
        Self {
            name,
            connect,
            stream,
            sent: 0,
            heard: 0,
        }
    }

    /// Another connection the same way.
    fn another(&self) -> Self {
        Self::by(self.name, self.connect.clone())
    }

    /// Byte `at` of all that goes one way.
    fn byte(at: usize) -> u8 {
        (at * 31 + at / 251) as u8
    }

    fn sends(&mut self, count: usize) {
        let bytes: Vec<u8> = (self.sent..self.sent + count).map(Self::byte).collect();
        let sent = self.stream.write_all(&bytes);
        must(sent, &format!("sending {}", self.name));
        self.sent += count;
    }

    fn hears(&mut self, count: usize) {
        let mut bytes = vec![0; count];
        let heard = self.stream.read_exact(&mut bytes);
        must(heard, &format!("hearing what went {}", self.name));
        let is_same = bytes
            .iter()
            .enumerate()
            .all(|(at, byte)| *byte == Self::byte(self.heard + at));
        expect(is_same, true, &format!("what went {}", self.name));
        self.heard += count;
    }
}

/// Tries until it works, with `what` to wait for.
fn until<T>(what: &str, mut attempt: impl FnMut() -> Result<T, String>) -> T {
    let end = Instant::now() + PATIENCE;
    loop {
        match attempt() {
            Ok(value) => return value,
            Err(why) if Instant::now() > end => fail(format!("no {what}: {why}\n{}", logs())),
            Err(_) => sleep(Duration::from_millis(50)),
        }
    }
}

fn log_of(name: &str) -> String {
    format!("/run/{name}.log")
}

/// The end of what each daemon said.
fn logs() -> String {
    let mut all = String::new();
    for name in ["headscale", "kernel", "peer"] {
        let text = fs::read_to_string(log_of(name)).unwrap_or_default();
        let lines: Vec<&str> = text.lines().collect();
        let end = &lines[lines.len().saturating_sub(25)..];
        all += &format!("== {name}\n{}\n", end.join("\n"));
    }
    all
}

/// What `program` prints, or what it said if it fails.
fn ask(program: &str, args: &[&str]) -> Result<String, String> {
    let output = Command::new(program).args(args).output();
    let Output {
        status,
        stdout,
        stderr,
    } = output.map_err(|why| format!("{program}: {why}"))?;
    let [out, err] = [stdout, stderr].map(|text| String::from_utf8_lossy(&text).into_owned());
    match status.success() {
        true => Ok(out),
        false => Err(format!("{program} {args:?}: {status}\n{out}{err}")),
    }
}

/// The value of the first `name` in the JSON `text`, without its quotes.
fn value(text: &str, name: &str) -> Result<String, String> {
    let name = format!("\"{name}\":");
    let rest = text.split_once(&name).map(|(_, rest)| rest.trim_start());
    let value = rest.and_then(|rest| rest.split([',', '}', '\n']).next());
    let value = value.map(|value| value.trim().trim_matches('"').to_string());
    value.ok_or_else(|| format!("no {name} in {text}"))
}

/// The control server and both daemons.
struct Tailnet(BTreeMap<&'static str, Child>);

impl Tailnet {
    fn begun() -> Self {
        make("/run/headscale");
        must(fs::write(CONFIG, SETTINGS), CONFIG);
        let mut own = Self(BTreeMap::new());
        own.starts("headscale", "headscale", &["serve", "--config", CONFIG]);
        let control = |args: &[&str]| {
            let all = [&["--config", CONFIG, "-o", "json"], args].concat();
            ask("headscale", &all)
        };
        let user = until("user of the control server", || {
            value(&control(&["users", "create", "guest"])?, "id")
        });
        let daemons = [
            (
                "kernel",
                "--port=41641",
                ["--tun=tailscale0", "--verbose=0"],
            ),
            (
                "peer",
                "--port=41642",
                [
                    "--tun=userspace-networking",
                    "--socks5-server=127.0.0.1:11080",
                ],
            ),
        ];
        for (name, port, options) in daemons {
            let state = format!("--statedir=/run/{name}");
            let socket = format!("--socket=/run/{name}.sock");
            let shared = [&*state, &*socket, port, "--no-logs-no-support"];
            own.starts(name, "tailscaled", &[&shared[..], &options].concat());
        }
        for (name, ..) in daemons {
            let created = control(&["preauthkeys", "create", "--user", &user]);
            let key = created.and_then(|text| value(&text, "key"));
            let key = format!("--auth-key={}", must(key, "a key"));
            let host = format!("--hostname={name}");
            let server = format!("--login-server={CONTROL}");
            let args = [
                "up",
                &server,
                &key,
                &host,
                "--accept-dns=false",
                "--timeout=30s",
            ];
            until(&format!("login of {name}"), || own.tailscale(name, &args));
        }
        own
    }

    fn starts(&mut self, name: &'static str, program: &str, args: &[&str]) {
        let log = log_of(name);
        let file = || must(File::options().create(true).append(true).open(&log), &log);
        let mut command = Command::new(program);
        command.args(args).env("TS_DEBUG_USE_DERP_HTTP", "true");
        command.stdin(Stdio::null()).stdout(file()).stderr(file());
        self.0.insert(name, must(command.spawn(), program));
    }

    fn tailscale(&self, name: &str, args: &[&str]) -> Result<String, String> {
        let socket = format!("--socket=/run/{name}.sock");
        ask("tailscale", &[&[&*socket], args].concat())
    }

    /// The IPv4 address of `name` in the network.
    fn address(&self, name: &str) -> IpAddr {
        until(&format!("address of {name}"), || {
            let told = self.tailscale(name, &["ip", "-4"])?;
            told.trim().parse().map_err(|_| told)
        })
    }

    /// All run, know the way to each other and are known to the server.
    fn is_whole(&mut self) {
        for (name, child) in &mut self.0 {
            let ended = must(child.try_wait(), name);
            if let Some(status) = ended {
                fail(format!("{name} has ended: {status}\n{}", logs()));
            }
        }
        for (from, to, port) in [("kernel", "peer", 41642), ("peer", "kernel", 41641)] {
            let to = self.address(to).to_string();
            until(&format!("way from {from}"), || {
                let told = self.tailscale(from, &["ping", "--c=2", "--timeout=2s", &to])?;
                let is_direct = told.contains(&format!(":{port} in "));
                is_direct.then_some(()).ok_or(told)
            });
        }
        until("two nodes at the control server", || {
            let args = ["--config", CONFIG, "-o", "json", "nodes", "list"];
            let told = ask("headscale", &args)?;
            let online = told.matches("\"online\":").count();
            let is_there = told.replace(' ', "").matches("\"online\":true").count() == 2;
            (is_there && online == 2).then_some(()).ok_or(told)
        });
    }

    /// What programs see of the network of the first daemon, and who runs.
    fn describe(&self) -> Vec<(String, String)> {
        let looks: [(&str, &[&str]); 6] = [
            ("ip", &["addr"]),
            ("ip", &["rule"]),
            ("ip", &["-6", "rule"]),
            ("ip", &["route", "show", "table", "all"]),
            ("ip", &["-6", "route", "show", "table", "all"]),
            (NFT, &["--stateless", "list", "ruleset"]),
        ];
        let mut all: Vec<_> = looks
            .into_iter()
            .map(|(program, args)| {
                let told = must(ask(program, args), program);
                (format!("{program} {args:?}"), told)
            })
            .collect();
        for (name, child) in &self.0 {
            let path = format!("/proc/{}/cmdline", child.id());
            all.push((name.to_string(), must(fs::read_to_string(&path), &path)));
        }
        all
    }
}
