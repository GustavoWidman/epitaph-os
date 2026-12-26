//! Two machines on one cable: Linux's NFS server on one, and on the other the
//! test that mounts what it serves. The test has the server's machine do things
//! by a connection of its own.
//!
//! The machine of the server runs the same test, with `serves` on the kernel's
//! command line.

use std::fs;
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use crate::fail;
use crate::namespaces::{must, MS_RDONLY};
use crate::networks::Machine;
use crate::nfsd::{Nfsd, FILES};
use crate::raw::{call, Sys};
use crate::sys;

pub const SERVER: &str = "10.9.0.1";
pub const CLIENT: &str = "10.9.0.2";
/// The directory of the export with another filesystem in it.
pub const BELOW: &str = "below";
/// Where the test mounts it.
pub const AT: &str = "/tmp/nfs";
/// Where the server's machine hears what it is to do.
const PORT: u16 = 4000;
const CARD: &str = "eth0";
/// How long the other machine may take to answer the first time.
const PATIENCE: Duration = Duration::from_secs(5);

/// Whether this is the machine of the server, which `xtask` says.
pub fn serves() -> bool {
    let options = must(fs::read_to_string("/proc/cmdline"), "/proc/cmdline");
    options.split_whitespace().any(|word| word == "serves")
}

fn plug_in(address: &str) {
    let here = Machine::of(unsafe { sys::getpid() });
    here.raise(CARD);
    here.address(CARD, &format!("{address}/24"));
}

/// Serves until the machine is off.
pub fn serve() {
    plug_in(SERVER);
    // With a delegation a client opens files without a word to the server, which
    // could not say what is open.
    let leases = "/proc/sys/fs/leases-enable";
    must(fs::write(leases, "0"), leases);
    let mut server = Nfsd::serving(CLIENT);
    server.export_below(BELOW);
    let listener = must(TcpListener::bind((SERVER, PORT)), "a port for orders");
    must(
        fs::write("/dev/console", "nfs_beside: serves\n"),
        "/dev/console",
    );
    for stream in listener.incoming() {
        let mut stream = must(stream, "a connection for orders");
        while let Ok(order) = hear(&mut stream) {
            let answer = obey(&server, &order);
            if say(&mut stream, &answer).is_err() {
                break;
            }
        }
    }
}

/// One of the words below, or a script for the shell in the directory that is
/// exported. The answer to that is what it prints, and starts with a `!` if it
/// failed.
fn obey(server: &Nfsd, order: &str) -> String {
    match order {
        "stop" => server.stop(),
        "start" => server.start(),
        "forget" => server.forget(),
        "revoke" => server.revoke(),
        "expire" => server.expire(),
        // The cable is as good as cut for so many seconds, and nobody at the
        // other end is told.
        silent if silent.starts_with("silent ") => {
            let seconds = silent[7..].parse().unwrap_or_else(|_| fail(silent));
            thread::spawn(move || {
                // The answer to this goes over the same cable.
                thread::sleep(Duration::from_millis(300));
                let here = Machine::of(unsafe { sys::getpid() });
                here.lower(CARD);
                thread::sleep(Duration::from_secs(seconds));
                here.raise(CARD);
            });
        }
        "clients" => return server.clients().to_string(),
        "opened" => {
            let opened = server.opened().into_iter();
            let opened = opened.filter(|opened| !opened.is_revoked);
            let lines = opened.map(|opened| format!("{} {}\n", opened.file, opened.access));
            return lines.collect();
        }
        script => {
            let mut shell = Command::new("sh");
            let shell = shell.args(["-c", script]).current_dir(FILES);
            let output = must(shell.output(), "the shell");
            let text = String::from_utf8_lossy(&output.stdout).into_owned();
            return match output.status.success() {
                true => text,
                false => format!("!{text}{}", String::from_utf8_lossy(&output.stderr)),
            };
        }
    }
    String::new()
}

fn say(stream: &mut TcpStream, text: &str) -> io::Result<()> {
    let length = (text.len() as u32).to_be_bytes();
    stream.write_all(&[&length, text.as_bytes()].concat())
}

fn hear(stream: &mut TcpStream) -> io::Result<String> {
    let mut length = [0; 4];
    stream.read_exact(&mut length)?;
    let mut text = vec![0; u32::from_be_bytes(length) as usize];
    stream.read_exact(&mut text)?;
    Ok(String::from_utf8_lossy(&text).into_owned())
}

/// The machine of the server, for the one of the test.
pub struct Beside {
    orders: TcpStream,
}

impl Beside {
    pub fn find() -> Beside {
        plug_in(CLIENT);
        let start = Instant::now();
        loop {
            match TcpStream::connect((SERVER, PORT)) {
                Ok(orders) => {
                    must(orders.set_nodelay(true), "TCP_NODELAY");
                    return Beside { orders };
                }
                Err(err) if start.elapsed() > PATIENCE => {
                    // Whether it was asked, and whether anything came back.
                    let seen = ["/proc/net/arp", "/proc/net/dev"].map(fs::read_to_string);
                    for table in seen.into_iter().flatten() {
                        print!("{table}");
                    }
                    fail(format!("no way to the machine of the server: {err}"))
                }
                Err(_) => thread::sleep(Duration::from_millis(20)),
            }
        }
    }

    /// Has the server's machine carry out one of the orders above.
    pub fn order(&mut self, order: &str) -> String {
        must(say(&mut self.orders, order), "an order");
        let answer = must(hear(&mut self.orders), "the answer to an order");
        match answer.strip_prefix('!') {
            Some(why) => fail(format!("at the server, {order}: {why}")),
            None => answer,
        }
    }
}

/// Mounts `path` of the server at `server` at `at`.
pub fn try_mount_of(
    (server, path): (&str, &str),
    at: &str,
    options: &str,
    flags: u64,
) -> Result<u64, i32> {
    let text = |text: &str| format!("{text}\0");
    let (source, at, kind) = (text(&format!("{server}:{path}")), text(at), text("nfs4"));
    let options = text(&format!("{options},addr={server},clientaddr={CLIENT}"));
    let place = |text: &String| text.as_ptr() as u64;
    let args = [
        place(&source),
        place(&at),
        place(&kind),
        flags,
        place(&options),
    ];
    call(Sys::mount, args)
}

/// Mounts `path` of the machine beside where the test looks for it.
pub fn try_mount(path: &str, options: &str, flags: u64) -> Result<u64, i32> {
    try_mount_of((SERVER, path), AT, options, flags)
}

/// Mounts `path` of the machine beside to be read.
pub fn mount(path: &str, options: &str) {
    if let Err(err) = try_mount(path, options, MS_RDONLY) {
        fail(format!("mount of {path} with {options}: {err}"));
    }
}

/// The error of `result`, or 0.
pub fn error<T>(result: io::Result<T>) -> i32 {
    match result {
        Ok(_) => 0,
        Err(err) => err.raw_os_error().unwrap_or(-1),
    }
}
