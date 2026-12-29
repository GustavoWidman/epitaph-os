//! Two machines on one cable: Linux's NFS server on one, and on the other the
//! test that mounts what it serves. The test has the server's machine do things
//! by a connection of its own.
//!
//! The machine of the server runs the same test, with `serves` on the kernel's
//! command line.

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

use crate::fail;
use crate::locks::{record, F_OFD_SETLK, F_RDLCK, F_WRLCK};
use crate::namespaces::{must, MS_RDONLY};
use crate::networks::Machine;
use crate::nfs_between::Slow;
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
/// Where the server can be had with answers that take a while.
pub const SLOW_PORT: u16 = 4001;
static SLOW: Slow = Slow {
    answers: AtomicU64::new(0),
    commits: AtomicU64::new(0),
};
const CARD: &str = "eth0";
/// How long the other machine may take to answer the first time.
const PATIENCE: Duration = Duration::from_secs(5);

/// The files that the server's machine has locks on.
static LOCKED: Mutex<Vec<File>> = Mutex::new(Vec::new());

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
    // What takes a while comes from here.
    Machine::of(unsafe { sys::getpid() }).raise("lo");
    server.serve_also(SERVER);
    let slow = must(TcpListener::bind((SERVER, SLOW_PORT)), "the slow port");
    thread::spawn(move || SLOW.pass_on(&slow, &format!("{SERVER}:2049")));
    let listener = must(TcpListener::bind((SERVER, PORT)), "a port for orders");
    must(
        fs::write("/dev/console", "nfs_beside: serves\n"),
        "/dev/console",
    );
    let server = &server;
    thread::scope(|scope| {
        for stream in listener.incoming() {
            let mut stream = must(stream, "a connection for orders");
            scope.spawn(move || {
                while let Ok(order) = hear(&mut stream) {
                    if say(&mut stream, &obey(server, &order)).is_err() {
                        break;
                    }
                }
            });
        }
    });
}

/// The lines `1` to `count`: a text of which no two parts of a page are the
/// same. Both machines make it, so none has to be sent the other's.
pub fn numbers(count: usize) -> Vec<u8> {
    let (mut lines, mut line) = (Vec::with_capacity(8 * count), b"0\n".to_vec());
    for _ in 0..count {
        let nines = line
            .iter()
            .rev()
            .skip(1)
            .take_while(|&&digit| digit == b'9');
        let last = line.len() - 1;
        let kept = last - nines.count();
        line[kept..last].fill(b'0');
        match kept.checked_sub(1) {
            Some(digit) => line[digit] += 1,
            None => line.insert(0, b'1'),
        }
        lines.extend_from_slice(&line);
    }
    lines
}

/// One of the words below, or a script for the shell in the directory that is
/// exported. The answer to that is what it prints, and starts with a `!` if it
/// failed.
fn obey(server: &Nfsd, order: &str) -> String {
    match order {
        "stop" => server.stop(),
        "start" => server.start(),
        "forget" => server.forget(),
        "await another" => server.await_another(),
        "revoke" => server.revoke(),
        "expire" => server.expire(),
        // Fills a file with so many lines, for which a shell takes seconds
        // where the CPUs are emulated.
        lines if lines.starts_with("numbers ") => {
            let words = lines[8..].split_once(' ');
            let (count, name) = words.unwrap_or_else(|| fail(lines));
            let count = count.parse().unwrap_or_else(|_| fail(lines));
            must(fs::write(format!("{FILES}/{name}"), numbers(count)), lines);
        }
        // Whether a file has these lines and nothing else.
        lines if lines.starts_with("has ") => {
            let words = lines[4..].split_once(' ');
            let (count, name) = words.unwrap_or_else(|| fail(lines));
            let wanted = numbers(count.parse().unwrap_or_else(|_| fail(lines)));
            let is = must(fs::read(format!("{FILES}/{name}")), lines);
            if is != wanted {
                let same = is
                    .iter()
                    .zip(&wanted)
                    .take_while(|(is, wanted)| is == wanted);
                let (same, is, wanted) = (same.count(), is.len(), wanted.len());
                return format!("{is} bytes for {wanted}, of which the first {same} are right");
            }
        }
        // How many milliseconds an answer takes at [`SLOW_PORT`], and one to a
        // COMMIT.
        slow if slow.starts_with("slow ") => {
            let times = slow[5..].split_once(' ');
            let times =
                times.and_then(|(all, commits)| Some((all.parse().ok()?, commits.parse().ok()?)));
            let (all, commits) = times.unwrap_or_else(|| fail(slow));
            SLOW.answers.store(all, Ordering::Relaxed);
            SLOW.commits.store(commits, Ordering::Relaxed);
        }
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
        lock if lock.starts_with("lock ") => {
            let (file, error) = take(&lock[5..]);
            LOCKED.lock().unwrap().push(file);
            return error.to_string();
        }
        // The same, for a moment.
        lock if lock.starts_with("try ") => return take(&lock[4..]).1.to_string(),
        "let go" => LOCKED.lock().unwrap().clear(),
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

/// Takes a lock as a program of the server's own does, such as `ex 0 10 name`
/// for the first ten bytes. The other word for a kind is `sh`.
fn take(order: &str) -> (File, i32) {
    let words: Vec<&str> = order.split(' ').collect();
    let [kind, start, len, name] = words[..] else {
        fail(order)
    };
    let path = format!("{FILES}/{name}");
    let file = File::options().read(true).write(true).open(&path);
    let file = must(file, &path);
    let kind = if kind == "ex" { F_WRLCK } else { F_RDLCK };
    let range = [start, len].map(|number| number.parse().unwrap_or_else(|_| fail(order)));
    let error = record(&file, F_OFD_SETLK, kind, range.into());
    (file, error)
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
        Beside::again()
    }

    /// The same for a process that needs a connection of its own.
    pub fn again() -> Beside {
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

    /// Fails the test unless the file `name` has the lines `1` to `count` there.
    pub fn has_numbers(&mut self, name: &str, count: usize) {
        let answer = self.order(&format!("has {count} {name}"));
        if !answer.is_empty() {
            fail(format!("{name} at the server: {answer}"));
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
