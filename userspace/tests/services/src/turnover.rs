//! What a manager has to do as well after a month as on its first day:
//! `peer turnover <kind> <rounds>` has units of one kind come and go, each with
//! a name of its own, and compares the units there are and the memory of the
//! manager at rest. From [`LONG`] rounds on it also compares the time of a round
//! early and late.

use std::ffi::{c_char, c_int, c_ulong, c_void, CString};
use std::fs;
use std::io::{self, Write};
use std::os::unix::net::UnixStream;
use std::process::{Command, Stdio};
use std::ptr::null;
use std::time::{Duration, Instant};

use dbus::Value::{Array, ObjectPath, String as Str, Struct, U32};
use dbus::{field, Message, Value};

use super::bus::{properties, string, Peer, MANAGER, ROOT};
use super::crowd::{ensure, memory, systemctl};

unsafe extern "C" {
    fn mount(
        what: *const c_char,
        place: *const c_char,
        kind: *const c_char,
        flags: c_ulong,
        data: *const c_void,
    ) -> c_int;
    fn umount2(place: *const c_char, flags: c_int) -> c_int;
}

/// KiB that the manager may grow by between the rounds that are compared.
const GROWTH: u64 = 256;

/// How many rounds it takes to compare times. A machine that others share can be
/// twice as slow a second later, which the median of a short run follows.
const LONG: usize = 1000;

pub fn run(kind: &str, rounds: &str) -> io::Result<()> {
    let rounds: usize = rounds.parse().map_err(io::Error::other)?;
    let round = match kind {
        "services" => service,
        "scopes" => scope,
        "mounts" => filesystem,
        "instances" => instance,
        "streams" => stream,
        _ => return Err(io::ErrorKind::InvalidInput.into()),
    };
    let mut peer = Peer::connect()?;
    let mut run = |from: usize, to: usize| -> io::Result<Duration> {
        let mut times = Vec::new();
        for number in from..to {
            let start = Instant::now();
            round(&mut peer, number)?;
            times.push(start.elapsed());
        }
        // One that something else on the machine held up does not count.
        times.sort_unstable();
        Ok(times[times.len() / 2])
    };
    // Its tables and its allocator take what they need in the first rounds.
    let part = rounds / 5;
    run(0, part)?;
    let (units, before) = at_rest()?;
    let early = run(part, 2 * part)?;
    run(2 * part, 4 * part)?;
    let late = run(4 * part, 5 * part)?;
    let (left, after) = at_rest()?;
    let grown = after.saturating_sub(before);
    println!("{kind}: {early:?} a round, then {late:?}, {before} KiB, then {grown} KiB more");
    ensure(left == units, || format!("{units} units became {left}"))?;
    ensure(grown < GROWTH, || format!("{grown} KiB more"))?;
    let is_steady = late < early * 3 / 2 + Duration::from_micros(200);
    ensure(rounds < LONG || is_steady, || {
        format!("a round took {early:?}, then {late:?}")
    })
}

/// How many units and how much memory the manager has once it has answered two
/// small questions: it lets go of what it did for the last one with the next.
fn at_rest() -> io::Result<(usize, u64)> {
    const LIST: &str = "list-units --all --plain --no-legend";
    systemctl(LIST)?;
    Ok((systemctl(LIST)?.lines().count(), memory()?))
}

fn method(name: &str, body: Vec<Value>) -> Message {
    Message::method_call(1, ROOT, name)
        .interface(MANAGER)
        .body(body)
}

/// Asks for a job and returns its result.
fn job(peer: &mut Peer, call: Message) -> io::Result<String> {
    let reply = peer.call(call)?;
    let [job @ ObjectPath(_)] = reply.body.as_slice() else {
        return Err(io::Error::other(format!("{reply:?}")));
    };
    let removed = signal(peer, "JobRemoved", 1, job)?;
    match removed.body.last() {
        Some(Str(result)) => Ok(result.clone()),
        _ => Err(io::ErrorKind::InvalidData.into()),
    }
}

/// Waits for a signal whose argument number `at` is `value`.
fn signal(peer: &mut Peer, member: &str, at: usize, value: &Value) -> io::Result<Message> {
    loop {
        let message = peer.receive()?;
        if message.header.field(field::MEMBER) == Some(&string(member))
            && message.body.get(at) == Some(value)
        {
            return Ok(message);
        }
    }
}

fn start_transient(
    peer: &mut Peer,
    name: &str,
    mut settings: Vec<(&str, Value)>,
) -> io::Result<String> {
    settings.push(("CollectMode", string("inactive-or-failed")));
    let none = Array("(sa(sv))".into(), Vec::new());
    let body = vec![string(name), string("replace"), properties(settings), none];
    job(peer, method("StartTransientUnit", body))
}

/// A command as `systemd-run --collect --wait` runs it. Every other one fails.
fn service(peer: &mut Peer, number: usize) -> io::Result<()> {
    let name = format!("turnover-{number}.service");
    let (program, wanted) = match number % 2 {
        0 => ("/bin/true", "done"),
        _ => ("/bin/false", "failed"),
    };
    let arguments = Array("s".into(), vec![string(program)]);
    let command = Struct(vec![string(program), arguments, Value::Bool(false)]);
    let settings = vec![
        ("Type", string("oneshot")),
        ("LogRateLimitBurst", U32(5)),
        ("ExecStart", Array("(sasb)".into(), vec![command])),
    ];
    let result = start_transient(peer, &name, settings)?;
    ensure(result == wanted, || format!("{name}: {result}"))?;
    signal(peer, "UnitRemoved", 0, &string(&name)).map(drop)
}

/// A container's processes, which somebody else starts and ends.
fn scope(peer: &mut Peer, number: usize) -> io::Result<()> {
    let name = format!("turnover-{number}.scope");
    let mut child = Command::new("/bin/cat").stdin(Stdio::piped()).spawn()?;
    let pids = Array("u".into(), vec![U32(child.id())]);
    let result = start_transient(peer, &name, vec![("PIDs", pids)])?;
    ensure(result == "done", || format!("{name}: {result}"))?;
    drop(child.stdin.take());
    child.wait()?;
    signal(peer, "UnitRemoved", 0, &string(&name)).map(drop)
}

/// A filesystem that somebody else mounts for a while.
fn filesystem(peer: &mut Peer, number: usize) -> io::Result<()> {
    let place = format!("/run/turnover{number}");
    let unit = string(&format!("run-turnover{number}.mount"));
    let done = |result: c_int| match result {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    };
    fs::create_dir(&place)?;
    let path = CString::new(place.as_str())?;
    let kind = c"tmpfs".as_ptr();
    // SAFETY: the strings outlive the calls.
    done(unsafe { mount(kind, path.as_ptr(), kind, 0, null()) })?;
    signal(peer, "UnitNew", 0, &unit)?;
    // SAFETY: as above.
    done(unsafe { umount2(path.as_ptr(), 0) })?;
    signal(peer, "UnitRemoved", 0, &unit)?;
    fs::remove_dir(&place)
}

/// An instance that has nothing to do.
fn instance(peer: &mut Peer, number: usize) -> io::Result<()> {
    let name = string(&format!("turnover@{number}.service"));
    let call = method("StartUnit", vec![name.clone(), string("replace")]);
    let result = job(peer, call)?;
    ensure(result == "done", || format!("{name:?}: {result}"))?;
    signal(peer, "UnitRemoved", 0, &name).map(drop)
}

/// The output of a program of its own name.
fn stream(peer: &mut Peer, number: usize) -> io::Result<()> {
    let mut stream = UnixStream::connect("/run/systemd/journal/stdout")?;
    write!(stream, "turnover{number}\n\n6\n0\n0\n0\n0\nhere\n")?;
    drop(stream);
    let ping = Message::method_call(1, ROOT, "Ping").interface("org.freedesktop.DBus.Peer");
    peer.call(ping).map(drop)
}
