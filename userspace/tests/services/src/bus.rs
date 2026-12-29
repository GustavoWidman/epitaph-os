//! Speak directly to PID 1. In particular, never register with a bus daemon
//! or subscribe before waiting for signals.

use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::time::Duration;

use dbus::auth::{Client, External, Status};
use dbus::Value::{Array, DictEntry, ObjectPath, String as Str, Variant, I32, U32};
use dbus::{field, Header, Kind, Limits, Message, Value};

const SOCKET: &str = "/run/systemd/private";
pub const ROOT: &str = "/org/freedesktop/systemd1";
pub const MANAGER: &str = "org.freedesktop.systemd1.Manager";
const UNIT: &str = "org.freedesktop.systemd1.Unit";
const PROPERTIES: &str = "org.freedesktop.DBus.Properties";

pub fn string(text: &str) -> Value {
    Str(text.into())
}

fn protocol(e: dbus::Error) -> io::Error {
    io::Error::other(format!("D-Bus: {e:?}"))
}

pub struct Peer(UnixStream);

impl Peer {
    pub fn connect() -> io::Result<Self> {
        let mut socket = UnixStream::connect(SOCKET)?;
        socket.set_read_timeout(Some(Duration::from_secs(3)))?;
        let mut client = Client::new(External::Peer, true);
        let mut step = client.feed(&[]).map_err(protocol)?;
        loop {
            socket.write_all(&step.send)?;
            if let Status::Ready { unix_fd } = step.status {
                assert!(unix_fd);
                return Ok(Self(socket));
            }
            let mut byte = [0];
            socket.read_exact(&mut byte)?;
            step = client.feed(&byte).map_err(protocol)?;
        }
    }

    pub fn receive(&mut self) -> io::Result<Message> {
        let limits = Limits {
            max_message: 4 * 1024 * 1024,
            max_fds: 0,
        };
        let mut bytes = vec![0; 16];
        self.0.read_exact(&mut bytes)?;
        let (_, length) = Header::lengths(&bytes, limits).map_err(protocol)?;
        bytes.resize(length, 0);
        self.0.read_exact(&mut bytes[16..])?;
        let message = Message::parse(&bytes, limits).map_err(protocol)?;
        assert_eq!(
            message.header.field(field::SENDER),
            Some(&string("org.freedesktop.systemd1"))
        );
        Ok(message)
    }

    pub fn call(&mut self, call: Message) -> io::Result<Message> {
        self.0
            .write_all(&call.encode(Limits::default()).map_err(protocol)?)?;
        self.reply(&call)
    }

    fn reply(&mut self, call: &Message) -> io::Result<Message> {
        loop {
            let reply = self.receive()?;
            if reply.header.kind != Kind::Signal {
                assert_eq!(
                    reply.header.field(field::REPLY_SERIAL),
                    Some(&U32(call.header.serial))
                );
                return Ok(reply);
            }
        }
    }

    fn completed(&mut self, job: &Value, unit: &str) -> io::Result<()> {
        loop {
            let message = self.receive()?;
            assert_eq!(message.header.kind, Kind::Signal);
            if message.header.field(field::MEMBER) == Some(&string("JobRemoved")) {
                if let [U32(_), path, name, result] = message.body.as_slice() {
                    if path == job {
                        assert_eq!(name, &string(unit));
                        assert_eq!(result, &string("done"));
                        return Ok(());
                    }
                }
            }
        }
    }
}

fn active(dict: &Value) -> Option<&str> {
    let Array(_, entries) = dict else { return None };
    entries.iter().find_map(|entry| {
        let DictEntry(pair) = entry else { return None };
        let (Str(key), Variant(value)) = pair.as_ref() else {
            return None;
        };
        let Str(state) = value.as_ref() else {
            return None;
        };
        (key == "ActiveState").then_some(state.as_str())
    })
}

pub fn run(unit: &str, masked: &str) -> io::Result<()> {
    check_framing()?;
    let mut peer = Peer::connect()?;
    let mut observer = Peer::connect()?;
    // Wait for PID 1 to process the observer's BEGIN before submitting work.
    let ping = Message::method_call(1, ROOT, "Ping").interface("org.freedesktop.DBus.Peer");
    assert_eq!(observer.call(ping)?.header.kind, Kind::MethodReturn);
    let method = |serial, name| Message::method_call(serial, ROOT, name).interface(MANAGER);
    let start =
        |serial, name| method(serial, "StartUnit").body(vec![string(name), string("replace")]);
    let reply = peer.call(start(1, unit))?;
    let [job @ ObjectPath(_)] = reply.body.as_slice() else {
        return Err(io::Error::other(format!("StartUnit: {reply:?}")));
    };
    peer.completed(job, unit)?;
    observer.completed(job, unit)?;

    let reply = peer.call(method(2, "GetUnit").body(vec![string(unit)]))?;
    let [ObjectPath(path)] = reply.body.as_slice() else {
        return Err(io::Error::other(format!("GetUnit: {reply:?}")));
    };
    let get = Message::method_call(3, path, "GetAll")
        .interface(PROPERTIES)
        .body(vec![string("")]);
    let all = peer.call(get)?;
    assert_eq!(all.body.first().and_then(active), Some("active"));
    let kill = method(4, "KillUnit").body(vec![string(unit), string("main"), I32(15)]);
    assert_eq!(peer.call(kill)?.header.kind, Kind::MethodReturn);
    loop {
        let message = observer.receive()?;
        assert_eq!(message.header.kind, Kind::Signal);
        if message.header.field(field::MEMBER) == Some(&string("PropertiesChanged"))
            && message.header.field(field::PATH) == Some(&ObjectPath(path.clone()))
        {
            if let [Str(i), values, _] = message.body.as_slice() {
                if i == UNIT && matches!(active(values), Some("inactive" | "failed")) {
                    break;
                }
            }
        }
    }
    let reply = peer.call(start(5, masked))?;
    assert_eq!(reply.header.kind, Kind::Error);
    assert_eq!(
        reply.header.field(field::ERROR_NAME),
        Some(&string("org.freedesktop.systemd1.UnitMasked"))
    );
    Ok(())
}

/// Starts a target and prints how many services of a slice have a control
/// group when the answer comes.
pub fn answered(target: &str, slice: &str) -> io::Result<()> {
    let mut peer = Peer::connect()?;
    let call = Message::method_call(1, ROOT, "StartUnit")
        .interface(MANAGER)
        .body(vec![string(target), string("replace")]);
    let reply = peer.call(call)?;
    let started = std::fs::read_dir(slice).map_or(0, |groups| {
        let names = groups.flatten().map(|group| group.file_name());
        names
            .filter(|name| name.to_string_lossy().ends_with(".service"))
            .count()
    });
    let [job @ ObjectPath(_)] = reply.body.as_slice() else {
        return Err(io::Error::other(format!("StartUnit: {reply:?}")));
    };
    peer.completed(job, target)?;
    println!("{started}");
    Ok(())
}

pub fn denied() -> io::Result<()> {
    match UnixStream::connect(SOCKET) {
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => Ok(()),
        Err(e) => Err(e),
        Ok(_) => Err(io::Error::other("non-root connection accepted")),
    }
}

/// A negotiated but unused descriptor must be closed at the end of its
/// message. Split the fixed header across writes and follow with a bad one.
fn check_framing() -> io::Result<()> {
    let mut peer = Peer::connect()?;
    let (mut reader, writer) = UnixStream::pair()?;
    reader.set_read_timeout(Some(Duration::from_secs(3)))?;
    let ping = Message::method_call(1, ROOT, "Ping")
        .interface("org.freedesktop.DBus.Peer")
        .unix_fds(1)
        .encode(Limits {
            max_fds: 1,
            ..Limits::default()
        })
        .map_err(protocol)?;
    super::send_fd(&peer.0, &ping[..1], writer.as_raw_fd())?;
    drop(writer);
    peer.0.write_all(&ping[1..])?;
    assert_eq!(peer.receive()?.header.kind, Kind::MethodReturn);
    assert_eq!(reader.read(&mut [0])?, 0);
    peer.0.write_all(&[0; 16])?;
    match peer.0.read(&mut [0]) {
        Ok(0) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::ConnectionReset => Ok(()),
        _ => Err(io::Error::other("malformed D-Bus frame accepted")),
    }
}

pub fn properties(values: Vec<(&str, Value)>) -> Value {
    Array(
        "(sv)".into(),
        values
            .into_iter()
            .map(|(key, value)| Value::Struct(vec![string(key), Variant(Box::new(value))]))
            .collect(),
    )
}

/// Run the script as a oneshot. Its exit completes the job and releases the
/// unit. In particular, the start reply alone says nothing about its success.
pub fn transient(in_slice: bool) -> io::Result<()> {
    let mut peer = Peer::connect()?;
    let name = if in_slice {
        "transient-slice.service"
    } else {
        "transient.service"
    };
    let slice = "batch-work.slice";
    let mut settings = vec![("Type", string("oneshot"))];
    let mut aux = Vec::new();
    let script = if in_slice {
        settings.push(("Slice", string(slice)));
        aux.push(Value::Struct(vec![
            string(slice),
            properties(vec![("MemoryMax", Value::U64(64 << 20))]),
        ]));
        "cat /proc/self/cgroup > /run/transient-group && cat /sys/fs/cgroup/batch.slice/batch-work.slice/memory.max > /run/transient-limit"
    } else {
        "test -f /run/systemd/transient/transient.service && echo ran > /run/transient-result"
    };
    let argv = Array(
        "s".into(),
        vec![string("/bin/sh"), string("-c"), string(script)],
    );
    let command = Value::Struct(vec![string("/bin/sh"), argv, Value::Bool(false)]);
    settings.push(("ExecStart", Array("(sasb)".into(), vec![command])));
    let call = Message::method_call(1, ROOT, "StartTransientUnit")
        .interface(MANAGER)
        .body(vec![
            string(name),
            string("replace"),
            properties(settings),
            Array("(sa(sv))".into(), aux),
        ]);
    let reply = peer.call(call)?;
    let [job @ ObjectPath(_)] = reply.body.as_slice() else {
        return Err(io::Error::other(format!("StartTransientUnit: {reply:?}")));
    };
    peer.completed(job, name)?;
    removed(&mut peer, name)
}

fn removed(peer: &mut Peer, name: &str) -> io::Result<()> {
    loop {
        let message = peer.receive()?;
        if message.header.field(field::MEMBER) == Some(&string("UnitRemoved"))
            && message.body.first() == Some(&string(name))
        {
            assert!(matches!(message.body.get(1), Some(ObjectPath(_))));
            break;
        }
    }
    assert!(!std::fs::exists(format!("/run/systemd/transient/{name}"))?);
    Ok(())
}

pub fn set_properties() -> io::Result<()> {
    let call = Message::method_call(1, ROOT, "SetUnitProperties")
        .interface(MANAGER)
        .body(vec![
            string("adjust.service"),
            Value::Bool(true),
            properties(vec![("MemoryMax", Value::U64(32 << 20))]),
        ]);
    let reply = Peer::connect()?.call(call)?;
    if reply.header.kind != Kind::MethodReturn {
        return Err(io::Error::other(format!("SetUnitProperties: {reply:?}")));
    }
    Ok(())
}

/// The client stays outside the scope so it can check the child's exit
/// and the manager's final broadcast on the same connection.
pub fn scope(mode: &str) -> io::Result<()> {
    use std::os::unix::process::ExitStatusExt;
    use std::process::Command;

    let mut peer = Peer::connect()?;
    let name = "test-1.scope";
    let slice = "test-1.slice";
    let path = "/test.slice/test-1.slice";
    let sleeper = || Command::new("/bin/sleep").arg("60").spawn();
    let mut child = sleeper()?;
    let pid = child.id();
    let mut settings = vec![
        ("Slice", string(slice)),
        ("Delegate", Value::Bool(mode == "attach")),
    ];
    if mode == "scope-pidfd" {
        settings.push(("PIDFDs", Array("h".into(), vec![Value::UnixFd(0)])));
    } else {
        settings.push(("PIDs", Array("u".into(), vec![U32(pid)])));
    }
    let aux = Value::Struct(vec![
        string(slice),
        properties(vec![("MemoryMax", Value::U64(64 << 20))]),
    ]);
    let method = |serial, member| Message::method_call(serial, ROOT, member).interface(MANAGER);
    let start = method(1, "StartTransientUnit").body(vec![
        string(name),
        string("replace"),
        properties(settings),
        Array("(sa(sv))".into(), vec![aux]),
    ]);
    let reply = if mode == "scope-pidfd" {
        let call = start.unix_fds(1);
        let bytes = call
            .encode(Limits {
                max_fds: 1,
                ..Limits::default()
            })
            .map_err(protocol)?;
        let fd =
            cases::supervise::pidfd_open(pid as i32, 0).map_err(io::Error::from_raw_os_error)?;
        let sent = super::send_fd(&peer.0, &bytes[..1], fd);
        cases::supervise::close(fd);
        sent?;
        peer.0.write_all(&bytes[1..])?;
        peer.reply(&call)?
    } else {
        peer.call(start)?
    };
    let [job @ ObjectPath(_)] = reply.body.as_slice() else {
        return Err(io::Error::other(format!("StartTransientUnit: {reply:?}")));
    };
    peer.completed(job, name)?;
    let group = |pid| std::fs::read_to_string(format!("/proc/{pid}/cgroup"));
    assert_eq!(group(pid)?.trim(), format!("0::{path}/{name}"));
    let limit = std::fs::read_to_string(format!("/sys/fs/cgroup{path}/memory.max"))?;
    assert_eq!(limit.trim(), "67108864");
    if mode == "scope" {
        let status = Command::new("systemctl").args(["status", name]).output()?;
        assert!(status.status.success());
        assert!(String::from_utf8_lossy(&status.stdout).contains(&format!("{path}/{name}")));
        let tasks = Command::new("systemctl")
            .args(["show", "-P", "TasksCurrent", name])
            .output()?;
        assert_eq!(String::from_utf8_lossy(&tasks.stdout).trim(), "1");
    }
    let mut extra = None;
    if mode == "attach" {
        let other = sleeper()?;
        let call = method(2, "AttachProcessesToUnit").body(vec![
            string(name),
            string("/worker"),
            Array("u".into(), vec![U32(other.id())]),
        ]);
        let reply = peer.call(call)?;
        assert_eq!(reply.header.kind, Kind::MethodReturn, "{reply:?}");
        assert_eq!(
            group(other.id())?.trim(),
            format!("0::{path}/{name}/worker")
        );
        extra = Some(other);
    }
    let reply = peer.call(method(3, "StopUnit").body(vec![string(name), string("replace")]))?;
    let [job @ ObjectPath(_)] = reply.body.as_slice() else {
        return Err(io::Error::other(format!("StopUnit: {reply:?}")));
    };
    peer.completed(job, name)?;
    assert_eq!(child.wait()?.signal(), Some(15));
    if let Some(mut other) = extra {
        assert_eq!(other.wait()?.signal(), Some(15));
    }
    removed(&mut peer, name)
}
