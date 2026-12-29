//! Generic netlink. The controller resolves family names and numbers and
//! lists the requests each family understands.

mod ethtool;
mod fou;
mod wireguard;

#[cfg(feature = "ktest")]
pub(super) use wireguard::dump_of as dump_wireguard;

use abi::{Errno, Pod, Taskstats};
use cred::Capability;
use net::netlink::{
    flags as nlm, messages, AttributeWriter, Attributes, Body, Header, Message, Room, Writer,
    HEADER,
};

use super::request::{refuse, Answer, Asker, Dump, Result};
use crate::{mm::PAGE_SIZE, process, time};

/// The controller's own family, `GENL_ID_CTRL`, and the group in which it
/// would tell of new ones.
const CONTROLLER: u16 = 0x10;
const TASKSTATS: u16 = 0x11;
const NAME: &[u8] = b"nlctrl";
const TASK_NAME: &[u8] = b"TASKSTATS";
const VERSION: u8 = 2;
const TASK_VERSION: u8 = 1;
pub(super) const NOTIFY: u32 = 0x10;

const NEW_FAMILY: u8 = 1;
const GET_FAMILY: u8 = 3;
const GET_TASK: u8 = 1;
const NEW_TASK: u8 = 2;

/// `CTRL_ATTR_*`
const FAMILY_ID: u16 = 1;
const FAMILY_NAME: u16 = 2;
const FAMILY_VERSION: u16 = 3;
const HEADER_SIZE: u16 = 4;
const MOST_ATTRIBUTES: u16 = 5;
const OPERATIONS: u16 = 6;
const GROUPS: u16 = 7;
/// The last one there is, `CTRL_ATTR_OP`.
const LAST_ATTRIBUTE: u32 = 10;
/// `TASKSTATS_CMD_ATTR_DEREGISTER_CPUMASK`.
const LAST_TASK_ATTRIBUTE: u32 = 4;

const OPERATION_ID: u16 = 1;
const OPERATION_FLAGS: u16 = 2;
/// `GENL_*`: who may ask, and whether for one or for a list of all.
const ADMIN_ONLY: u32 = 0x1;
const CAN_DO: u32 = 0x2;
const CAN_DUMP: u32 = 0x4;
const HAS_POLICY: u32 = 0x8;
const UNS_ADMIN_PERM: u32 = 0x10;

const GROUP_NAME: u16 = 1;
const GROUP_ID: u16 = 2;

/// `struct genlmsghdr`.
struct GenericBody {
    command: u8,
    version: u8,
}

impl Body for GenericBody {
    const LEN: usize = 4;

    fn parse(bytes: &[u8]) -> GenericBody {
        GenericBody {
            command: bytes[0],
            version: bytes[1],
        }
    }

    fn emit(&self, out: &mut Room) {
        out.extend([self.command, self.version, 0, 0]);
    }
}

/// What the controller tells of a family.
struct Family {
    id: u16,
    name: &'static [u8],
    version: u8,
    /// The last attribute it knows.
    attributes: u32,
    /// Its requests, each with its `GENL_*`.
    operations: &'static [(u8, u32)],
}

static FAMILIES: [Family; 5] = [
    Family {
        id: CONTROLLER,
        name: NAME,
        version: VERSION,
        attributes: LAST_ATTRIBUTE,
        operations: &[(GET_FAMILY, CAN_DO | CAN_DUMP)],
    },
    Family {
        id: TASKSTATS,
        name: TASK_NAME,
        version: TASK_VERSION,
        attributes: LAST_TASK_ATTRIBUTE,
        operations: &[(GET_TASK, ADMIN_ONLY | CAN_DO)],
    },
    ethtool::FAMILY,
    fou::FAMILY,
    wireguard::FAMILY,
];

/// Describes a family and its requests.
fn family(writer: &mut Writer, header: Header, family: &&Family) -> bool {
    let body = GenericBody {
        command: NEW_FAMILY,
        version: VERSION,
    };
    writer.message(header, &body, |out: &mut AttributeWriter| {
        out.string(FAMILY_NAME, family.name);
        out.u16(FAMILY_ID, family.id);
        out.u32(FAMILY_VERSION, family.version.into());
        out.u32(HEADER_SIZE, 0);
        out.u32(MOST_ATTRIBUTES, family.attributes);
        out.nested(OPERATIONS, |out| {
            for (index, &(command, flags)) in (1..).zip(family.operations) {
                out.nested(index, |out| {
                    out.u32(OPERATION_ID, command.into());
                    out.u32(OPERATION_FLAGS, flags);
                });
            }
        });
        if family.id == CONTROLLER {
            out.nested(GROUPS, |out| {
                out.nested(1, |out| {
                    out.string(GROUP_NAME, b"notify");
                    out.u32(GROUP_ID, NOTIFY);
                });
            });
        }
    })
}

/// Wipes the keys in `message`, which was run.
pub(super) fn wipe_keys(message: &mut [u8]) {
    let ours = messages(message).any(|message| message.header.kind == wireguard::ID);
    let attributes = message.get_mut(HEADER + GenericBody::LEN..);
    if let Some(attributes) = attributes.filter(|_| ours) {
        wireguard::wipe_keys(attributes);
    }
}

#[inline(never)]
pub(super) fn request(
    net: &crate::namespace::Net,
    asker: &Asker,
    request: &Message,
) -> Result<Answer> {
    let header = request.header;
    if header.kind == ethtool::ID {
        return ethtool::request(net, asker, request);
    }
    if header.kind == fou::ID {
        return fou::request(net, asker, request);
    }
    if header.kind == wireguard::ID {
        return wireguard::request(net, asker, request);
    }
    if header.kind == TASKSTATS {
        return taskstats(asker, request);
    }
    if header.kind != CONTROLLER {
        return Err(Errno::ENOENT.into());
    }
    let (body, rest) = request.parse::<GenericBody>()?;
    if body.command != GET_FAMILY {
        return Err(Errno::EOPNOTSUPP.into());
    }
    let dump = header.flags & nlm::DUMP != 0;
    let reply = Header {
        kind: CONTROLLER,
        flags: if dump { nlm::MULTI } else { 0 },
        seq: header.seq,
        port: asker.port,
    };
    if dump {
        return Ok(Answer::Dump(Dump::new(
            reply,
            FAMILIES.iter().collect(),
            family,
        )));
    }
    let attributes = Attributes::new(rest);
    let found = match (attributes.u16(FAMILY_ID)?, attributes.string(FAMILY_NAME)) {
        (None, None) => return refuse(Errno::EINVAL, "Missing family id or name"),
        (_, Some(name)) => FAMILIES.iter().find(|family| family.name == name),
        (Some(id), None) => FAMILIES.iter().find(|family| family.id == id),
    };
    let found = found.ok_or(Errno::ENOENT)?;
    let mut writer = Writer::new(usize::MAX);
    family(&mut writer, reply, &found);
    Ok(Answer::Reply(writer.into_bytes()))
}

/// Whether the one who asks, and the one who made the socket, may administer
/// the network of the whole machine: `GENL_ADMIN_PERM`.
fn is_admin(asker: &Asker) -> bool {
    let opener = asker.rights.opener.as_ref();
    process::capable(Capability::NetAdmin)
        && opener.is_none_or(|opener| opener.capable(Capability::NetAdmin))
}

/// `TASKSTATS_CMD_GET` for one thread. There is no answer for a whole
/// process, and nobody is told of threads that end.
fn taskstats(asker: &Asker, request: &Message) -> Result<Answer> {
    const PID: u16 = 1;
    const STATS: u16 = 3;
    const AGGR_PID: u16 = 4;

    let (body, rest) = request.parse::<GenericBody>()?;
    if body.command != GET_TASK {
        return Err(Errno::EOPNOTSUPP.into());
    }
    if !is_admin(asker) {
        return Err(Errno::EPERM.into());
    }
    let pid = Attributes::new(rest).u32(PID)?.ok_or(Errno::EOPNOTSUPP)?;
    let stats = stats_of(pid).ok_or(Errno::ESRCH)?;
    let reply = Header {
        kind: TASKSTATS,
        flags: 0,
        seq: request.header.seq,
        port: asker.port,
    };
    let mut writer = Writer::new(usize::MAX);
    writer.message(
        reply,
        &GenericBody {
            command: NEW_TASK,
            version: TASK_VERSION,
        },
        |out| {
            out.nested(AGGR_PID, |out| {
                out.u32(PID, pid);
                out.bytes(STATS, stats.as_bytes());
            });
        },
    );
    Ok(Answer::Reply(writer.into_bytes()))
}

/// What the thread that the caller knows as `pid` used. Nobody measures how
/// long threads wait or adds up their memory over time, so those stay zero.
fn stats_of(pid: u32) -> Option<Taskstats> {
    let task = process::named(pid as i32).and_then(process::find_thread)?;
    let thread = task.user()?;
    let usage = thread.usage(&task);
    let io = usage.events.io;
    let cred = thread.own_cred();
    let names = process::user_ns();
    let parent = thread.process().parent();
    let elapsed = time::now().saturating_duration_since(thread.started);
    let started = time::realtime().saturating_sub(elapsed);
    let comm = thread.comm();

    let mut stats = Taskstats {
        version: Taskstats::VERSION,
        ac_nice: task.nice() as i8,
        ac_sched: task.scheduling().policy.number() as u8,
        ac_uid: names.shown_uid(cred.uid),
        ac_gid: names.shown_gid(cred.gid),
        ac_pid: pid,
        ac_ppid: parent.map_or(0, |parent| process::shown(parent.pid())) as u32,
        ac_btime: started.as_secs() as u32,
        ac_etime: elapsed.as_micros() as u64,
        ac_utime: usage.time.user / 1000,
        ac_stime: usage.time.system / 1000,
        ac_minflt: usage.events.faults.minor,
        ac_majflt: usage.events.faults.major,
        hiwater_rss: usage.most_resident * (PAGE_SIZE as u64 / 1024),
        read_char: io.read,
        write_char: io.written,
        read_syscalls: io.reads,
        write_syscalls: io.writes,
        read_bytes: io.disk_read,
        write_bytes: io.disk_written,
        cancelled_write_bytes: io.cancelled,
        nvcsw: usage.events.switches.voluntary,
        nivcsw: usage.events.switches.involuntary,
        ..Taskstats::zeroed()
    };
    stats.ac_comm[..comm.len()].copy_from_slice(&comm);
    Some(stats)
}
