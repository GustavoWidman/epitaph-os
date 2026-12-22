//! The `io.systemd.UserDatabase` Varlink interface for the users of services
//! with `DynamicUser=`. The NSS module of systemd asks at each socket in
//! `/run/systemd/userdb` for the users and groups that no file has.

use super::{
    encode_error, encode_reply, error_dispatch, invalid_parameter, Dispatch, Reply, Request,
};
use crate::dynamic::DynamicUsers;
use crate::json::Value;

/// What the callers know this database by, which is the name of its socket.
const SERVICE: &str = "io.systemd.DynamicUser";
pub const SOCKET: &str = "/run/systemd/userdb/io.systemd.DynamicUser";
pub const INTERFACE: &str = "io.systemd.UserDatabase";

const EXPECTED_MORE: &str = "org.varlink.service.ExpectedMore";
const NO_RECORD: &str = "io.systemd.UserDatabase.NoRecordFound";
const BAD_SERVICE: &str = "io.systemd.UserDatabase.BadService";
const CONFLICT: &str = "io.systemd.UserDatabase.ConflictingRecordFound";

pub(super) const IDL: &str = "\
interface io.systemd.UserDatabase

method GetUserRecord(uid: ?int, userName: ?string, service: string) -> (record: object, incomplete: ?bool)

method GetGroupRecord(gid: ?int, groupName: ?string, service: string) -> (record: object, incomplete: ?bool)

method GetMemberships(userName: ?string, groupName: ?string, service: string) -> (userName: string, groupName: string)

error NoRecordFound ()
error BadService ()
error ServiceNotAvailable ()
error ConflictingRecordFound ()
error EnumerationNotSupported ()
error NonMatchingRecordFound ()
";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Method {
    User,
    Group,
    Memberships,
}

impl Method {
    fn record(self, name: &str, id: u32) -> Value {
        let text = |text: &str| Value::String(text.to_string());
        let id = Value::Unsigned(id.into());
        let mut fields = match self {
            Method::User => vec![
                ("userName", text(name)),
                ("uid", id.clone()),
                ("gid", id),
                ("realName", text("Dynamic User")),
                ("homeDirectory", text("/")),
                ("shell", text("/sbin/nologin")),
                ("locked", Value::Bool(true)),
            ],
            _ => vec![
                ("groupName", text(name)),
                ("description", text("Dynamic Group")),
                ("gid", id),
            ],
        };
        fields.push(("service", text(SERVICE)));
        fields.push(("disposition", text("dynamic")));
        object(vec![("record", object(fields))])
    }
}

fn object(fields: Vec<(&str, Value)>) -> Value {
    let fields = fields.into_iter();
    Value::Object(fields.map(|(key, it)| (key.to_string(), it)).collect())
}

/// Answers a call of this interface. `None` if it is of another one.
pub fn dispatch(request: &Request, users: &DynamicUsers) -> Option<Dispatch> {
    let (method, names) = match request.method.strip_prefix("io.systemd.UserDatabase.")? {
        "GetUserRecord" => (Method::User, ["userName", "uid"]),
        "GetGroupRecord" => (Method::Group, ["groupName", "gid"]),
        "GetMemberships" => (Method::Memberships, ["userName", "groupName"]),
        _ => return None,
    };
    if request.upgrade {
        return Some(Dispatch::Close);
    }
    let (mut service, mut name, mut id) = (None, None, None);
    for (key, value) in &request.parameters {
        match (key.as_str(), value) {
            ("service", Value::String(value)) => service = Some(value.as_str()),
            (key, Value::Null) if names.contains(&key) => {}
            (key, Value::String(value)) if key == names[0] => name = Some(value.as_str()),
            (key, Value::String(_)) if key == names[1] && method == Method::Memberships => {}
            (key, Value::Unsigned(value)) if key == names[1] && method != Method::Memberships => {
                match u32::try_from(*value) {
                    Ok(value) => id = Some(value),
                    Err(_) => return Some(invalid_parameter(request, key)),
                }
            }
            (key, _) => return Some(invalid_parameter(request, key)),
        }
    }
    let refuse = |error| Some(error_dispatch(request, error, None));
    match service {
        None => return Some(invalid_parameter(request, "service")),
        Some(SERVICE) => {}
        Some(_) => return refuse(BAD_SERVICE),
    }
    // A dynamic user is in no group but its own.
    if method == Method::Memberships {
        return refuse(NO_RECORD);
    }
    let found = match (id, name) {
        (Some(id), _) => users.name(id).map(|found| (found, id)),
        (None, Some(name)) => users.id(name).map(|id| (name, id)),
        (None, None) => return Some(all(request, method, users)),
    };
    let Some((found, id)) = found else {
        return refuse(NO_RECORD);
    };
    if name.is_some_and(|name| name != found) {
        return refuse(CONFLICT);
    }
    Some(reply(
        request,
        encode_reply(method.record(found, id), false),
    ))
}

fn all(request: &Request, method: Method, users: &DynamicUsers) -> Dispatch {
    if !request.more {
        return error_dispatch(request, EXPECTED_MORE, None);
    }
    let mut left = users.iter().count();
    if left == 0 {
        return reply(request, encode_error(NO_RECORD, None));
    }
    let mut bytes = Vec::new();
    for (name, id) in users.iter() {
        left -= 1;
        bytes.extend(encode_reply(method.record(name, id), left > 0));
    }
    reply(request, bytes)
}

fn reply(request: &Request, bytes: Vec<u8>) -> Dispatch {
    if request.oneway {
        return Dispatch::NoReply;
    }
    Dispatch::Reply(Reply {
        bytes,
        subscribe: false,
    })
}
