//! The `io.systemd.ManagedOOM` Varlink interface, independent of I/O.
//!
//! Speaks NUL-terminated JSON frames as `systemd-oomd` expects on
//! `/run/systemd/io.systemd.ManagedOOM`, together with the introspection
//! methods of `org.varlink.service`.

pub mod describe;
pub mod users;

use std::collections::HashSet;
use std::fmt;

use super::{Active, Manager, UnitId};
use crate::config::resources::ManagedOomMode;
use crate::config::{Load, Unit};
use crate::json::{self, Value};
use crate::load::Files;
use crate::name::Name;
use crate::value::INFINITY;

pub const SOCKET: &str = "/run/systemd/io.systemd.ManagedOOM";
pub const INPUT_MAX: usize = 64 * 1024;
pub const OUTPUT_MAX: usize = 1024 * 1024;

pub const MANAGED_OOM_INTERFACE: &str = "io.systemd.ManagedOOM";
pub const SERVICE_INTERFACE: &str = "org.varlink.service";

pub const SUBSCRIBE_METHOD: &str = "io.systemd.ManagedOOM.SubscribeManagedOOMCGroups";
pub const GET_INFO_METHOD: &str = "org.varlink.service.GetInfo";
pub const GET_INTERFACE_DESCRIPTION_METHOD: &str = "org.varlink.service.GetInterfaceDescription";

pub const OOMD_UNIT: &str = "systemd-oomd.service";

pub const ERROR_INTERFACE_NOT_FOUND: &str = "org.varlink.service.InterfaceNotFound";
pub const ERROR_METHOD_NOT_FOUND: &str = "org.varlink.service.MethodNotFound";
pub const ERROR_INVALID_PARAMETER: &str = "org.varlink.service.InvalidParameter";
pub const ERROR_PERMISSION_DENIED: &str = "org.varlink.service.PermissionDenied";
pub const ERROR_SUBSCRIPTION_TAKEN: &str = "io.systemd.ManagedOOM.SubscriptionTaken";

const MANAGED_OOM_PROPERTIES: [&str; 3] =
    ["ManagedOOMSwap", "ManagedOOMMemoryPressure", "OOMRules"];

const MANAGED_OOM_IDL: &str = "\
interface io.systemd.ManagedOOM

type ManagedOOMMode (auto, kill)

type ControlGroup (
        mode: ManagedOOMMode,
        path: string,
        property: string,
        limit: ?int,
        duration: ?int,
        rules: ?[]string
)

method SubscribeManagedOOMCGroups() -> (cgroups: []ControlGroup)

error SubscriptionTaken ()
";

const SERVICE_IDL: &str = "\
interface org.varlink.service

method GetInfo() -> (
        vendor: string,
        product: string,
        version: string,
        url: string,
        interfaces: []string
)

method GetInterfaceDescription(interface: string) -> (description: string)

error InterfaceNotFound (interface: string)
error MethodNotFound (method: string)
error MethodNotImplemented (method: string)
error InvalidParameter (parameter: string)
error PermissionDenied ()
error ExpectedMore ()
";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProtocolError {
    TooLarge,
    Truncated,
    InvalidUtf8,
    InvalidJson,
    Malformed,
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProtocolError::TooLarge => f.write_str("varlink message exceeds size limit"),
            ProtocolError::Truncated => f.write_str("truncated varlink message at EOF"),
            ProtocolError::InvalidUtf8 => f.write_str("varlink message is not valid UTF-8"),
            ProtocolError::InvalidJson => f.write_str("varlink message is not valid JSON"),
            ProtocolError::Malformed => f.write_str("malformed varlink request object"),
        }
    }
}

impl std::error::Error for ProtocolError {}

/// A decoded incoming Varlink method call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    pub method: String,
    pub parameters: Vec<(String, Value)>,
    pub more: bool,
    pub oneway: bool,
    pub upgrade: bool,
}

impl Request {
    /// Parses one Varlink request JSON message (without its trailing NUL).
    pub fn parse(bytes: &[u8]) -> Result<Request, ProtocolError> {
        let text = std::str::from_utf8(bytes).map_err(|_| ProtocolError::InvalidUtf8)?;
        let Value::Object(entries) = json::parse(text).map_err(|_| ProtocolError::InvalidJson)?
        else {
            return Err(ProtocolError::Malformed);
        };
        let mut method: Option<String> = None;
        let mut parameters: Option<Vec<(String, Value)>> = None;
        let mut more: Option<bool> = None;
        let mut oneway: Option<bool> = None;
        let mut upgrade: Option<bool> = None;

        for (key, value) in entries {
            match key.as_str() {
                "method" => {
                    if method.is_some() {
                        return Err(ProtocolError::Malformed);
                    }
                    let Value::String(name) = value else {
                        return Err(ProtocolError::Malformed);
                    };
                    if name.is_empty() {
                        return Err(ProtocolError::Malformed);
                    }
                    method = Some(name);
                }
                "parameters" => {
                    if parameters.is_some() {
                        return Err(ProtocolError::Malformed);
                    }
                    match value {
                        Value::Null => parameters = Some(Vec::new()),
                        Value::Object(items) => {
                            let mut seen = HashSet::with_capacity(items.len());
                            for (param, _) in &items {
                                if !seen.insert(param.as_str()) {
                                    return Err(ProtocolError::Malformed);
                                }
                            }
                            parameters = Some(items);
                        }
                        _ => return Err(ProtocolError::Malformed),
                    }
                }
                "more" => {
                    if more.is_some() {
                        return Err(ProtocolError::Malformed);
                    }
                    let Value::Bool(flag) = value else {
                        return Err(ProtocolError::Malformed);
                    };
                    more = Some(flag);
                }
                "oneway" => {
                    if oneway.is_some() {
                        return Err(ProtocolError::Malformed);
                    }
                    let Value::Bool(flag) = value else {
                        return Err(ProtocolError::Malformed);
                    };
                    oneway = Some(flag);
                }
                "upgrade" => {
                    if upgrade.is_some() {
                        return Err(ProtocolError::Malformed);
                    }
                    let Value::Bool(flag) = value else {
                        return Err(ProtocolError::Malformed);
                    };
                    upgrade = Some(flag);
                }
                _ => return Err(ProtocolError::Malformed),
            }
        }

        let Some(method) = method else {
            return Err(ProtocolError::Malformed);
        };
        let more = more.unwrap_or(false);
        let oneway = oneway.unwrap_or(false);
        let upgrade = upgrade.unwrap_or(false);
        if usize::from(more) + usize::from(oneway) + usize::from(upgrade) > 1 {
            return Err(ProtocolError::Malformed);
        }

        Ok(Request {
            method,
            parameters: parameters.unwrap_or_default(),
            more,
            oneway,
            upgrade,
        })
    }
}

/// Bounded accumulator for NUL-terminated Varlink frames on a stream socket.
#[derive(Debug)]
pub struct Decoder {
    buffer: Vec<u8>,
    max_message: usize,
}

impl Decoder {
    pub fn new(max_message: usize) -> Decoder {
        Decoder {
            buffer: Vec::new(),
            max_message,
        }
    }

    pub fn buffered(&self) -> usize {
        self.buffer.len()
    }

    /// Bytes that may still be fed before the buffer reaches its cap.
    pub fn remaining_capacity(&self) -> usize {
        (self.max_message + 1).saturating_sub(self.buffer.len())
    }

    /// Appends incoming stream bytes without exceeding `max_message`.
    pub fn feed(&mut self, bytes: &[u8]) -> Result<(), ProtocolError> {
        if bytes.is_empty() {
            return Ok(());
        }
        if bytes.len() > self.remaining_capacity() {
            self.buffer.clear();
            return Err(ProtocolError::TooLarge);
        }
        self.buffer.extend_from_slice(bytes);
        let pending = match self.buffer.iter().rposition(|&b| b == 0) {
            Some(pos) => self.buffer.len() - pos - 1,
            None => self.buffer.len(),
        };
        if pending > self.max_message {
            self.buffer.clear();
            return Err(ProtocolError::TooLarge);
        }
        Ok(())
    }

    /// Decodes the next complete NUL-terminated request, if one is buffered.
    pub fn next_message(&mut self) -> Result<Option<Request>, ProtocolError> {
        let Some(pos) = self.buffer.iter().position(|&b| b == 0) else {
            if self.buffer.len() > self.max_message {
                self.buffer.clear();
                return Err(ProtocolError::TooLarge);
            }
            return Ok(None);
        };
        if pos > self.max_message {
            self.buffer.clear();
            return Err(ProtocolError::TooLarge);
        }
        let parsed = Request::parse(&self.buffer[..pos]);
        self.buffer.drain(..=pos);
        parsed.map(Some)
    }

    /// Checks at EOF that no partial message remains without its NUL byte.
    pub fn finish(&self) -> Result<(), ProtocolError> {
        if self.buffer.is_empty() {
            Ok(())
        } else {
            Err(ProtocolError::Truncated)
        }
    }
}

/// An encoded Varlink reply frame ready to write to the peer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reply {
    pub bytes: Vec<u8>,
    /// True when the peer just became the active `ManagedOOM` subscriber.
    pub subscribe: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Dispatch {
    Reply(Reply),
    /// A `oneway` request needs no reply.
    NoReply,
    /// Protocol-level failure that closes the connection.
    Close,
}

fn encode_frame(value: &Value) -> Vec<u8> {
    let mut bytes = value.encode().into_bytes();
    bytes.push(0);
    bytes
}

fn encode_reply(parameters: Value, continues: bool) -> Vec<u8> {
    let mut entries = vec![("parameters".to_string(), parameters)];
    if continues {
        entries.push(("continues".to_string(), Value::Bool(true)));
    }
    encode_frame(&Value::Object(entries))
}

fn encode_error(error: &str, parameters: Option<Value>) -> Vec<u8> {
    let mut entries = vec![("error".to_string(), Value::String(error.to_string()))];
    if let Some(params) = parameters {
        entries.push(("parameters".to_string(), params));
    }
    encode_frame(&Value::Object(entries))
}

fn error_dispatch(request: &Request, error: &str, parameters: Option<Value>) -> Dispatch {
    if request.oneway {
        Dispatch::NoReply
    } else {
        Dispatch::Reply(Reply {
            bytes: encode_error(error, parameters),
            subscribe: false,
        })
    }
}

fn invalid_parameter(request: &Request, parameter: &str) -> Dispatch {
    error_dispatch(
        request,
        ERROR_INVALID_PARAMETER,
        Some(Value::Object(vec![(
            "parameter".to_string(),
            Value::String(parameter.to_string()),
        )])),
    )
}

/// systemd strips the trailing slash from `m->cgroup_root`, so the root slice
/// `-.slice` has path `""` while every other unit starts with `/`.
fn varlink_cgroup_path(unit: &Unit) -> String {
    let path = unit.group_path();
    if path == "/" {
        String::new()
    } else {
        path
    }
}

fn build_element(unit: &Unit, active: Active, property: &str) -> Value {
    let moom = &unit.resources.managed_oom;
    let (mode, limit, duration, rules) = if active.is_down() {
        (ManagedOomMode::Auto, None, None, None)
    } else if property == "ManagedOOMSwap" {
        (moom.swap, None, None, None)
    } else if property == "ManagedOOMMemoryPressure" {
        let limit = (moom.memory_pressure_limit > 0).then_some(moom.memory_pressure_limit);
        let duration =
            (moom.memory_pressure_duration != INFINITY).then_some(moom.memory_pressure_duration);
        (moom.memory_pressure, limit, duration, None)
    } else if moom.rules.is_empty() {
        (ManagedOomMode::Auto, None, None, None)
    } else {
        (
            ManagedOomMode::Kill,
            None,
            None,
            Some(moom.rules.as_slice()),
        )
    };
    let mut fields = vec![
        ("mode".to_string(), Value::String(mode.as_str().to_string())),
        ("path".to_string(), Value::String(varlink_cgroup_path(unit))),
        ("property".to_string(), Value::String(property.to_string())),
    ];
    if let Some(limit) = limit {
        fields.push(("limit".to_string(), Value::Unsigned(u64::from(limit))));
    }
    if let Some(duration) = duration {
        fields.push(("duration".to_string(), Value::Unsigned(duration)));
    }
    if let Some(rules) = rules {
        fields.push((
            "rules".to_string(),
            Value::Array(rules.iter().cloned().map(Value::String).collect()),
        ));
    }
    Value::Object(fields)
}

impl<F: Files> Manager<F> {
    /// Dispatches one Varlink method call for the `io.systemd.ManagedOOM`
    /// endpoint.
    pub fn dispatch_varlink(
        &self,
        request: &Request,
        caller_unit: Option<&Name>,
        has_subscriber: bool,
    ) -> Dispatch {
        if request.upgrade {
            return Dispatch::Close;
        }
        match request.method.as_str() {
            GET_INFO_METHOD => {
                if let Some((param, _)) = request.parameters.first() {
                    return invalid_parameter(request, param);
                }
                if request.oneway {
                    return Dispatch::NoReply;
                }
                let info = Value::Object(vec![
                    ("vendor".to_string(), Value::String("Epitaph".to_string())),
                    (
                        "product".to_string(),
                        Value::String("epitaph-init".to_string()),
                    ),
                    ("version".to_string(), Value::String("262".to_string())),
                    (
                        "url".to_string(),
                        Value::String("https://github.com/GustavoWidman/epitaph-os".to_string()),
                    ),
                    (
                        "interfaces".to_string(),
                        Value::Array(vec![
                            Value::String(MANAGED_OOM_INTERFACE.to_string()),
                            Value::String(describe::INTERFACE.to_string()),
                            Value::String(users::INTERFACE.to_string()),
                            Value::String(SERVICE_INTERFACE.to_string()),
                        ]),
                    ),
                ]);
                Dispatch::Reply(Reply {
                    bytes: encode_reply(info, false),
                    subscribe: false,
                })
            }
            GET_INTERFACE_DESCRIPTION_METHOD => {
                let mut interface: Option<&str> = None;
                for (key, value) in &request.parameters {
                    if key == "interface" {
                        let Value::String(name) = value else {
                            return invalid_parameter(request, "interface");
                        };
                        interface = Some(name.as_str());
                    } else {
                        return invalid_parameter(request, key);
                    }
                }
                let Some(interface) = interface else {
                    return invalid_parameter(request, "interface");
                };
                if request.oneway {
                    return Dispatch::NoReply;
                }
                let description = match interface {
                    MANAGED_OOM_INTERFACE => MANAGED_OOM_IDL,
                    describe::INTERFACE => describe::IDL,
                    users::INTERFACE => users::IDL,
                    SERVICE_INTERFACE => SERVICE_IDL,
                    _ => {
                        return error_dispatch(
                            request,
                            ERROR_INTERFACE_NOT_FOUND,
                            Some(Value::Object(vec![(
                                "interface".to_string(),
                                Value::String(interface.to_string()),
                            )])),
                        );
                    }
                };
                let params = Value::Object(vec![(
                    "description".to_string(),
                    Value::String(description.to_string()),
                )]);
                Dispatch::Reply(Reply {
                    bytes: encode_reply(params, false),
                    subscribe: false,
                })
            }
            SUBSCRIBE_METHOD => {
                if caller_unit.map(Name::as_str) != Some(OOMD_UNIT) {
                    return error_dispatch(request, ERROR_PERMISSION_DENIED, None);
                }
                if let Some((param, _)) = request.parameters.first() {
                    return invalid_parameter(request, param);
                }
                if request.oneway {
                    return Dispatch::NoReply;
                }
                if request.more && has_subscriber {
                    return error_dispatch(request, ERROR_SUBSCRIPTION_TAKEN, None);
                }
                let params = self.managed_oom_cgroups_json();
                Dispatch::Reply(Reply {
                    bytes: encode_reply(params, request.more),
                    subscribe: request.more,
                })
            }
            _ => error_dispatch(
                request,
                ERROR_METHOD_NOT_FOUND,
                Some(Value::Object(vec![(
                    "method".to_string(),
                    Value::String(request.method.clone()),
                )])),
            ),
        }
    }

    /// Builds the `{"cgroups":[...]}` snapshot for `SubscribeManagedOOMCGroups`,
    /// including only active units that enabled `ManagedOOMSwap=kill` or
    /// `ManagedOOMMemoryPressure=kill`.
    pub fn managed_oom_cgroups_json(&self) -> Value {
        let mut units: Vec<UnitId> = (self.units.iter())
            .filter(|&(id, entry)| {
                self.find(&entry.unit.name) == Some(id)
                    && entry.unit.load == Load::Loaded
                    && entry.unit.can_set_managed_oom()
                    && !self.active(id).is_down()
            })
            .map(|(id, _)| id)
            .collect();
        units.sort_by(|&a, &b| self.name_of(a).cmp(self.name_of(b)));

        let mut cgroups = Vec::new();
        for id in units {
            let entry = &self.units[id];
            let active = self.active(id);
            let moom = &entry.unit.resources.managed_oom;
            if moom.swap == ManagedOomMode::Kill {
                cgroups.push(build_element(&entry.unit, active, "ManagedOOMSwap"));
            }
            if moom.memory_pressure == ManagedOomMode::Kill {
                cgroups.push(build_element(
                    &entry.unit,
                    active,
                    "ManagedOOMMemoryPressure",
                ));
            }
            if !moom.rules.is_empty() {
                cgroups.push(build_element(&entry.unit, active, "OOMRules"));
            }
        }
        Value::Object(vec![("cgroups".to_string(), Value::Array(cgroups))])
    }

    /// Builds the `{"cgroups":[...]}` update payload for one unit's state or
    /// setting change, reporting `ManagedOOMSwap`, `ManagedOOMMemoryPressure`
    /// and `OOMRules` so `systemd-oomd` can also drop monitoring when a unit
    /// stops or clears its settings.
    pub fn managed_oom_update_json(&self, unit: UnitId) -> Option<Value> {
        let entry = self.units.get(unit)?;
        if !entry.unit.can_set_managed_oom() {
            return None;
        }
        let active = self.active(unit);
        let cgroups = MANAGED_OOM_PROPERTIES
            .iter()
            .map(|property| build_element(&entry.unit, active, property))
            .collect();
        Some(Value::Object(vec![(
            "cgroups".to_string(),
            Value::Array(cgroups),
        )]))
    }

    /// Encodes a streaming `continues: true` NUL-terminated update frame for
    /// `unit`.
    pub fn managed_oom_update_message(&self, unit: UnitId) -> Option<Vec<u8>> {
        self.managed_oom_update_json(unit)
            .map(|params| encode_reply(params, true))
    }
}
