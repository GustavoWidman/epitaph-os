//! What the service manager says of itself in the `io.systemd.Manager` Varlink
//! interface. `systemd-bless-boot` asks there whether the boot loader started
//! the kernel, before it takes the boot for a good one.

use super::{encode_reply, invalid_parameter, Dispatch, Reply, Request};
use crate::json::Value;

pub const SOCKET: &str = "/run/systemd/io.systemd.Manager";
pub const INTERFACE: &str = "io.systemd.Manager";
const METHOD: &str = "io.systemd.Manager.Describe";

pub(super) const IDL: &str = "\
interface io.systemd.Manager

type ManagerContext ()

type ManagerRuntime (
        KExecCount: int
)

method Describe() -> (context: ManagerContext, runtime: ManagerRuntime)
";

/// Answers a call of this interface, on a machine whose kernel another kernel
/// started or not. `None` if it is of another one.
pub fn dispatch(request: &Request, is_from_a_kernel: bool) -> Option<Dispatch> {
    if request.method != METHOD {
        return None;
    }
    if request.upgrade {
        return Some(Dispatch::Close);
    }
    if let Some((key, _)) = request.parameters.first() {
        return Some(invalid_parameter(request, key));
    }
    if request.oneway {
        return Some(Dispatch::NoReply);
    }
    // No kernel knows how many there were before it.
    let count = Value::Unsigned(is_from_a_kernel.into());
    let runtime = Value::Object(vec![("KExecCount".to_string(), count)]);
    let reply = Value::Object(vec![
        ("context".to_string(), Value::Object(Vec::new())),
        ("runtime".to_string(), runtime),
    ]);
    Some(Dispatch::Reply(Reply {
        bytes: encode_reply(reply, false),
        subscribe: false,
    }))
}
