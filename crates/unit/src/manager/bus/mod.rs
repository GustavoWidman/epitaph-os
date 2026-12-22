//! The objects of org.freedesktop.systemd1, independent of the connection.

mod dispatch;
mod error;
mod execution;
mod introspect;
pub mod path;
mod properties;
pub mod system;
mod transient;

pub use transient::{Settings, Transient};

pub use dispatch::{reply, Attachment, Caller, Dispatch, ProcessId};
pub use error::Error;
pub(super) use execution::RECURSIVE;
pub(crate) use properties::Wanted;
pub(super) use properties::NOBODY;
pub use properties::{Inputs, Object, Property};
