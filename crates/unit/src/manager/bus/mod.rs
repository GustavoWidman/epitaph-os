//! The objects of org.freedesktop.systemd1, independent of the connection.

mod dispatch;
mod error;
mod introspect;
pub mod path;
mod properties;

pub use dispatch::{reply, Caller, Dispatch};
pub use error::Error;
pub(crate) use properties::View;
pub use properties::{Inputs, Object, Property};
