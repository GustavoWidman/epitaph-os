//! The objects of org.freedesktop.systemd1, independent of the connection.

mod error;
pub mod path;
mod properties;

pub use error::Error;
pub(crate) use properties::View;
pub use properties::{Inputs, Object, Property};
