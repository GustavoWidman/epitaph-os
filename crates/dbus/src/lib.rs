//! D-Bus wire format. The caller owns the connection and passes descriptors
//! separately. A UnixFd value is an index into that list.
#![forbid(unsafe_code)]

pub mod auth;
mod message;
mod signature;
mod wire;

pub use message::{field, valid_bus_name, Header, Kind, Limits, Message};
pub use signature::Signature;
pub use wire::{ByteOrder, Reader, Value, Writer};

pub const MAX_ARRAY: usize = 1 << 26;
pub const MAX_MESSAGE: usize = 1 << 27;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Truncated,
    TrailingBytes,
    Padding,
    Utf8,
    Nul,
    ObjectPath,
    Signature,
    SignatureLength,
    Depth,
    Boolean,
    ArrayLength,
    MessageLength,
    TypeMismatch,
    FdIndex,
    FdCount,
    Header,
    Serial,
    Field(u8),
    MissingField(u8),
    DuplicateField(u8),
    AuthProtocol,
    AuthRejected,
    AuthLength,
}

pub type Result<T> = std::result::Result<T, Error>;
