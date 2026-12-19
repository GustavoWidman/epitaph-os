use crate::signature::Depth;
use crate::{ByteOrder, Error, Reader, Result, Signature, Value, Writer, MAX_ARRAY, MAX_MESSAGE};

/// D-Bus 1.0 defines codes 1 through 9. Keep extensions in wire order too.
pub mod field {
    pub const PATH: u8 = 1;
    pub const INTERFACE: u8 = 2;
    pub const MEMBER: u8 = 3;
    pub const ERROR_NAME: u8 = 4;
    pub const REPLY_SERIAL: u8 = 5;
    pub const DESTINATION: u8 = 6;
    pub const SENDER: u8 = 7;
    pub const SIGNATURE: u8 = 8;
    pub const UNIX_FDS: u8 = 9;
}

use field::*;

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub max_message: usize,
    pub max_fds: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_message: MAX_MESSAGE,
            max_fds: 0,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    MethodCall,
    MethodReturn,
    Error,
    Signal,
    /// Receivers must ignore unknown nonzero message types.
    Other(u8),
}

impl Kind {
    fn code(self) -> Result<u8> {
        match self {
            Self::MethodCall => Ok(1),
            Self::MethodReturn => Ok(2),
            Self::Error => Ok(3),
            Self::Signal => Ok(4),
            Self::Other(n) if n > 4 => Ok(n),
            _ => Err(Error::Header),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Header {
    pub order: ByteOrder,
    pub kind: Kind,
    pub flags: u8,
    pub serial: u32,
    /// Each pair holds the field code and the contents of its variant.
    pub fields: Vec<(u8, Value)>,
    /// Lengths on receipt, including padding. Zero on newly built messages.
    pub header_len: usize,
    pub message_len: usize,
}

/// Whether a well-known or unique name can be a message destination.
pub fn valid_bus_name(s: &str) -> bool {
    name(s, DESTINATION)
}

fn name(s: &str, code: u8) -> bool {
    let bus = matches!(code, DESTINATION | SENDER);
    let unique = bus && s.starts_with(':');
    let tail = if unique { &s[1..] } else { s };
    s.len() <= 255
        && tail.contains('.') == (code != MEMBER)
        && tail.split('.').all(|part| {
            !part.is_empty()
                && (unique || !part.as_bytes()[0].is_ascii_digit())
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || (bus && b == b'-'))
        })
}

fn field_depth() -> Result<Depth> {
    // Header fields are encoded as a(yv).
    Depth::default().enter(b'a')?.enter(b'(')
}

impl Header {
    pub fn field(&self, code: u8) -> Option<&Value> {
        self.fields.iter().find(|(n, _)| *n == code).map(|(_, v)| v)
    }

    pub fn unix_fds(&self) -> u32 {
        match self.field(UNIX_FDS) {
            Some(Value::U32(n)) => *n,
            _ => 0,
        }
    }

    pub fn signature(&self) -> Option<&Signature> {
        match self.field(SIGNATURE) {
            Some(Value::Signature(s)) => Some(s),
            _ => None,
        }
    }

    fn validate(&self, limits: Limits) -> Result<()> {
        if self.serial == 0 {
            return Err(Error::Serial);
        }
        // As in dbus-broker message.c, reject duplicate known fields and
        // reserved local names. Unknown fields may recur.
        let mut seen = [false; 10];
        for (code, value) in &self.fields {
            let code = *code;
            if code > UNIX_FDS {
                continue;
            }
            if std::mem::replace(&mut seen[code as usize], true) {
                return Err(Error::DuplicateField(code));
            }
            let valid = match (code, value) {
                (PATH, Value::ObjectPath(path)) => path != "/org/freedesktop/DBus/Local",
                (INTERFACE, Value::String(s)) => name(s, code) && s != "org.freedesktop.DBus.Local",
                (MEMBER | ERROR_NAME | DESTINATION | SENDER, Value::String(s)) => name(s, code),
                (REPLY_SERIAL, Value::U32(n)) => *n != 0,
                (SIGNATURE, Value::Signature(_)) => true,
                (UNIX_FDS, Value::U32(n)) => {
                    if *n > limits.max_fds {
                        return Err(Error::FdCount);
                    }
                    true
                }
                _ => false,
            };
            if !valid {
                return Err(Error::Field(code));
            }
        }
        let required: &[u8] = match self.kind {
            Kind::MethodCall => &[PATH, MEMBER],
            Kind::MethodReturn => &[REPLY_SERIAL],
            Kind::Error => &[ERROR_NAME, REPLY_SERIAL],
            Kind::Signal => &[PATH, INTERFACE, MEMBER],
            Kind::Other(_) => &[],
        };
        for &code in required {
            if !seen[code as usize] {
                return Err(Error::MissingField(code));
            }
        }
        Ok(())
    }

    /// From the first 16 bytes alone, return the padded header length and
    /// total frame length. Check both limits before the caller allocates.
    pub fn lengths(bytes: &[u8], limits: Limits) -> Result<(usize, usize)> {
        let (header, _) = Self::fixed(bytes, limits)?;
        Ok((header.header_len, header.message_len))
    }

    fn fixed(bytes: &[u8], limits: Limits) -> Result<(Self, usize)> {
        let fixed = bytes.get(..16).ok_or(Error::Truncated)?;
        let order = match fixed[0] {
            b'l' => ByteOrder::Little,
            b'B' => ByteOrder::Big,
            _ => return Err(Error::Header),
        };
        let kind = match fixed[1] {
            0 => return Err(Error::Header),
            1 => Kind::MethodCall,
            2 => Kind::MethodReturn,
            3 => Kind::Error,
            4 => Kind::Signal,
            n => Kind::Other(n),
        };
        if fixed[3] != 1 {
            return Err(Error::Header);
        }
        let mut r = Reader::new(order, &fixed[4..]);
        let body_len = r.u32()? as usize;
        let serial = r.u32()?;
        if serial == 0 {
            return Err(Error::Serial);
        }
        let fields_len = r.u32()? as usize;
        if fields_len > MAX_ARRAY {
            return Err(Error::ArrayLength);
        }
        let header_len = 16 + fields_len.next_multiple_of(8);
        let message_len = header_len
            .checked_add(body_len)
            .ok_or(Error::MessageLength)?;
        if message_len > limits.max_message.min(MAX_MESSAGE) {
            return Err(Error::MessageLength);
        }
        Ok((
            Self {
                order,
                kind,
                flags: fixed[2],
                serial,
                fields: Vec::new(),
                header_len,
                message_len,
            },
            fields_len,
        ))
    }

    /// Parse a padded header without waiting for the body. Any following
    /// bytes belong to the body or subsequent frames.
    pub fn parse(bytes: &[u8], limits: Limits) -> Result<Self> {
        let (mut header, len) = Self::fixed(bytes, limits)?;
        let bytes = bytes.get(..header.header_len).ok_or(Error::Truncated)?;
        if bytes[16 + len..].iter().any(|&b| b != 0) {
            return Err(Error::Padding);
        }
        // UNIX_FDS may follow an extension that references a descriptor.
        let mut r = Reader::new(header.order, &bytes[16..16 + len]).with_fds(limits.max_fds);
        while r.pos < len {
            r.align(8)?;
            let code = r.byte()?;
            let value = r.variant(field_depth()?)?;
            header.fields.push((code, value));
        }
        header.validate(limits)?;
        if r.required_fds > header.unix_fds() {
            return Err(Error::FdIndex);
        }
        if header.signature().is_none_or(|s| s.as_str().is_empty())
            != (header.message_len == header.header_len)
        {
            return Err(Error::Signature);
        }
        Ok(header)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Message {
    pub header: Header,
    pub body: Vec<Value>,
}

impl Message {
    fn new(kind: Kind, serial: u32, fields: Vec<(u8, Value)>) -> Self {
        Self {
            header: Header {
                order: ByteOrder::Little,
                kind,
                flags: u8::from(kind != Kind::MethodCall),
                serial,
                fields,
                header_len: 0,
                message_len: 0,
            },
            body: Vec::new(),
        }
    }

    pub fn method_call(serial: u32, path: &str, member: &str) -> Self {
        Self::new(
            Kind::MethodCall,
            serial,
            vec![
                (PATH, Value::ObjectPath(path.into())),
                (MEMBER, Value::String(member.into())),
            ],
        )
    }

    pub fn method_return(serial: u32, reply_serial: u32) -> Self {
        Self::new(
            Kind::MethodReturn,
            serial,
            vec![(REPLY_SERIAL, Value::U32(reply_serial))],
        )
    }

    pub fn error(serial: u32, reply_serial: u32, name: &str) -> Self {
        Self::new(
            Kind::Error,
            serial,
            vec![
                (REPLY_SERIAL, Value::U32(reply_serial)),
                (ERROR_NAME, Value::String(name.into())),
            ],
        )
    }

    pub fn signal(serial: u32, path: &str, interface: &str, member: &str) -> Self {
        let mut message = Self::method_call(serial, path, member).interface(interface);
        message.header.kind = Kind::Signal;
        message.header.flags = 1;
        message
    }

    pub fn interface(mut self, name: &str) -> Self {
        self.header
            .fields
            .push((INTERFACE, Value::String(name.into())));
        self
    }

    pub fn destination(mut self, name: &str) -> Self {
        self.header
            .fields
            .push((DESTINATION, Value::String(name.into())));
        self
    }

    pub fn unix_fds(mut self, count: u32) -> Self {
        self.header.fields.push((UNIX_FDS, Value::U32(count)));
        self
    }

    pub fn body(mut self, values: Vec<Value>) -> Self {
        self.body = values;
        self
    }

    /// Decode exactly one frame. The caller checks the ancillary descriptor
    /// count against header.unix_fds() before using the resulting indices.
    pub fn parse(bytes: &[u8], limits: Limits) -> Result<Self> {
        let header = Header::parse(bytes, limits)?;
        let frame = bytes.get(..header.message_len).ok_or(Error::Truncated)?;
        if frame.len() != bytes.len() {
            return Err(Error::TrailingBytes);
        }
        let body = Reader::new(header.order, &frame[header.header_len..])
            .with_fds(header.unix_fds())
            .read(header.signature().unwrap_or(&Signature::default()))?;
        Ok(Self { header, body })
    }

    /// Derive the body signature and lengths anew, retaining field order.
    pub fn encode(&self, limits: Limits) -> Result<Vec<u8>> {
        let h = &self.header;
        h.validate(limits)?;
        let sig = Value::Signature(Signature::of(&self.body)?);
        let mut w = Writer::new(h.order).with_fds(h.unix_fds());
        w.limit = limits.max_message.min(MAX_MESSAGE);
        let marker = if h.order == ByteOrder::Little {
            b'l'
        } else {
            b'B'
        };
        w.put(&[marker, h.kind.code()?, h.flags, 1])?;
        w.u32(0)?;
        w.u32(h.serial)?;
        w.u32(0)?;
        let add_signature = h.signature().is_none() && !self.body.is_empty();
        let extra = add_signature.then_some((SIGNATURE, &sig));
        for (code, value) in h.fields.iter().map(|(c, v)| (*c, v)).chain(extra) {
            w.align(8)?;
            w.put(&[code])?;
            w.variant(if code == SIGNATURE { &sig } else { value }, field_depth()?)?;
            if w.bytes.len() - 16 > MAX_ARRAY {
                return Err(Error::ArrayLength);
            }
        }
        w.patch(12, w.bytes.len() - 16);
        w.align(8)?;
        let start = w.bytes.len();
        w.sequence(&self.body, Depth::default())?;
        w.patch(4, w.bytes.len() - start);
        Ok(w.bytes)
    }
}
