use crate::signature::{single, split, Depth};
use crate::{Error, Result, Signature, MAX_ARRAY, MAX_MESSAGE};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ByteOrder {
    Little,
    Big,
}

impl ByteOrder {
    // In either direction, take little-endian bytes and reverse for big endian.
    fn reorder<const N: usize>(self, mut bytes: [u8; N]) -> [u8; N] {
        if self == Self::Big {
            bytes.reverse();
        }
        bytes
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Byte(u8),
    Bool(bool),
    I16(i16),
    U16(u16),
    I32(i32),
    U32(u32),
    I64(i64),
    U64(u64),
    Double(f64),
    UnixFd(u32),
    String(String),
    ObjectPath(String),
    Signature(Signature),
    /// The reader keeps ay packed, even for an empty byte array.
    Bytes(Vec<u8>),
    /// Element type (including the braces for a dictionary) and elements.
    Array(String, Vec<Value>),
    Struct(Vec<Value>),
    DictEntry(Box<(Value, Value)>),
    Variant(Box<Value>),
}

impl Signature {
    pub fn of(values: &[Value]) -> Result<Self> {
        let mut types = String::new();
        for value in values {
            value.append_type(&mut types, Depth::default())?;
        }
        Self::new(&types)
    }
}

impl Value {
    fn code(&self) -> u8 {
        match self {
            Self::Byte(_) => b'y',
            Self::Bool(_) => b'b',
            Self::I16(_) => b'n',
            Self::U16(_) => b'q',
            Self::I32(_) => b'i',
            Self::U32(_) => b'u',
            Self::I64(_) => b'x',
            Self::U64(_) => b't',
            Self::Double(_) => b'd',
            Self::UnixFd(_) => b'h',
            Self::String(_) => b's',
            Self::ObjectPath(_) => b'o',
            Self::Signature(_) => b'g',
            Self::Array(..) | Self::Bytes(_) => b'a',
            Self::Struct(_) => b'(',
            Self::DictEntry(_) => b'{',
            Self::Variant(_) => b'v',
        }
    }

    fn append_type(&self, types: &mut String, depth: Depth) -> Result<()> {
        let depth = depth.enter(self.code())?;
        types.push(self.code() as char);
        match self {
            Self::Array(element, _) => {
                single(element, depth, true)?;
                types.push_str(element);
            }
            Self::Bytes(_) => types.push('y'),
            Self::Struct(values) => {
                for value in values {
                    value.append_type(types, depth)?;
                }
                types.push(')');
            }
            Self::DictEntry(entry) => {
                entry.0.append_type(types, depth)?;
                entry.1.append_type(types, depth)?;
                types.push('}');
            }
            _ => (),
        }
        if types.len() > 255 {
            return Err(Error::SignatureLength);
        }
        Ok(())
    }
}

fn alignment(code: u8) -> usize {
    match code {
        b'y' | b'g' | b'v' => 1,
        b'n' | b'q' => 2,
        b'x' | b't' | b'd' | b'(' | b'{' => 8,
        _ => 4,
    }
}

fn object_path(path: &str) -> Result<()> {
    if path == "/"
        || path.strip_prefix('/').is_some_and(|tail| {
            tail.split('/').all(|part| {
                !part.is_empty() && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            })
        })
    {
        Ok(())
    } else {
        Err(Error::ObjectPath)
    }
}

/// Reads a complete sequence starting at an eight-byte boundary.
pub struct Reader<'a> {
    order: ByteOrder,
    bytes: &'a [u8],
    pub(crate) pos: usize,
    pub(crate) required_fds: u32,
    fds: u32,
}

impl<'a> Reader<'a> {
    pub fn new(order: ByteOrder, bytes: &'a [u8]) -> Self {
        Self {
            order,
            bytes,
            pos: 0,
            required_fds: 0,
            fds: 0,
        }
    }

    pub fn with_fds(mut self, count: u32) -> Self {
        self.fds = count;
        self
    }

    pub fn read(mut self, signature: &Signature) -> Result<Vec<Value>> {
        if self.bytes.len() > MAX_MESSAGE {
            return Err(Error::MessageLength);
        }
        let values = self.sequence(signature.as_str(), Depth::default())?;
        if self.pos != self.bytes.len() {
            return Err(Error::TrailingBytes);
        }
        Ok(values)
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let bytes = self.bytes[self.pos..].get(..n).ok_or(Error::Truncated)?;
        self.pos += n;
        Ok(bytes)
    }

    pub(crate) fn align(&mut self, n: usize) -> Result<()> {
        if self
            .take(self.pos.next_multiple_of(n) - self.pos)?
            .iter()
            .any(|&b| b != 0)
        {
            return Err(Error::Padding);
        }
        Ok(())
    }

    fn number<const N: usize>(&mut self) -> Result<[u8; N]> {
        let bytes = self.take(N)?.try_into().map_err(|_| Error::Truncated)?;
        Ok(self.order.reorder(bytes))
    }

    pub(crate) fn byte(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    pub(crate) fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.number()?))
    }

    fn text(&mut self, len: usize) -> Result<&'a str> {
        let bytes = self.take(len)?;
        if self.byte()? != 0 || bytes.contains(&0) {
            return Err(Error::Nul);
        }
        std::str::from_utf8(bytes).map_err(|_| Error::Utf8)
    }

    fn signature(&mut self) -> Result<&'a str> {
        let len = self.byte()?;
        self.text(len as usize)
    }

    fn sequence(&mut self, mut types: &str, depth: Depth) -> Result<Vec<Value>> {
        let mut values = Vec::new();
        while !types.is_empty() {
            let (ty, rest) = split(types, depth, false)?;
            values.push(self.value(ty, depth)?);
            types = rest;
        }
        Ok(values)
    }

    pub(crate) fn variant(&mut self, depth: Depth) -> Result<Value> {
        let depth = depth.enter(b'v')?;
        let ty = self.signature()?;
        single(ty, depth, false)?;
        self.value(ty, depth)
    }

    // ty has already been checked as one complete type.
    fn value(&mut self, ty: &str, depth: Depth) -> Result<Value> {
        let code = ty.as_bytes()[0];
        self.align(alignment(code))?;
        Ok(match code {
            b'y' => Value::Byte(self.byte()?),
            b'b' => Value::Bool(match self.u32()? {
                0 => false,
                1 => true,
                _ => return Err(Error::Boolean),
            }),
            b'n' => Value::I16(i16::from_le_bytes(self.number()?)),
            b'q' => Value::U16(u16::from_le_bytes(self.number()?)),
            b'i' => Value::I32(self.u32()? as i32),
            b'u' => Value::U32(self.u32()?),
            b'x' => Value::I64(i64::from_le_bytes(self.number()?)),
            b't' => Value::U64(u64::from_le_bytes(self.number()?)),
            b'd' => Value::Double(f64::from_le_bytes(self.number()?)),
            b'h' => {
                let index = self.u32()?;
                if index >= self.fds {
                    return Err(Error::FdIndex);
                }
                self.required_fds = self.required_fds.max(index + 1);
                Value::UnixFd(index)
            }
            b's' | b'o' => {
                let len = self.u32()?;
                let text = self.text(len as usize)?;
                if code == b'o' {
                    object_path(text)?;
                    Value::ObjectPath(text.into())
                } else {
                    Value::String(text.into())
                }
            }
            b'g' => Value::Signature(Signature::new(self.signature()?)?),
            b'v' => Value::Variant(Box::new(self.variant(depth)?)),
            b'(' => Value::Struct(self.sequence(&ty[1..ty.len() - 1], depth.enter(code)?)?),
            b'{' => {
                let depth = depth.enter(code)?;
                let (key, value) = split(&ty[1..ty.len() - 1], depth, false)?;
                Value::DictEntry(Box::new((
                    self.value(key, depth)?,
                    self.value(value, depth)?,
                )))
            }
            b'a' => self.array(&ty[1..], depth.enter(code)?)?,
            _ => return Err(Error::Signature),
        })
    }

    fn array(&mut self, element: &str, depth: Depth) -> Result<Value> {
        let len = self.u32()? as usize;
        if len > MAX_ARRAY {
            return Err(Error::ArrayLength);
        }
        // Padding before the first element is required even for an empty
        // array and is excluded from the length. Keep the absolute offset.
        self.align(alignment(element.as_bytes()[0]))?;
        if element == "y" {
            return Ok(Value::Bytes(self.take(len)?.to_vec()));
        }
        let bytes = self.bytes;
        self.bytes = bytes.get(..self.pos + len).ok_or(Error::Truncated)?;
        let mut values = Vec::new();
        while self.pos < self.bytes.len() {
            values.push(self.value(element, depth)?);
        }
        self.bytes = bytes;
        Ok(Value::Array(element.into(), values))
    }
}

/// Writes a sequence starting at an eight-byte boundary.
pub struct Writer {
    order: ByteOrder,
    pub(crate) bytes: Vec<u8>,
    fds: u32,
    pub(crate) limit: usize,
}

impl Writer {
    pub fn new(order: ByteOrder) -> Self {
        Self {
            order,
            bytes: Vec::new(),
            fds: 0,
            limit: MAX_MESSAGE,
        }
    }

    pub fn with_fds(mut self, count: u32) -> Self {
        self.fds = count;
        self
    }

    pub fn write(mut self, values: &[Value]) -> Result<Vec<u8>> {
        Signature::of(values)?;
        self.sequence(values, Depth::default())?;
        Ok(self.bytes)
    }

    pub(crate) fn put(&mut self, bytes: &[u8]) -> Result<()> {
        if bytes.len() > self.limit - self.bytes.len() {
            return Err(Error::MessageLength);
        }
        self.bytes.extend_from_slice(bytes);
        Ok(())
    }

    pub(crate) fn align(&mut self, n: usize) -> Result<()> {
        let len = self.bytes.len();
        self.put(&[0; 7][..len.next_multiple_of(n) - len])
    }

    fn number<const N: usize>(&mut self, bytes: [u8; N]) -> Result<()> {
        self.put(&self.order.reorder(bytes))
    }

    pub(crate) fn u32(&mut self, n: u32) -> Result<()> {
        self.number(n.to_le_bytes())
    }

    pub(crate) fn patch(&mut self, pos: usize, len: usize) {
        self.bytes[pos..pos + 4].copy_from_slice(&self.order.reorder((len as u32).to_le_bytes()));
    }

    fn signature(&mut self, ty: &str) -> Result<()> {
        self.put(&[ty.len() as u8])?;
        self.put(ty.as_bytes())?;
        self.put(&[0])
    }

    pub(crate) fn variant(&mut self, value: &Value, depth: Depth) -> Result<()> {
        let depth = depth.enter(b'v')?;
        let mut ty = String::new();
        value.append_type(&mut ty, depth)?;
        single(&ty, depth, false)?;
        self.signature(&ty)?;
        self.value(value, depth)
    }

    pub(crate) fn sequence(&mut self, values: &[Value], depth: Depth) -> Result<()> {
        for value in values {
            self.value(value, depth)?;
        }
        Ok(())
    }

    fn value(&mut self, value: &Value, depth: Depth) -> Result<()> {
        let code = value.code();
        self.align(alignment(code))?;
        match value {
            Value::Byte(b) => self.put(&[*b]),
            Value::Bool(b) => self.u32(u32::from(*b)),
            Value::I16(n) => self.number(n.to_le_bytes()),
            Value::U16(n) => self.number(n.to_le_bytes()),
            Value::I32(n) => self.number(n.to_le_bytes()),
            Value::U32(n) => self.u32(*n),
            Value::I64(n) => self.number(n.to_le_bytes()),
            Value::U64(n) => self.number(n.to_le_bytes()),
            Value::Double(n) => self.number(n.to_le_bytes()),
            Value::UnixFd(index) => {
                if *index >= self.fds {
                    return Err(Error::FdIndex);
                }
                self.u32(*index)
            }
            Value::ObjectPath(s) | Value::String(s) => {
                if code == b'o' {
                    object_path(s)?;
                }
                if s.as_bytes().contains(&0) {
                    return Err(Error::Nul);
                }
                self.u32(s.len().try_into().map_err(|_| Error::MessageLength)?)?;
                self.put(s.as_bytes())?;
                self.put(&[0])
            }
            Value::Signature(sig) => self.signature(sig.as_str()),
            Value::Variant(inner) => self.variant(inner, depth),
            Value::Struct(values) => self.sequence(values, depth.enter(code)?),
            Value::DictEntry(entry) => {
                let depth = depth.enter(code)?;
                self.value(&entry.0, depth)?;
                self.value(&entry.1, depth)
            }
            Value::Bytes(bytes) => {
                if bytes.len() > MAX_ARRAY {
                    return Err(Error::ArrayLength);
                }
                self.u32(bytes.len() as u32)?;
                self.put(bytes)
            }
            Value::Array(element, values) => {
                let depth = depth.enter(code)?;
                let pos = self.bytes.len();
                self.u32(0)?;
                self.align(alignment(element.as_bytes()[0]))?;
                let start = self.bytes.len();
                let mut ty = String::new();
                for item in values {
                    ty.clear();
                    item.append_type(&mut ty, depth)?;
                    if &ty != element {
                        return Err(Error::TypeMismatch);
                    }
                    self.value(item, depth)?;
                    if self.bytes.len() - start > MAX_ARRAY {
                        return Err(Error::ArrayLength);
                    }
                }
                self.patch(pos, self.bytes.len() - start);
                Ok(())
            }
        }
    }
}
