use crate::{Error, Result};

/// Zero or more complete types, at most 255 bytes altogether.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Signature(String);

impl Signature {
    pub fn new(types: &str) -> Result<Self> {
        if types.len() > 255 {
            return Err(Error::SignatureLength);
        }
        let mut rest = types;
        while !rest.is_empty() {
            (_, rest) = split(rest, Depth::default(), false)?;
        }
        Ok(Self(types.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

// A variant starts a new signature, but does not reset the nesting limits.
#[derive(Clone, Copy, Default)]
pub(crate) struct Depth {
    arrays: u8,
    structs: u8,
    total: u8,
}

impl Depth {
    pub fn enter(mut self, code: u8) -> Result<Self> {
        match code {
            b'a' => self.arrays += 1,
            // sd-bus bus-signature.c counts dictionary entries as structs.
            b'(' | b'{' => self.structs += 1,
            b'v' => (),
            _ => return Ok(self),
        }
        self.total += 1;
        if self.arrays > 32 || self.structs > 32 || self.total > 64 {
            return Err(Error::Depth);
        }
        Ok(self)
    }
}

pub(crate) fn single(types: &str, depth: Depth, dict: bool) -> Result<()> {
    if !split(types, depth, dict)?.1.is_empty() {
        return Err(Error::Signature);
    }
    Ok(())
}

/// Split off one complete type. Only ASCII type codes advance the cursor,
/// so an invalid multi-byte character can never cause a bad string slice.
pub(crate) fn split(types: &str, depth: Depth, dict: bool) -> Result<(&str, &str)> {
    let code = *types.as_bytes().first().ok_or(Error::Signature)?;
    let depth = depth.enter(code)?;
    let rest = match code {
        b'a' => split(&types[1..], depth, true)?.1,
        b'(' => {
            let mut rest = split(&types[1..], depth, false)?.1;
            while !rest.starts_with(')') {
                rest = split(rest, depth, false)?.1;
            }
            &rest[1..]
        }
        b'{' if dict => {
            let (key, rest) = split(&types[1..], depth, false)?;
            if key.len() != 1 || key == "v" {
                return Err(Error::Signature);
            }
            split(rest, depth, false)?
                .1
                .strip_prefix('}')
                .ok_or(Error::Signature)?
        }
        b'v' | b'y' | b'b' | b'n' | b'q' | b'i' | b'u' | b'x' | b't' | b'd' | b'h' | b's'
        | b'o' | b'g' => &types[1..],
        _ => return Err(Error::Signature),
    };
    Ok((&types[..types.len() - rest.len()], rest))
}
