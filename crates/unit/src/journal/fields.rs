//! Fields that many entries have in common, made once.

/// Fields as the child that writes the files takes them: each is
/// `NAME=value`, after its length.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Fields(Vec<u8>);

impl Fields {
    /// The `LogExtraFields=` of a unit, each as `NAME=value`.
    pub fn of_unit(extra: &[String]) -> Fields {
        let mut fields = Fields::default();
        for (name, value) in extra.iter().filter_map(|field| field.split_once('=')) {
            fields.add(name, value.as_bytes());
        }
        fields
    }

    pub(super) fn add(&mut self, name: &str, value: &[u8]) {
        Self::write(&mut self.0, name, value);
    }

    /// Appends one more field to others in this form.
    pub fn write(out: &mut Vec<u8>, name: &str, value: &[u8]) {
        out.extend(((name.len() + 1 + value.len()) as u32).to_le_bytes());
        out.extend(name.as_bytes());
        out.push(b'=');
        out.extend(value);
    }

    pub fn bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn parse(bytes: &[u8]) -> Option<Fields> {
        let mut rest = bytes;
        while !rest.is_empty() {
            let (field, after) = split(rest)?;
            if !field.contains(&b'=') {
                return None;
            }
            rest = after;
        }
        Some(Fields(bytes.to_vec()))
    }

    /// Visits the name and the value of each.
    pub fn visit(&self, mut emit: impl FnMut(&str, &[u8])) {
        let mut rest = &self.0[..];
        while let Some((field, after)) = split(rest) {
            let mut parts = field.splitn(2, |byte| *byte == b'=');
            let name = parts.next().and_then(|name| str::from_utf8(name).ok());
            emit(name.unwrap_or_default(), parts.next().unwrap_or_default());
            rest = after;
        }
    }
}

fn split(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let (length, rest) = bytes.split_first_chunk()?;
    rest.split_at_checked(u32::from_le_bytes(*length) as usize)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn they_are_read_whole_or_not_at_all() {
        let mut fields = Fields::default();
        fields.add("_COMM", b"cat");
        fields.add("_CMDLINE", b"cat a=b");
        let mut seen = Vec::new();
        fields.visit(|name, value| seen.push((name.to_string(), value.to_vec())));
        let expected = [("_COMM", "cat"), ("_CMDLINE", "cat a=b")];
        assert_eq!(
            seen,
            expected.map(|(name, value)| (name.into(), value.into()))
        );
        let first = 4 + "_COMM=cat".len();
        for length in 0..fields.0.len() {
            let whole = Fields::parse(&fields.0[..length]).is_some();
            assert_eq!(whole, length == 0 || length == first);
        }
        assert_eq!(Fields::parse(fields.bytes()), Some(fields));
        assert_eq!(Fields::parse(&[1, 0, 0, 0, b'a']), None);
    }
}
