/// Whether `text` matches the shell pattern `glob`, of `*`, `?` and `[...]`.
pub fn matches(glob: &str, text: &str) -> bool {
    let (glob, text): (Vec<char>, Vec<char>) = (glob.chars().collect(), text.chars().collect());
    matches_chars(&glob, &text, false)
}

/// Byte-oriented matching for shell patterns in the C locale. A star
/// can consume any byte, including invalid UTF-8 in a directory entry.
pub fn matches_bytes(glob: &[u8], text: &[u8]) -> bool {
    let chars = |bytes: &[u8]| bytes.iter().copied().map(char::from).collect::<Vec<_>>();
    matches_chars(&chars(glob), &chars(text), true)
}

fn matches_chars(mut glob: &[char], mut text: &[char], escapes: bool) -> bool {
    // What follows the last `*`, and where its match was last tried from.
    // Matching an earlier `*` against more never helps.
    let mut star: Option<(&[char], &[char])> = None;
    loop {
        if let ['*', rest @ ..] = glob {
            glob = rest;
            star = Some((glob, text));
            continue;
        }
        if text.is_empty() && glob.is_empty() {
            return true;
        }
        if let Some(rest) = text.first().and_then(|char| one(glob, *char, escapes)) {
            (glob, text) = (rest, &text[1..]);
            continue;
        }
        let Some((after, from)) = star.filter(|(_, from)| !from.is_empty()) else {
            return false;
        };
        (glob, text) = (after, &from[1..]);
        star = Some((glob, text));
    }
}

/// What follows the first element of `glob`, other than `*`, if it matches
/// `char`.
fn one(glob: &[char], char: char, escapes: bool) -> Option<&[char]> {
    match glob {
        ['\\', want, rest @ ..] if escapes => (*want == char).then_some(rest),
        ['?', rest @ ..] => Some(rest),
        ['[', rest @ ..] => match class(rest, char, escapes) {
            Some((holds, rest)) => holds.then_some(rest),
            None => (char == '[').then_some(rest),
        },
        [want, rest @ ..] => (*want == char).then_some(rest),
        [] => None,
    }
}

/// Whether `char` is in the class that begins `glob`, after its `[`, and what
/// follows its `]`.
fn class(glob: &[char], char: char, escapes: bool) -> Option<(bool, &[char])> {
    let negated = matches!(glob.first(), Some('!' | '^'));
    let mut members = &glob[usize::from(negated)..];
    let mut holds = false;
    let take = |members: &mut &[char]| {
        if escapes && members.first() == Some(&'\\') {
            *members = &members[1..];
        }
        let (&c, tail) = members.split_first()?;
        *members = tail;
        Some(c)
    };
    loop {
        let from = take(&mut members)?;
        if members.first() == Some(&'-') && members.get(1) != Some(&']') {
            members = &members[1..];
            holds |= (from..=take(&mut members)?).contains(&char);
        } else {
            holds |= from == char;
        }
        if let [']', rest @ ..] = members {
            return Some((holds != negated, rest));
        }
    }
}

/// A shell pattern in the C locale, to find in a text. Each search takes a
/// time in proportion to the text, however many stars there are.
pub struct Pattern {
    /// What stands between the stars.
    parts: Vec<Vec<Place>>,
}

/// What fits in one place of a text.
#[derive(Clone)]
enum Place {
    Byte(u8),
    /// Whether each byte does.
    Class(Box<[bool; 256]>),
}

impl Place {
    fn fits(&self, byte: u8) -> bool {
        match self {
            Self::Byte(want) => *want == byte,
            Self::Class(bytes) => bytes[usize::from(byte)],
        }
    }
}

impl Pattern {
    pub fn new(glob: &[u8]) -> Self {
        let glob: Vec<char> = glob.iter().copied().map(char::from).collect();
        let mut glob = glob.as_slice();
        let mut parts = vec![Vec::new()];
        loop {
            if let ['*', rest @ ..] = glob {
                parts.push(Vec::new());
                glob = rest;
                continue;
            }
            let set = || {
                let fits = |b| one(glob, char::from(b as u8), true).is_some();
                Place::Class(Box::new(std::array::from_fn(fits)))
            };
            let place;
            (place, glob) = match glob {
                ['\\', byte, rest @ ..] => (Place::Byte(*byte as u8), rest),
                ['?', rest @ ..] => (set(), rest),
                ['[', rest @ ..] => match class(rest, ' ', true) {
                    Some((_, rest)) => (set(), rest),
                    None => (Place::Byte(b'['), rest),
                },
                [byte, rest @ ..] => (Place::Byte(*byte as u8), rest),
                [] => break,
            };
            if let Some(last) = parts.last_mut() {
                last.push(place);
            }
        }
        Self { parts }
    }

    /// The length of the shortest or longest start of `text` that matches.
    pub fn prefix(&self, text: &[u8], longest: bool) -> Option<usize> {
        let (first, rest) = self.parts.split_first()?;
        if !fits(first, text) {
            return None;
        }
        let mut at = first.len();
        let Some((last, middle)) = rest.split_last() else {
            return Some(at);
        };
        // An earlier match of a part leaves the most to those after it.
        for part in middle {
            at += (0..=text.len() - at).find(|i| fits(part, &text[at + i..]))? + part.len();
        }
        let mut places = 0..=text.len() - at;
        let found = |i: &usize| fits(last, &text[at + i..]);
        let place = if longest {
            places.rfind(found)
        } else {
            places.find(found)
        };
        Some(at + place? + last.len())
    }

    /// The length of the shortest or longest end of `text` that matches.
    pub fn suffix(&self, text: &[u8], longest: bool) -> Option<usize> {
        let parts = self.parts.iter().rev();
        let mirrored = Self {
            parts: parts
                .map(|part| part.iter().rev().cloned().collect())
                .collect(),
        };
        let text: Vec<u8> = text.iter().rev().copied().collect();
        mirrored.prefix(&text, longest)
    }

    /// The first place in `text` with a match, and the end of its longest.
    pub fn find(&self, text: &[u8]) -> Option<(usize, usize)> {
        let first = self.parts.first()?;
        let start = (0..=text.len()).find(|start| fits(first, &text[*start..]))?;
        // What follows a star is not in a later part of the text either.
        Some((start, start + self.prefix(&text[start..], true)?))
    }
}

/// Whether `text` starts with bytes that fit.
fn fits(part: &[Place], text: &[u8]) -> bool {
    part.len() <= text.len() && part.iter().zip(text).all(|(place, byte)| place.fits(*byte))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Compare with a test of every candidate.
    #[test]
    fn searches_find_what_matching_does() {
        let mut state = 1u32;
        let mut pick = |from: &[u8]| {
            state = state.wrapping_mul(1_103_515_245).wrapping_add(12345);
            from[(state >> 16) as usize % from.len()]
        };
        for _ in 0..20_000 {
            let glob: Vec<u8> = (0..pick(b"\x00\x01\x02\x03\x05\x07"))
                .map(|_| pick(br"aab**?[]!-\"))
                .collect();
            let text: Vec<u8> = (0..pick(b"\x00\x01\x03\x06\x09"))
                .map(|_| pick(br"aaabb[]\-"))
                .collect();
            let pattern = Pattern::new(&glob);
            let size = text.len();
            let shown = || {
                let show = String::from_utf8_lossy;
                format!("{} in {}", show(&glob), show(&text))
            };
            let start = |n: &usize| matches_bytes(&glob, &text[..*n]);
            let end = |n: &usize| matches_bytes(&glob, &text[size - n..]);
            assert_eq!(
                pattern.prefix(&text, false),
                (0..=size).find(start),
                "{}",
                shown()
            );
            assert_eq!(
                pattern.prefix(&text, true),
                (0..=size).rfind(start),
                "{}",
                shown()
            );
            assert_eq!(
                pattern.suffix(&text, false),
                (0..=size).find(end),
                "{}",
                shown()
            );
            assert_eq!(
                pattern.suffix(&text, true),
                (0..=size).rfind(end),
                "{}",
                shown()
            );
            let first = (0..=size).find_map(|from| {
                let to = (from..=size).rfind(|to| matches_bytes(&glob, &text[from..*to]))?;
                Some((from, to))
            });
            assert_eq!(pattern.find(&text), first, "{}", shown());
        }
    }
}
