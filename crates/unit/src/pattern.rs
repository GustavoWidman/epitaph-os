/// Whether `text` matches the shell pattern `glob`, of `*`, `?` and `[...]`.
pub fn matches(glob: &str, text: &str) -> bool {
    let (glob, text): (Vec<char>, Vec<char>) = (glob.chars().collect(), text.chars().collect());
    matches_chars(&glob, &text)
}

/// Byte-oriented matching for shell patterns in the C locale. A star
/// can consume any byte, including invalid UTF-8 in a directory entry.
pub fn matches_bytes(glob: &[u8], text: &[u8]) -> bool {
    let chars = |bytes: &[u8]| bytes.iter().copied().map(char::from).collect::<Vec<_>>();
    matches_chars(&chars(glob), &chars(text))
}

fn matches_chars(mut glob: &[char], mut text: &[char]) -> bool {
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
        if let Some(rest) = text.first().and_then(|char| one(glob, *char)) {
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
fn one(glob: &[char], char: char) -> Option<&[char]> {
    match glob {
        ['?', rest @ ..] => Some(rest),
        ['[', rest @ ..] => match class(rest, char) {
            Some((holds, rest)) => holds.then_some(rest),
            None => (char == '[').then_some(rest),
        },
        [want, rest @ ..] => (*want == char).then_some(rest),
        [] => None,
    }
}

/// Whether `char` is in the class that begins `glob`, after its `[`, and what
/// follows its `]`.
fn class(glob: &[char], char: char) -> Option<(bool, &[char])> {
    let negated = matches!(glob.first(), Some('!' | '^'));
    let glob = &glob[usize::from(negated)..];
    let end = 1 + glob.iter().skip(1).position(|char| *char == ']')?;
    let mut members = &glob[..end];
    let mut holds = false;
    while let [from, rest @ ..] = members {
        match rest {
            ['-', to, rest @ ..] => {
                holds |= (*from..=*to).contains(&char);
                members = rest;
            }
            _ => {
                holds |= *from == char;
                members = rest;
            }
        }
    }
    Some((holds != negated, &glob[end + 1..]))
}
