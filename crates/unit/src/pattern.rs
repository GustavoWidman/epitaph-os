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
