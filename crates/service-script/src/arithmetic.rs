//! Shell arithmetic uses signed, wrapping 64-bit values. Operands in
//! variables are themselves expressions, parsed with the same precedence.

/// The white space Bash skips between tokens.
const BLANK: [char; 3] = [' ', '\t', '\n'];

type Result<T> = std::result::Result<T, &'static str>;

struct Parser<'a> {
    rest: &'a str,
    lookup: &'a dyn Fn(&str) -> String,
    changes: &'a mut Vec<(String, i64)>,
    budget: &'a mut usize,
}

pub(super) fn evaluate(
    text: &str,
    lookup: &dyn Fn(&str) -> String,
    changes: &mut Vec<(String, i64)>,
) -> Result<i64> {
    Parser {
        rest: text,
        lookup,
        changes,
        budget: &mut 65536,
    }
    .whole(0)
}

fn number(text: &str) -> Result<i64> {
    if matches!(text, "0x" | "0X") {
        return Ok(0);
    }
    let error = "invalid integer";
    let (base, digits) = if let Some((base, digits)) = text.split_once('#') {
        (base.parse::<u32>().map_err(|_| error)?, digits)
    } else if text.starts_with("0x") || text.starts_with("0X") {
        (16, &text[2..])
    } else if text.starts_with('0') {
        (8, text)
    } else {
        (10, text)
    };
    if !(2..=64).contains(&base) || digits.is_empty() {
        return Err(error);
    }
    let mut result = 0i64;
    for b in digits.bytes() {
        let n = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'z' => 10 + b - b'a',
            b'A'..=b'Z' => (if base <= 36 { 10 } else { 36 }) + b - b'A',
            b'@' => 62,
            b'_' => 63,
            _ => return Err(error),
        };
        if u32::from(n) >= base {
            return Err(error);
        }
        result = result.wrapping_mul(base.into()).wrapping_add(n.into());
    }
    Ok(result)
}

fn binary(op: &str, a: i64, b: i64) -> Result<i64> {
    Ok(match op {
        "," | "=" => b,
        "||" => i64::from(a != 0 || b != 0),
        "&&" => i64::from(a != 0 && b != 0),
        "==" => i64::from(a == b),
        "!=" => i64::from(a != b),
        "<" => i64::from(a < b),
        ">" => i64::from(a > b),
        "<=" => i64::from(a <= b),
        ">=" => i64::from(a >= b),
        "+" => a.wrapping_add(b),
        "-" => a.wrapping_sub(b),
        "*" => a.wrapping_mul(b),
        "/" | "%" if b == 0 => return Err("division by 0"),
        "/" => a.wrapping_div(b),
        "%" => a.wrapping_rem(b),
        "<<" => a.wrapping_shl(b as u32),
        ">>" => a.wrapping_shr(b as u32),
        "&" => a & b,
        "^" => a ^ b,
        "|" => a | b,
        "**" if b < 0 => return Err("negative exponent"),
        "**" => {
            let (mut result, mut base, mut power) = (1i64, a, b);
            while power != 0 {
                if power & 1 != 0 {
                    result = result.wrapping_mul(base);
                }
                base = base.wrapping_mul(base);
                power >>= 1;
            }
            result
        }
        _ => return Err("unknown operator"),
    })
}

impl Parser<'_> {
    fn whole(&mut self, depth: u32) -> Result<i64> {
        if self.rest.trim_start_matches(BLANK).is_empty() {
            return Ok(0);
        }
        let n = self.expr(1, depth, true)?;
        if !self.rest.trim_start_matches(BLANK).is_empty() {
            // Bash reads a following identifier before diagnosing a
            // missing operator. Under nounset that read can abort a
            // negated test instead of allowing the negation to succeed.
            let name = self
                .rest
                .trim_start_matches(BLANK)
                .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .next()
                .unwrap_or_default();
            if unit::words::is_variable(name) && !self.changes.iter().any(|(key, _)| key == name) {
                (self.lookup)(name);
            }
            return Err("unexpected token");
        }
        Ok(n)
    }

    fn take(&mut self, token: &str) -> bool {
        self.rest = self.rest.trim_start_matches(BLANK);
        if let Some(rest) = self.rest.strip_prefix(token) {
            self.rest = rest;
            true
        } else {
            false
        }
    }

    /// Take `++` or `--` in front of a name. In front of anything else
    /// Bash reads the first sign alone, so --5 is 5.
    fn step(&mut self) -> Option<&'static str> {
        let before = self.rest;
        let op = ["++", "--"].into_iter().find(|op| self.take(op))?;
        if self
            .rest
            .trim_start_matches(BLANK)
            .starts_with(|c: char| c.is_ascii_alphabetic() || c == '_' || c == '$')
        {
            return Some(op);
        }
        self.rest = before;
        None
    }

    fn assign(&mut self, key: &str, n: i64) {
        self.changes.push((key.into(), n));
    }

    fn expr(&mut self, min: u8, depth: u32, active: bool) -> Result<i64> {
        if depth > 128 || *self.budget == 0 {
            return Err("expression recursion limit");
        }
        *self.budget -= 1;
        self.rest = self.rest.trim_start_matches(BLANK);
        let mut name = None;
        let prefix = self
            .step()
            .or_else(|| ["+", "-", "!", "~"].into_iter().find(|s| self.take(s)));
        let mut n = if let Some(op @ ("+" | "-" | "!" | "~")) = prefix {
            let x = self.expr(16, depth + 1, active)?;
            match op {
                "-" => x.wrapping_neg(),
                "!" => i64::from(x == 0),
                "~" => !x,
                _ => x,
            }
        } else if self.take("(") {
            let x = self.expr(1, depth + 1, active)?;
            if !self.take(")") {
                return Err("missing )");
            }
            x
        } else {
            self.take("$");
            let end = self
                .rest
                .find(|c: char| !(c.is_ascii_alphanumeric() || "@_#".contains(c)))
                .unwrap_or(self.rest.len());
            let (token, rest) = self.rest.split_at(end);
            self.rest = rest;
            if token.is_empty() {
                return Err("missing operand");
            }
            if token.as_bytes()[0].is_ascii_digit() {
                if active {
                    number(token)?
                } else {
                    0
                }
            } else if unit::words::is_variable(token) {
                name = Some(token);
                let rest = self.rest.trim_start_matches(BLANK);
                // Bash lexes the operator following a name before looking
                // up the name. Invalid punctuation is a syntax error even
                // when nounset would otherwise abort the shell.
                if rest.starts_with(|c: char| {
                    !c.is_ascii_alphanumeric() && !"_$()+-*/%<>=!~&^|?:,".contains(c)
                }) {
                    return Err("invalid arithmetic operator");
                }
                if !active || (rest.starts_with('=') && !rest.starts_with("==")) {
                    0
                } else {
                    // Earlier assignments in this expression are visible
                    // before the caller commits them to the shell.
                    let text = self
                        .changes
                        .iter()
                        .rev()
                        .find(|(name, _)| name == token)
                        .map(|(_, n)| n.to_string())
                        .unwrap_or_else(|| (self.lookup)(token));
                    Parser {
                        rest: &text,
                        lookup: self.lookup,
                        changes: self.changes,
                        budget: self.budget,
                    }
                    .whole(depth + 1)?
                }
            } else {
                return Err("invalid variable");
            }
        };
        let post = if prefix.is_none() && name.is_some() {
            ["++", "--"].into_iter().find(|s| self.take(s))
        } else {
            None
        };
        if let Some(op @ ("++" | "--")) = prefix.or(post) {
            let key = name.take().ok_or("variable required")?;
            let next = n.wrapping_add(if op == "++" { 1 } else { -1 });
            if active {
                self.assign(key, next);
            }
            if post.is_none() {
                n = next;
                if ["++", "--"].into_iter().any(|s| self.take(s)) {
                    return Err("assignment requires lvalue");
                }
            }
        }
        if self.step().is_some() {
            return Err("unexpected token");
        }
        loop {
            self.rest = self.rest.trim_start_matches(BLANK);
            let Some(op) = [
                "<<=", ">>=", "==", "!=", "<=", ">=", "&&", "||", "<<", ">>", "**", "+=", "-=",
                "*=", "/=", "%=", "&=", "|=", "^=", ",", "=", "?", "|", "^", "&", "<", ">", "+",
                "-", "*", "/", "%",
            ]
            .into_iter()
            .find(|op| self.rest.starts_with(op)) else {
                break;
            };
            let precedence = match op {
                "," => 1,
                "?" => 3,
                "||" => 4,
                "&&" => 5,
                "|" => 6,
                "^" => 7,
                "&" => 8,
                "==" | "!=" => 9,
                "<" | ">" | "<=" | ">=" => 10,
                "<<" | ">>" => 11,
                "+" | "-" => 12,
                "*" | "/" | "%" => 13,
                "**" => 14,
                _ => 2,
            };
            if precedence < min {
                break;
            }
            self.rest = &self.rest[op.len()..];
            if op == "?" {
                let yes = self.expr(1, depth + 1, active && n != 0)?;
                if !self.take(":") {
                    return Err("missing :");
                }
                let no = self.expr(3, depth + 1, active && n == 0)?;
                n = if n != 0 { yes } else { no };
            } else {
                let eval = active && !(op == "&&" && n == 0 || op == "||" && n != 0);
                let right = self.expr(
                    precedence + u8::from(!matches!(precedence, 2 | 14)),
                    depth + 1,
                    eval,
                )?;
                if active {
                    if precedence == 2 {
                        let key = name.ok_or("assignment needs a variable")?;
                        n = if op == "=" {
                            right
                        } else {
                            binary(&op[..op.len() - 1], n, right)?
                        };
                        self.assign(key, n);
                    } else {
                        n = binary(op, n, right)?;
                    }
                }
            }
            name = None;
        }
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn expressions() {
        let mut changes = Vec::new();
        for (text, expect) in [
            ("x=010 + 0x10 + 2#11", 27),
            ("x *= 2", 54),
            ("x++", 54),
            ("x", 55),
            ("0 && (x = 0)", 0),
            ("x ? 2**3**2 : 1/0", 512),
            ("9223372036854775807+1", i64::MIN),
        ] {
            assert_eq!(
                evaluate(text, &|_| String::new(), &mut changes).unwrap(),
                expect,
                "{text}"
            );
        }
        for text in ["08", "1/0", "bad[0]", "1 +"] {
            assert!(evaluate(text, &|_| String::new(), &mut changes).is_err());
        }
    }

    /// Two signs step a variable only next to its name.
    #[test]
    fn two_signs() {
        let run = |text: &str| {
            let mut changes = vec![("n".to_owned(), 3)];
            let result = evaluate(text, &|_| String::new(), &mut changes);
            result.map(|value| (value, changes.last().unwrap().1))
        };
        for (text, value, n) in [
            ("5--1", 6, 3),
            ("5++1", 6, 3),
            ("5 -- 1", 6, 3),
            ("5---1", 4, 3),
            ("5---n", 3, 2),
            ("5++ +n", 8, 3),
            ("5*--3", 15, 3),
            ("5*--n", 10, 2),
            ("0x5--1", 6, 3),
            ("2**--1", 2, 3),
            ("1?--5:2", 5, 3),
            ("--5", 5, 3),
            ("-- 5", 5, 3),
            ("---5", -5, 3),
            ("+-+5", -5, 3),
            ("!--5", 0, 3),
            ("--(n)", 3, 3),
            ("(n)--1", 4, 3),
            ("(--n)", 2, 2),
            ("-- n", 2, 2),
            ("---n", -2, 2),
            ("+++n", 4, 4),
            ("++-n", -3, 3),
            ("-n--", -3, 2),
            ("n---1", 2, 2),
            ("n----1", 4, 2),
            ("n+++n", 7, 4),
            ("n--- --n", 2, 1),
        ] {
            assert_eq!(run(text), Ok((value, n)), "{text}");
        }
        for text in [
            "5--n", "5 -- n", "5++", "(n)--n", "(n)++", "n--1", "n--n", "++n++", "--n--5",
            "++n+++n", "1--n--", "--5--", "--@", "5\r", "\u{b}5", "5\u{a0}",
        ] {
            assert!(run(text).is_err(), "{text}");
        }
    }
}
