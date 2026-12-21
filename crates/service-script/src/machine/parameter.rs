//! Expand a parameter with an operator.
use super::Shell;
use crate::expand;
use crate::redirect::Redirect;
use crate::{Expanded, Failure, Variables};
use std::ffi::{OsStr, OsString};
use unit::config::program::{Mode, Parameter, Test, Word};
use unit::value::Exit;

impl<F, L> Shell<F, L>
where
    F: Fn(Test, &OsStr) -> bool,
    L: FnMut(Mode, &Expanded, &[Redirect], &mut Variables, &OsStr) -> Result<Exit, Failure>,
{
    pub(super) fn parameter(&mut self, p: &Parameter) -> Result<i32, Failure> {
        let previous = self.value(&p.name).map(OsStr::to_owned);
        let slice = matches!(p.op.as_str(), ":" | "::");
        let missing = previous.is_none()
            || p.op.starts_with(':') && !slice && previous.as_ref().is_some_and(|s| s.is_empty());
        if self.nounset
            && previous.is_none()
            && matches!(
                p.op.as_str(),
                "length"
                    | "#"
                    | "##"
                    | "%"
                    | "%%"
                    | "/"
                    | "//"
                    | "^"
                    | "^^"
                    | ","
                    | ",,"
                    | ":"
                    | "::"
            )
        {
            return Err(Self::unbound(&p.name));
        }
        let mut value = previous.unwrap_or_default();
        let mut status = self.status;
        let op = p.op.as_str();
        let alternative = matches!(op, ":+" | "+");
        let modify = matches!(op, "length" | "#" | "##" | "%" | "%%" | "/" | "//")
            || op.starts_with(['^', ',']);
        // No pattern or replacement is evaluated for an unset
        // parameter. An empty but set value can still match '*'.
        let needed = match op {
            "length" => true,
            "#" | "##" | "%" | "%%" => !value.is_empty(),
            "/" | "//" | "^" | "^^" | "," | ",," | ":" | "::" => !missing,
            _ => missing != alternative,
        };
        if needed {
            if matches!(op, ":?" | "?") {
                // The error is already pending while Bash expands
                // the message, so $? in that word is one.
                self.status = 1;
                status = 1;
            }
            if !p.prepare.is_empty() {
                status = self.sequence(&p.prepare)?;
            }
            let word = self.expand(&p.value)?;
            if slice {
                let length = (op == "::").then_some(&p.replacement);
                value = self.substring(&p.shell, &value, &word, length)?;
            } else if modify {
                value = expand::modify(
                    &self.env,
                    &p.shell,
                    op,
                    &value,
                    &word,
                    &self.expand(&p.replacement)?,
                )?;
            } else if matches!(op, ":?" | "?") {
                // A substitution which fails in the message sets the status.
                return Err(Failure {
                    status: if status == 0 { 1 } else { status },
                    problem: format!("{}: {}", p.name, word.to_string_lossy()),
                });
            } else {
                if matches!(op, ":=" | "=") {
                    self.set(&p.name, word.clone());
                }
                value = word;
            }
        } else if alternative {
            value = OsString::new();
        }
        self.set(&p.slot, value);
        Ok(status)
    }

    /// `${value:offset:length}`. Both are arithmetic. A negative one counts
    /// from the end. The length is not evaluated for an offset outside.
    fn substring(
        &mut self,
        shell: &str,
        value: &OsStr,
        offset: &OsStr,
        length: Option<&Word>,
    ) -> Result<OsString, Failure> {
        let none = OsStr::new("");
        let count = expand::modify(&self.env, shell, "length", value, none, none)?;
        let count = count.to_str().and_then(|n| n.parse().ok()).unwrap_or(0i64);
        let mut start = self.number(offset)?;
        if start < 0 {
            start = start.saturating_add(count);
        }
        if !(0..=count).contains(&start) {
            return Ok(OsString::new());
        }
        let mut end = count;
        if let Some(length) = length {
            let length = self.expand(length)?;
            let length = self.number(&length)?;
            if length < 0 {
                end = count.saturating_add(length);
                if end < start {
                    self.discard = true;
                    return Err(Failure {
                        status: 1,
                        problem: format!(
                            "arithmetic expression: {length}: substring expression < 0"
                        ),
                    });
                }
            } else {
                end = start.saturating_add(length).min(count);
            }
        }
        expand::substring(&self.env, shell, value, start as usize, end as usize)
    }
}
