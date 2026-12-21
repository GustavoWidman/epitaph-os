//! Indexed arrays. The variable of the same name holds the first element,
//! which is what an expansion without a subscript means.
use super::Shell;
use crate::redirect::Redirect;
use crate::{Expanded, Failure, Variables};
use std::ffi::{OsStr, OsString};
use unit::config::program::{Mode, Test, Word};
use unit::value::Exit;

impl<F, L> Shell<F, L>
where
    F: Fn(Test, &OsStr) -> bool,
    L: FnMut(Mode, &Expanded, &[Redirect], &mut Variables, &OsStr) -> Result<Exit, Failure>,
{
    pub(super) fn elements(&mut self, name: &str, slot: &str, values: Vec<OsString>) {
        // Children never see an array, even one with an inherited name.
        self.unset(name);
        if let Some(first) = values.first() {
            self.set(name, first.clone());
        }
        self.fields.insert(slot.into(), values);
    }

    pub(super) fn element(
        &mut self,
        dest: &str,
        name: &str,
        slot: &str,
        index: usize,
    ) -> Result<(), Failure> {
        let value = self.fields.get(slot).and_then(|values| values.get(index));
        if value.is_none() && self.nounset {
            return Err(Self::unbound(&format!("{name}[{index}]")));
        }
        let value = value.cloned().unwrap_or_default();
        self.set(dest, value);
        Ok(())
    }

    /// An array which was never assigned is unset, unlike an empty one.
    pub(super) fn count(&mut self, dest: &str, name: &str, slot: &str) -> Result<(), Failure> {
        let count = self.fields.get(slot).map(Vec::len);
        if count.is_none() && self.nounset {
            return Err(Self::unbound(name));
        }
        self.set(dest, count.unwrap_or(0).to_string().into());
        Ok(())
    }

    pub(super) fn read_fields(
        &mut self,
        name: &str,
        slot: &str,
        raw: bool,
        nul: bool,
        ifs: Option<&Word>,
    ) -> Result<i32, Failure> {
        let ifs = self.separators(ifs)?;
        match crate::input::line(raw, nul) {
            Ok((status, line)) => {
                self.elements(name, slot, line.fields(ifs.as_encoded_bytes()));
                Ok(status)
            }
            Err(error) => {
                crate::input::report(&error);
                Ok(1)
            }
        }
    }
}
