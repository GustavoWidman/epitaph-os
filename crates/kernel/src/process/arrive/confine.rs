//! The Landlock domains of the last kernel.

use alloc::{collections::BTreeMap, vec::Vec};

use abi::Errno;
use handover::{
    parts::{self, Beneath, Layer, Port, Rules},
    section::Section,
    Error, Record, Why,
};
use landlock::{Domain, Fs, Handled, Net, Ruleset, Scope};

use super::{of, wrong, Made};
use crate::{fs::places, kexec::memory::list_of, sched::reschedule_if_needed};

/// By their numbers, in the order of those.
#[derive(Default)]
pub struct Domains(Vec<(u32, Domain)>);

impl Domains {
    /// Those of `record`, whose rules are on files that are `among` what came
    /// along.
    pub fn of(record: &Record, among: &mut places::Arrived) -> Result<Self, Error> {
        let mut rulesets = BTreeMap::new();
        for left in &record.rulesets {
            let made = empty(left).map_err(of(parts::Ruleset::NAME))?;
            rulesets.insert(left.number, made);
        }
        for left in &record.landlock_rules {
            let ruleset = rulesets.get_mut(&left.ruleset);
            let ruleset = ruleset.ok_or(wrong("no such ruleset"));
            let done = ruleset.and_then(|ruleset| fill(ruleset, left, among));
            done.map_err(of(Rules::NAME))?;
        }
        let made = Self::with(&record.layers, &rulesets);
        made.map_err(of(Layer::NAME))
    }

    fn with(layers: &[Layer], rulesets: &BTreeMap<u32, Ruleset>) -> Made<Self> {
        let mut made = Self(list_of(layers.len()).map_err(|_| Why::NoMemory)?);
        for left in layers {
            // Without `..`, as whoever adds a field has to see to it here.
            let Layer {
                number,
                outer,
                ruleset,
            } = left;
            let outer = made.get(*outer)?;
            let ruleset = rulesets.get(ruleset).ok_or(wrong("no such ruleset"))?;
            let domain = Domain::enter(outer.as_ref(), ruleset).map_err(why)?;
            made.0.push((*number, domain));
        }
        Ok(made)
    }

    /// The one with this number, or none for 0.
    pub fn get(&self, number: u32) -> Made<Option<Domain>> {
        if number == 0 {
            return Ok(None);
        }
        let at = self.0.binary_search_by_key(&number, |(number, _)| *number);
        let at = at.map_err(|_| wrong("no such domain"))?;
        Ok(Some(self.0[at].1.clone()))
    }
}

fn empty(left: &parts::Ruleset) -> Made<Ruleset> {
    // Without `..`, as whoever adds a field has to see to it here.
    let parts::Ruleset {
        number: _,
        files,
        ports,
        scoped,
    } = *left;
    let handled = Handled {
        fs: Fs(files),
        net: Net(ports),
        scoped: Scope(scoped),
    };
    // Whoever paid for the rules may be gone, and their domain goes on.
    Ruleset::new(handled, |_| ()).map_err(why)
}

fn fill(ruleset: &mut Ruleset, left: &Rules, among: &mut places::Arrived) -> Made<()> {
    // Without `..`, as whoever adds a field has to see to it here.
    let Rules {
        ruleset: _,
        files,
        ports,
    } = left;
    for Beneath { file, rights } in files {
        let (object, pin, is_directory) = among.ruled(*file)?;
        let rule = ruleset.allow_beneath(object, is_directory, pin, Fs(*rights));
        rule.map_err(why)?;
        reschedule_if_needed();
    }
    for Port { port, rights } in ports {
        let rule = ruleset.allow_port((*port).into(), Net(*rights));
        rule.map_err(why)?;
    }
    Ok(())
}

fn why(errno: Errno) -> Why {
    match errno {
        Errno::ENOMEM => Why::NoMemory,
        _ => wrong("rights that there are not"),
    }
}
