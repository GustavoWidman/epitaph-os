//! The Landlock domains that threads, files and sockets have.

use alloc::{collections::BTreeMap, sync::Arc, vec::Vec};

use abi::Errno;
use handover::{
    parts::{self, Beneath, Layer, Port, Rules, FILES, LAYERS, PORTS, SCOPES},
    Record,
};
use landlock::{Domain, Handled, Ruleset};

use crate::{
    fs::places::Places,
    kexec::memory::{list_of, push},
    sched::reschedule_if_needed,
};

// A right that the record does not know needs a new version of it.
const _: () = assert!(
    landlock::FS_RIGHTS.0 == FILES
        && landlock::NET_RIGHTS.0 == PORTS
        && landlock::SCOPES.0 == SCOPES
        && landlock::MAX_LAYERS == LAYERS
);

/// The number of each layer, by its address. That of a domain is the one of its
/// last layer, which no other domain ends with.
#[derive(Default)]
pub struct Domains(BTreeMap<usize, u32>);

impl Domains {
    /// Adds `all` to `record`. They stay for as long as anybody asks for the
    /// number of one.
    pub fn add(
        all: &[Domain],
        places: &mut Places<'_>,
        record: &mut Record,
    ) -> Result<Self, Errno> {
        let mut layers = BTreeMap::new();
        // By the address of the rules, which copies of a ruleset share.
        let mut rulesets = BTreeMap::new();
        for domain in all {
            let mut outer = 0;
            for layer in domain.layers() {
                if let Some(number) = layers.get(&address(layer)) {
                    outer = *number;
                    continue;
                }
                let rules = layer.address_of_rules();
                let ruleset = match rulesets.get(&rules) {
                    Some(number) => *number,
                    None => {
                        let number = record.rulesets.len() as u32 + 1;
                        add_ruleset(number, layer, places, record)?;
                        rulesets.insert(rules, number);
                        number
                    }
                };
                let number = record.layers.len() as u32 + 1;
                let part = Layer {
                    number,
                    outer,
                    ruleset,
                };
                push(&mut record.layers, part)?;
                layers.insert(address(layer), number);
                outer = number;
                reschedule_if_needed();
            }
        }
        Ok(Self(layers))
    }

    /// The number of `domain`, or 0 for none.
    pub fn number_of(&self, domain: Option<&Domain>) -> Result<u32, Errno> {
        let Some(last) = domain.and_then(|domain| domain.layers().last()) else {
            return Ok(0);
        };
        // It came after the others were gathered.
        self.0.get(&address(last)).copied().ok_or(Errno::EAGAIN)
    }
}

fn address(layer: &Arc<Ruleset>) -> usize {
    Arc::as_ptr(layer).addr()
}

fn add_ruleset(
    number: u32,
    ruleset: &Ruleset,
    places: &mut Places<'_>,
    record: &mut Record,
) -> Result<(), Errno> {
    let Handled { fs, net, scoped } = ruleset.handled();
    let part = parts::Ruleset {
        number,
        files: fs.0,
        ports: net.0,
        scoped: scoped.0,
    };
    push(&mut record.rulesets, part)?;
    let mut files = Vec::new();
    for (pin, rights) in ruleset.files() {
        if let Some(file) = places.ruled(pin)? {
            let rule = Beneath {
                file,
                rights: rights.0,
            };
            push(&mut files, rule)?;
        }
        reschedule_if_needed();
    }
    let mut ports = Vec::new();
    for (port, rights) in ruleset.ports() {
        let rule = Port {
            port,
            rights: rights.0,
        };
        push(&mut ports, rule)?;
    }
    for some in files.chunks(Rules::MOST) {
        let rules = Rules {
            ruleset: number,
            files: copy_of(some)?,
            ports: Vec::new(),
        };
        push(&mut record.landlock_rules, rules)?;
    }
    // There are no more ports than fit into one.
    if !ports.is_empty() {
        let rules = Rules {
            ruleset: number,
            files: Vec::new(),
            ports,
        };
        push(&mut record.landlock_rules, rules)?;
    }
    Ok(())
}

fn copy_of(some: &[Beneath]) -> Result<Vec<Beneath>, Errno> {
    let mut copy = list_of(some.len())?;
    copy.extend_from_slice(some);
    Ok(copy)
}
