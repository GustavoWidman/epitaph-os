//! Count paths through already selected host code. A probe saves its
//! scratch registers and leaves flags alone. Absolute counter addresses
//! are stable until the associated code is discarded.

use super::{arm, x86};
use crate::{Arch, Block, Unit};
use alloc::{collections::BTreeSet, vec, vec::Vec};
use core::sync::atomic::{AtomicU64, Ordering};

/// Offsets of the scalar repeat loop and of each copy of a group, with the
/// number of elements in one.
#[derive(Clone, Default, Debug)]
pub(super) struct Iterations {
    pub(super) scalar: usize,
    pub(super) wide: Vec<(usize, u8)>,
}

#[derive(Default, Debug)]
pub(crate) struct Layout {
    pub(super) nodes: Vec<(usize, usize)>,
    pub(super) misses: Vec<usize>,
    pub(super) repeats: Vec<(usize, Iterations)>,
}

impl Layout {
    pub(crate) fn encode(&self, w: &mut crate::codec::Writer<'_>) {
        w.put_slice(&self.nodes, |w, &(a, b)| {
            w.put_usize(a);
            w.put_usize(b);
        });
        w.put_slice(&self.misses, |w, &m| w.put_usize(m));
        w.put_slice(&self.repeats, |w, (at, it)| {
            w.put_usize(*at);
            w.put_usize(it.scalar);
            w.put_slice(&it.wide, |w, &(off, n)| {
                w.put_usize(off);
                w.put_u8(n);
            });
        });
    }

    pub(crate) fn decode(r: &mut crate::codec::Reader<'_>, cap: usize) -> Option<Self> {
        let nodes = r.get_vec(cap, |r| Some((r.get_usize()?, r.get_usize()?)))?;
        let misses = r.get_vec(cap, crate::codec::Reader::get_usize)?;
        let repeats = r.get_vec(cap, |r| {
            let at = r.get_usize()?;
            let scalar = r.get_usize()?;
            let wide = r.get_vec(cap, |r| Some((r.get_usize()?, r.get_u8()?)))?;
            Some((at, Iterations { scalar, wide }))
        })?;
        Some(Self {
            nodes,
            misses,
            repeats,
        })
    }
}

/// A run of host instructions with one entry and no interior branches.
pub struct Run {
    /// Original byte offset, before instrumentation.
    pub offset: usize,
    /// Number of instructions without the probe.
    pub instructions: usize,
    hits: AtomicU64,
}

impl Run {
    /// Executions since publication.
    pub fn hits(&self) -> u64 {
        self.hits.load(Ordering::Relaxed)
    }
}

/// Original code, execution counts and dispatcher paths for one unit.
/// Keep this alive as long as the instrumented code can run.
pub struct Profile {
    /// Code before probes, linking or alignment patches.
    pub text: Block,
    /// Runs in host address order.
    pub runs: Vec<Run>,
    entry: usize,
    nodes: Vec<(usize, usize)>,
    direct: Vec<usize>,
    misses: Vec<usize>,
    repeats: Vec<(usize, Iterations)>,
}

impl Profile {
    /// Number of entries from the dispatcher or another unit, including
    /// back edges to the entry when there is no separate cache reload.
    pub fn entries(&self) -> u64 {
        self.at(self.entry)
    }

    /// Number of executions of the run containing this original offset.
    pub fn at(&self, offset: usize) -> u64 {
        self.runs[self.runs.partition_point(|r| r.offset <= offset) - 1].hits()
    }

    /// Unresolved direct links and indirect table misses.
    pub fn exits(&self) -> [u64; 2] {
        [&self.direct, &self.misses].map(|list| list.iter().map(|&o| self.at(o)).sum())
    }

    /// The linker stubs begin after the last guest block.
    pub fn body_end(&self) -> usize {
        self.nodes.last().unwrap().1
    }

    /// Alignment and NaN stubs repeat sites without starting guest instructions.
    pub fn guest_counts(&self) -> impl Iterator<Item = (usize, u64)> + '_ {
        self.nodes.windows(2).flat_map(move |pair| {
            let [(first, start), (limit, end)] = [pair[0], pair[1]];
            (first..limit).map(move |index| {
                // A dead write or fall-through jump can share an offset
                // with the next block. Charge it to its own predecessor.
                let offset = self.text.sites[index].offset;
                let at = if offset == end && end > start {
                    end - 1
                } else {
                    offset
                };
                let mut hits = self.at(at);
                if let Ok(slot) = self.repeats.binary_search_by_key(&index, |r| r.0) {
                    // CBZ skips the stride calculation and the loop for
                    // an empty input. Charge one guest step in that case,
                    // and one per completed iteration otherwise.
                    let first = self.runs.partition_point(|r| r.offset <= at);
                    hits -= self.runs[first].hits();
                    let loops = &self.repeats[slot].1;
                    hits += self.at(loops.scalar);
                    for &(wide, count) in &loops.wide {
                        hits += self.at(wide) * u64::from(count);
                    }
                }
                (index, hits)
            })
        })
    }
}

/// Install counters and relocate the unit's branches, links, alignment
/// patches and recovery records. The caller supplies x86 instruction
/// lengths in byte order. Arm instructions have fixed width.
pub fn instrument(unit: &mut Unit, host: Arch, lengths: &[usize]) -> Profile {
    let code = &unit.text.code;
    let mut cuts = BTreeSet::from([0, unit.entry, code.len()]);
    let mut offsets = Vec::new();
    let mut branches = Vec::new();
    let mut next = 0;
    while next < code.len() {
        let at = next;
        let size = match host {
            Arch::Arm => 4,
            Arch::X86 => lengths[offsets.len()],
        };
        assert!(size > 0);
        next += size;
        offsets.push(at);
        let bytes = &code[at..next];
        let flow = match host {
            Arch::Arm => arm::flow(bytes),
            Arch::X86 => x86::flow(bytes),
        };
        if let Some(target) = flow {
            cuts.insert(next);
            if let Some(delta) = target {
                let to = at.checked_add_signed(delta).unwrap();
                cuts.insert(to);
                branches.push((at, to));
            }
        }
    }
    offsets.push(next);
    let mut align = Vec::new();
    for &(at, patch) in &unit.alignment {
        let to = at
            .checked_add_signed(arm::flow(&patch).unwrap().unwrap())
            .unwrap();
        cuts.insert(to);
        align.push(to);
    }
    // Never write a counter between a load-exclusive and its store.
    // Count the selected store path immediately after the store instead.
    let deferred = if host == Arch::Arm {
        arm::defer_exclusive_probes(code, &mut cuts)
    } else {
        Vec::new()
    };
    let cuts: Vec<_> = cuts.into_iter().collect();
    let mut runs: Vec<_> = cuts
        .windows(2)
        .map(|p| Run {
            offset: p[0],
            instructions: offsets.binary_search(&p[1]).unwrap()
                - offsets.binary_search(&p[0]).unwrap(),
            hits: AtomicU64::new(0),
        })
        .collect();
    for at in deferred {
        let n = runs.binary_search_by_key(&(at + 4), |r| r.offset).unwrap();
        runs[n - 1].instructions -= 1;
        runs[n].instructions += 1;
    }
    let mut labels = vec![0; code.len() + 1];
    let mut relocated = vec![0; code.len() + 1];
    let mut output = Vec::new();
    let mut probes = runs.iter().peekable();
    for pair in offsets.windows(2) {
        let (at, end) = (pair[0], pair[1]);
        labels[at] = output.len();
        if let Some(run) = probes.next_if(|r| r.offset == at) {
            let address = run.hits.as_ptr() as usize;
            match host {
                Arch::Arm => arm::probe(&mut output, address),
                Arch::X86 => x86::probe(&mut output, address),
            }
        }
        relocated[at] = output.len();
        let bytes = &code[at..end];
        match host {
            Arch::Arm => output.extend_from_slice(bytes),
            Arch::X86 => x86::widen(&mut output, bytes),
        }
    }
    labels[next] = output.len();
    relocated[next] = output.len();
    for (at, to) in branches {
        let from = relocated[at];
        let dest = labels[to];
        match host {
            Arch::Arm => arm::relocate(&mut output, from, dest),
            Arch::X86 => x86::relocate(&mut output, from, dest),
        }
    }
    let entry = unit.entry;
    unit.entry = labels[entry];
    let mut direct = Vec::new();
    for link in &mut unit.links {
        direct.push(link.offset + if host == Arch::Arm { 4 } else { 5 });
        link.offset = relocated[link.offset];
    }
    for ((at, patch), to) in unit.alignment.iter_mut().zip(align) {
        *at = relocated[*at];
        patch.copy_from_slice(&arm::direct(*at, Some(labels[to])).unwrap());
    }
    let mut sites = unit.text.sites.clone();
    for site in &mut sites {
        site.offset = relocated[site.offset];
    }
    let exit = unit.text.exit;
    let text = core::mem::replace(
        &mut unit.text,
        Block {
            code: output,
            sites,
            exit,
        },
    );
    let Layout {
        nodes,
        misses,
        repeats,
    } = core::mem::take(&mut unit.layout);
    Profile {
        text,
        runs,
        entry,
        nodes,
        direct,
        repeats,
        misses,
    }
}
