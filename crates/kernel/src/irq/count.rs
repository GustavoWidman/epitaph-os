//! Interrupt numbers common to the two architectures. The first three
//! identify local sources, the rest name the slots of devices.

use crate::{
    arch::{CurrentArch, Platform},
    percpu::{self, MAX_CPUS},
    procfs::Lines,
};
use alloc::vec::Vec;
use core::{
    fmt::Write,
    sync::atomic::{AtomicU64, Ordering::Relaxed},
};

const LOCAL: [&str; 3] = ["timer", "reschedule", "serial"];
const HARD: usize = LOCAL.len() + super::SLOTS;
const SOFT: [&str; 10] = [
    "HI", "TIMER", "NET_TX", "NET_RX", "BLOCK", "IRQ_POLL", "TASKLET", "SCHED", "HRTIMER", "RCU",
];

#[repr(align(64))]
struct Counts {
    hard: [AtomicU64; HARD],
    #[cfg(target_arch = "x86_64")]
    nmi: AtomicU64,
    receive: AtomicU64,
    local: AtomicU64,
}

static COUNTS: [Counts; MAX_CPUS] = [const {
    Counts {
        hard: [const { AtomicU64::new(0) }; HARD],
        #[cfg(target_arch = "x86_64")]
        nmi: AtomicU64::new(0),
        receive: AtomicU64::new(0),
        local: AtomicU64::new(0),
    }
}; MAX_CPUS];

pub fn timer() {
    hard(0);
}
pub fn kick() {
    hard(1);
}
pub fn console() {
    hard(2);
}
#[cfg(target_arch = "x86_64")]
pub fn nmi() {
    COUNTS[percpu::this().id].nmi.fetch_add(1, Relaxed);
}

/// How many reschedule IPIs `cpu` took.
#[cfg(feature = "ktest")]
pub fn kicks(cpu: usize) -> u64 {
    COUNTS[cpu].hard(1)
}

/// How many interrupts of the serial port `cpu` took.
#[cfg(feature = "ktest")]
pub fn consoles(cpu: usize) -> u64 {
    COUNTS[cpu].hard(2)
}

/// How many interrupts of devices `cpu` took.
#[cfg(feature = "ktest")]
pub fn of_devices(cpu: usize) -> u64 {
    (LOCAL.len()..HARD).map(|slot| COUNTS[cpu].hard(slot)).sum()
}

/// How many NMIs `cpu` took.
#[cfg(all(target_arch = "x86_64", feature = "ktest"))]
pub fn nmis(cpu: usize) -> u64 {
    COUNTS[cpu].nmi.load(Relaxed)
}

pub(super) fn of_device(slot: usize) {
    hard(LOCAL.len() + slot);
}

fn hard(number: usize) {
    COUNTS[percpu::this().id].hard[number].fetch_add(1, Relaxed);
}

/// A pass over a receive queue or a delivery on the loopback interface. The
/// rest of an interrupt that makes one counts as deferred work.
pub fn receive() {
    super::time::defer();
    COUNTS[percpu::this().id].receive.fetch_add(1, Relaxed);
}

/// A direct loopback delivery is one receive pass and one processed packet.
pub fn local() {
    COUNTS[percpu::this().id].local.fetch_add(1, Relaxed);
}

pub fn local_packets(cpu: usize) -> u32 {
    COUNTS[cpu].local.load(Relaxed) as u32
}

impl Counts {
    fn hard(&self, i: usize) -> u64 {
        self.hard[i].load(Relaxed)
    }

    // Timer work runs once per timer interrupt. Block completions and
    // rescheduling run in the interrupt itself, with no deferred pass.
    fn soft(&self, i: usize) -> u64 {
        match i {
            1 => self.hard(0),
            3 => self.receive.load(Relaxed) + self.local.load(Relaxed),
            _ => 0,
        }
    }
}

fn heading(width: usize, out: &mut Lines) {
    let _ = write!(out, "{:width$} ", "");
    for id in percpu::online().iter() {
        let _ = write!(out, "      CPU{id:<2}");
    }
    out.push("\n");
}

pub fn interrupts(out: &mut Lines) {
    heading(4, out);
    for i in 0..HARD {
        let slot = i.checked_sub(LOCAL.len());
        let served = slot.and_then(|slot| super::HANDLERS[slot].get());
        if slot.is_some() && served.is_none() {
            continue;
        }
        let _ = write!(out, "{i:4}:");
        for id in percpu::online().iter() {
            let _ = write!(out, " {:10}", COUNTS[id].hard(i));
        }
        if let Some(name) = LOCAL.get(i) {
            let _ = writeln!(out, "  local  {name}");
        } else {
            let slot = i - LOCAL.len();
            let _ = match served {
                Some(super::Served::Line(line)) => {
                    writeln!(out, "  {}  {line}", CurrentArch::LINE_CONTROLLER)
                }
                _ => writeln!(out, "  PCI-MSI  msi-{slot}"),
            };
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        let _ = write!(out, "{:>4}:", "NMI");
        for id in percpu::online().iter() {
            let _ = write!(out, " {:10}", COUNTS[id].nmi.load(Relaxed));
        }
        out.push("  Non-maskable interrupts\n");
    }
}

pub fn softirqs(out: &mut Lines) {
    heading(12, out);
    for (i, name) in SOFT.iter().enumerate() {
        let _ = write!(out, "{name:>12}:");
        for id in percpu::online().iter() {
            let _ = write!(out, " {:10}", COUNTS[id].soft(i));
        }
        out.push("\n");
    }
}

pub fn stat(out: &mut Lines, soft: bool) {
    let online = percpu::online();
    let (name, n) = if soft {
        ("softirq", SOFT.len())
    } else {
        ("intr", HARD)
    };
    let values: Vec<u64> = (0..n)
        .map(|i| {
            online
                .iter()
                .map(|id| {
                    let cpu = &COUNTS[id];
                    if soft {
                        cpu.soft(i)
                    } else {
                        cpu.hard(i)
                    }
                })
                .sum()
        })
        .collect();
    let _ = write!(out, "{name} {}", values.iter().sum::<u64>());
    for value in values {
        let _ = write!(out, " {value}");
    }
    out.push("\n");
}
