//! TCA_OPTIONS. FIFO and priority queues use fixed structures. The other
//! disciplines use a list of attributes specific to that discipline.
use super::{attribute::OPTIONS, Result};
use abi::Errno;
use net::netlink::{AttributeWriter, Attributes};
use queue::{Codel, Fair, Kind, Pacing, PRIOMAP};

mod codel {
    pub const TARGET: u16 = 1;
    pub const LIMIT: u16 = 2;
    pub const INTERVAL: u16 = 3;
    pub const ECN: u16 = 4;
    pub const CE_THRESHOLD: u16 = 5;
}

mod fair {
    pub const FLOWS: u16 = 5;
    pub const QUANTUM: u16 = 6;
    pub const CE_THRESHOLD: u16 = 7;
    pub const DROP_BATCH_SIZE: u16 = 8;
    pub const MEMORY_LIMIT: u16 = 9;
}

mod fq {
    pub const PLIMIT: u16 = 1;
    pub const FLOW_PLIMIT: u16 = 2;
    pub const QUANTUM: u16 = 3;
    pub const INITIAL_QUANTUM: u16 = 4;
    pub const RATE_ENABLE: u16 = 5;
    pub const FLOW_MAX_RATE: u16 = 7;
    pub const BUCKETS_LOG: u16 = 8;
    pub const FLOW_REFILL_DELAY: u16 = 9;
    pub const ORPHAN_MASK: u16 = 10;
    pub const LOW_RATE_THRESHOLD: u16 = 11;
    pub const CE_THRESHOLD: u16 = 12;
    pub const TIMER_SLACK: u16 = 13;
    pub const HORIZON: u16 = 14;
    pub const HORIZON_DROP: u16 = 15;
    pub const PRIOMAP: u16 = 16;
    pub const WEIGHTS: u16 = 17;
    pub const OFFLOAD_HORIZON: u16 = 18;
}

mod tbf {
    pub const PARMS: u16 = 1;
    pub const RATE64: u16 = 4;
    pub const BURST: u16 = 6;
}

// Offsets in tc_tbf_qopt, which starts with two tc_ratespecs.
mod bucket {
    pub const RATE: usize = 8;
    pub const PEAK_RATE: usize = 20;
    pub const LIMIT: usize = 24;
    pub const BUFFER: usize = 28;
    pub const SIZE: usize = 36;
    pub const TICK_NS: u128 = 64;
}

fn word(bytes: &[u8], at: usize) -> Result<u32> {
    let data = bytes.get(at..at + 4).ok_or(Errno::EINVAL)?;
    Ok(u32::from_ne_bytes(data.try_into().expect("four bytes")))
}
fn us(value: u32) -> u64 {
    u64::from(value) * 1000
}
fn micros(value: u64) -> u32 {
    (value / 1000).min(u64::from(u32::MAX)) as u32
}

pub(super) fn parse(
    name: &[u8],
    bytes: &[u8],
    length: u32,
    mtu: u32,
    current: Option<(Kind, u32)>,
) -> Result<(Kind, u32)> {
    if let Some(value) = current {
        if bytes.is_empty() {
            return Ok(value);
        }
    }
    let a = Attributes::new(bytes);
    match name {
        b"noqueue" => Ok((Kind::Noqueue, 0)),
        b"pfifo_fast" => Ok((Kind::PfifoFast, length)),
        b"pfifo" | b"bfifo" => {
            let (kind, limit) = if name == b"bfifo" {
                (Kind::Bfifo, length.saturating_mul(mtu))
            } else {
                (Kind::Pfifo, length)
            };
            Ok((
                kind,
                if bytes.is_empty() {
                    limit
                } else {
                    word(bytes, 0)?
                },
            ))
        }
        b"prio" => {
            let (bands, map) = priority(bytes)?;
            Ok((Kind::Prio { bands, map }, length))
        }
        b"fq_codel" => fair_queue(&a, mtu, current),
        b"codel" => {
            let (mut config, limit) = match current {
                Some((Kind::Codel(c), limit)) => (c, limit),
                _ => (
                    Codel {
                        mtu,
                        ..Codel::default()
                    },
                    Codel::LIMIT,
                ),
            };
            delay(&a, &mut config, codel::CE_THRESHOLD)?;
            Ok((Kind::Codel(config), a.u32(codel::LIMIT)?.unwrap_or(limit)))
        }
        b"fq" => paced_queue(&a, mtu, current),
        b"tbf" => token_bucket(&a),
        _ => Err(Errno::ENOENT.into()),
    }
}

fn priority(bytes: &[u8]) -> Result<(u8, [u8; 16])> {
    let bands = word(bytes, 0)?;
    let map: [u8; 16] = bytes
        .get(4..20)
        .ok_or(Errno::EINVAL)?
        .try_into()
        .expect("priority map");
    if !(2..=16).contains(&bands) || map.iter().any(|&b| u32::from(b) >= bands) {
        return Err(Errno::EINVAL.into());
    }
    Ok((bands as u8, map))
}

fn delay(a: &Attributes, c: &mut Codel, threshold: u16) -> Result<()> {
    c.target = a.u32(codel::TARGET)?.map_or(c.target, us);
    c.interval = a.u32(codel::INTERVAL)?.map_or(c.interval, us);
    c.ecn = a.u32(codel::ECN)?.unwrap_or(c.ecn.into()) != 0;
    c.ce_threshold = a.u32(threshold)?.map_or(c.ce_threshold, us);
    Ok(())
}

fn fair_queue(a: &Attributes, mtu: u32, current: Option<(Kind, u32)>) -> Result<(Kind, u32)> {
    let (mut f, limit) = match current {
        Some((Kind::FqCodel(f), limit)) => (f, limit),
        _ => (
            Fair {
                quantum: mtu,
                ..Fair::default()
            },
            Fair::LIMIT,
        ),
    };
    f.codel.mtu = mtu;
    delay(a, &mut f.codel, fair::CE_THRESHOLD)?;
    if let Some(flows) = a.u32(fair::FLOWS)? {
        // The hash table size is fixed when the discipline is created.
        if current.is_some() || !(1..=65536).contains(&flows) {
            return Err(Errno::EINVAL.into());
        }
        f.flows = flows;
    }
    f.quantum = a.u32(fair::QUANTUM)?.unwrap_or(f.quantum).max(256);
    if f.quantum > 1 << 20 {
        return Err(Errno::EINVAL.into());
    }
    f.batch = a.u32(fair::DROP_BATCH_SIZE)?.unwrap_or(f.batch).max(1);
    f.memory = a.u32(fair::MEMORY_LIMIT)?.unwrap_or(f.memory);
    Ok((Kind::FqCodel(f), a.u32(codel::LIMIT)?.unwrap_or(limit)))
}

fn paced_queue(a: &Attributes, mtu: u32, current: Option<(Kind, u32)>) -> Result<(Kind, u32)> {
    let (mut f, limit) = match current {
        Some((Kind::Fq(f), limit)) => (f, limit),
        _ => (Pacing::for_mtu(mtu), Pacing::LIMIT),
    };
    if let Some(bytes) = a.get(fq::PRIOMAP) {
        let (bands, map) = priority(bytes)?;
        if bytes.len() != 20 || bands != 3 {
            return Err(Errno::EINVAL.into());
        }
        f.map = map;
    }
    if let Some(bytes) = a.get(fq::WEIGHTS) {
        for (i, weight) in f.weights.iter_mut().enumerate() {
            *weight = word(bytes, 4 * i)?;
            if !(1 << 14..=i32::MAX as u32).contains(weight) {
                return Err(Errno::EINVAL.into());
            }
        }
    }
    let enabled = a.u32(fq::RATE_ENABLE)?.unwrap_or(f.enabled.into());
    let drop_late = a.u8(fq::HORIZON_DROP)?.unwrap_or(f.drop_late.into());
    f.buckets_log = a.u32(fq::BUCKETS_LOG)?.unwrap_or(f.buckets_log);
    f.quantum = a.u32(fq::QUANTUM)?.unwrap_or(f.quantum);
    if !(1..=18).contains(&f.buckets_log)
        || !(1..=1 << 20).contains(&f.quantum)
        || enabled > 1
        || drop_late > 1
    {
        return Err(Errno::EINVAL.into());
    }
    if a.u32(fq::OFFLOAD_HORIZON)?.unwrap_or(0) != 0 {
        return Err(Errno::EOPNOTSUPP.into());
    }
    f.enabled = enabled != 0;
    f.drop_late = drop_late != 0;
    f.flow_limit = a.u32(fq::FLOW_PLIMIT)?.unwrap_or(f.flow_limit);
    f.initial = a.u32(fq::INITIAL_QUANTUM)?.unwrap_or(f.initial);
    f.max_rate = match a.u32(fq::FLOW_MAX_RATE)? {
        None => f.max_rate,
        Some(u32::MAX) => u64::MAX,
        Some(n) => u64::from(n),
    };
    f.refill_delay = a.u32(fq::FLOW_REFILL_DELAY)?.map_or(f.refill_delay, us);
    f.orphan_mask = a.u32(fq::ORPHAN_MASK)?.unwrap_or(f.orphan_mask);
    f.low_rate = a.u32(fq::LOW_RATE_THRESHOLD)?.unwrap_or(f.low_rate);
    f.ce_threshold = a.u32(fq::CE_THRESHOLD)?.map_or(f.ce_threshold, us);
    f.timer_slack = a.u32(fq::TIMER_SLACK)?.unwrap_or(f.timer_slack);
    f.horizon = a.u32(fq::HORIZON)?.map_or(f.horizon, us);
    Ok((Kind::Fq(f), a.u32(fq::PLIMIT)?.unwrap_or(limit)))
}

fn token_bucket(a: &Attributes) -> Result<(Kind, u32)> {
    let p = a
        .get(tbf::PARMS)
        .filter(|p| p.len() >= bucket::SIZE)
        .ok_or(Errno::EINVAL)?;
    let rate = a
        .array(tbf::RATE64)?
        .map(u64::from_ne_bytes)
        .unwrap_or(u64::from(word(p, bucket::RATE)?));
    if rate == 0 {
        return Err(Errno::EINVAL.into());
    }
    if word(p, bucket::PEAK_RATE)? != 0 {
        return Err(Errno::EOPNOTSUPP.into());
    }
    let ticks = word(p, bucket::BUFFER)?;
    let bytes = u128::from(ticks) * bucket::TICK_NS * u128::from(rate) / 1_000_000_000;
    let burst = a
        .u32(tbf::BURST)?
        .unwrap_or(bytes.min(u128::from(u32::MAX)) as u32);
    if burst == 0 {
        return Err(Errno::EINVAL.into());
    }
    Ok((Kind::Tbf { rate, burst }, word(p, bucket::LIMIT)?))
}

pub(super) fn write(out: &mut AttributeWriter, kind: Kind, limit: u32) {
    match kind {
        Kind::Noqueue | Kind::Mq(_) => {}
        Kind::Pfifo | Kind::Bfifo => out.u32(OPTIONS, limit),
        Kind::Prio { .. } | Kind::PfifoFast => {
            let (bands, map) = if let Kind::Prio { bands, map } = kind {
                (bands, map)
            } else {
                (3, PRIOMAP)
            };
            let mut p = [0; 20];
            p[0] = bands;
            p[4..].copy_from_slice(&map);
            out.bytes(OPTIONS, &p);
        }
        Kind::Codel(c) | Kind::FqCodel(Fair { codel: c, .. }) => out.nested(OPTIONS, |a| {
            a.u32(codel::TARGET, micros(c.target));
            a.u32(codel::LIMIT, limit);
            a.u32(codel::INTERVAL, micros(c.interval));
            a.u32(codel::ECN, c.ecn.into());
            if c.ce_threshold != u64::MAX {
                a.u32(
                    if matches!(kind, Kind::Codel(_)) {
                        codel::CE_THRESHOLD
                    } else {
                        fair::CE_THRESHOLD
                    },
                    micros(c.ce_threshold),
                );
            }
            if let Kind::FqCodel(f) = kind {
                a.u32(fair::FLOWS, f.flows);
                a.u32(fair::QUANTUM, f.quantum);
                a.u32(fair::DROP_BATCH_SIZE, f.batch);
                a.u32(fair::MEMORY_LIMIT, f.memory);
            }
        }),
        Kind::Fq(f) => out.nested(OPTIONS, |a| {
            a.u32(fq::PLIMIT, limit);
            a.u32(fq::FLOW_PLIMIT, f.flow_limit);
            a.u32(fq::QUANTUM, f.quantum);
            a.u32(fq::INITIAL_QUANTUM, f.initial);
            a.u32(fq::RATE_ENABLE, f.enabled.into());
            a.u32(fq::FLOW_MAX_RATE, f.max_rate as u32);
            a.u32(fq::BUCKETS_LOG, f.buckets_log);
            a.u32(fq::FLOW_REFILL_DELAY, micros(f.refill_delay));
            a.u32(fq::ORPHAN_MASK, f.orphan_mask);
            a.u32(fq::LOW_RATE_THRESHOLD, f.low_rate);
            if f.ce_threshold != u64::MAX {
                a.u32(fq::CE_THRESHOLD, micros(f.ce_threshold));
            }
            a.u32(fq::TIMER_SLACK, f.timer_slack);
            let mut bands = [0; 20];
            bands[0] = 3;
            bands[4..].copy_from_slice(&f.map);
            a.bytes(fq::PRIOMAP, &bands);
            a.words(fq::WEIGHTS, &f.weights);
            a.u32(fq::OFFLOAD_HORIZON, 0);
            a.u32(fq::HORIZON, micros(f.horizon));
            a.u8(fq::HORIZON_DROP, f.drop_late.into());
        }),
        Kind::Tbf { rate, burst } => out.nested(OPTIONS, |a| {
            let ticks = (u128::from(burst) * 1_000_000_000 / u128::from(rate) / bucket::TICK_NS)
                .min(u128::from(u32::MAX)) as u32;
            a.words(
                tbf::PARMS,
                &[
                    1 << 8,          // Ethernet link layer
                    u16::MAX.into(), // cell alignment and minimum packet size
                    rate.min(u64::from(u32::MAX)) as u32,
                    0, // peak cell size and link layer
                    0, // peak alignment and minimum packet size
                    0, // peak rate
                    limit,
                    ticks, // buffer
                    0,     // peak bucket size
                ],
            );
            if rate > u64::from(u32::MAX) {
                a.bytes(tbf::RATE64, &rate.to_ne_bytes());
            }
            a.u32(tbf::BURST, burst);
        }),
    }
}
