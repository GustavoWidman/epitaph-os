//! The ethtool requests. The ioctl and generic netlink interfaces share the
//! names, counters, features and negotiated link state. Of all these only the
//! merging of received segments can be changed.
use super::{config::Link, Kind};
use crate::uaccess;
use abi::Errno;
use cred::Capability;
use net::wire::ethernet::Mac;

const GSET: u32 = 0x01;
const GDRVINFO: u32 = 0x03;
const GLINK: u32 = 0x0a;
const GRXCSUM: u32 = 0x14;
const GTXCSUM: u32 = 0x16;
const GSG: u32 = 0x18;
const GSTRINGS: u32 = 0x1b;
const GSTATS: u32 = 0x1d;
const GTSO: u32 = 0x1e;
const GPERMADDR: u32 = 0x20;
const GGSO: u32 = 0x23;
const GFLAGS: u32 = 0x25;
const GGRO: u32 = 0x2b;
const SGRO: u32 = 0x2c;
const GSSET_INFO: u32 = 0x37;
const GFEATURES: u32 = 0x3a;
const SFEATURES: u32 = 0x3b;
const GLINKSETTINGS: u32 = 0x4c;
const STRING: usize = 32;
pub const STATS: u32 = 1;
pub const FEATURES: u32 = 4;
pub const COUNTERS: [&str; 9] = [
    "rx_packets",
    "tx_packets",
    "rx_bytes",
    "tx_bytes",
    "rx_errors",
    "tx_errors",
    "rx_dropped",
    "tx_dropped",
    "multicast",
];
/// The bit in [`features`] of each. New ones go to the end.
pub const NAMES: [&str; 9] = [
    "tx-scatter-gather",
    "tx-checksum-ip-generic",
    "rx-checksum",
    "tx-tcp-segmentation",
    "tx-tcp6-segmentation",
    "tx-udp-segmentation",
    "tx-generic-segmentation",
    "rx-hashing",
    "rx-gro",
];
/// The bit of `rx-gro`.
const MERGES: u32 = 1 << (NAMES.len() - 1);
/// What `SFEATURES` returns when some features cannot be changed.
const UNSUPPORTED: u64 = 1;

pub fn features(link: &Link) -> u32 {
    let Some(device) = link.interface.device() else {
        return 0;
    };
    let off = device.offloads();
    let flags = [
        device.hardware().is_some(),
        off.checksum,
        device.rx_checksum(),
        off.tso4,
        off.tso6,
        off.uso,
        off.tso4 || off.tso6,
        device.rss(),
        changeable(link) != 0 && link.interface.merges(),
    ];
    flags
        .iter()
        .enumerate()
        .fold(0, |bits, (i, &set)| bits | (u32::from(set) << i))
}

/// Those of [`features`] that can be changed on this link.
pub fn changeable(link: &Link) -> u32 {
    let device = link.interface.device();
    let is_card = device.is_some_and(|device| device.hardware().is_some());
    u32::from(is_card) * MERGES
}

/// Turns the features in `which` that can be changed on or off, as `wanted`
/// says.
pub fn set_features(link: &Link, which: u32, wanted: u32) {
    let on = wanted & MERGES != 0;
    if which & changeable(link) != 0 && link.interface.merges() != on {
        link.interface.set_merges(on);
        link.interface.announce();
    }
}

pub fn autoneg(link: &Link) -> u8 {
    u8::from(!matches!(link.interface.what(), super::What::Tun(_)))
}

pub fn pace(link: &Link) -> (u32, u8) {
    link.interface
        .device()
        .and_then(|d| d.speed_duplex())
        .map_or((u32::MAX, u8::MAX), |(speed, full)| (speed, u8::from(full)))
}
fn names(id: u32) -> Result<&'static [&'static str], Errno> {
    match id {
        STATS => Ok(&COUNTERS),
        FEATURES => Ok(&NAMES),
        _ => Err(Errno::EOPNOTSUPP),
    }
}

pub fn ioctl(link: &Link, at: u64) -> Result<u64, Errno> {
    let cmd = uaccess::read::<u32>(at)?;
    let dev = link.interface.device();
    let hardware = dev.and_then(|d| d.hardware());
    match cmd {
        GDRVINFO => {
            let driver = hardware
                .and_then(|d| d.driver())
                .or_else(|| link.interface.what().name())
                .ok_or(Errno::EOPNOTSUPP)?;
            let mut info = [0u8; 196];
            info[..4].copy_from_slice(&cmd.to_ne_bytes());
            info[4..4 + driver.len()].copy_from_slice(driver.as_bytes());
            info[36..39].copy_from_slice(b"1.0");
            if let Some(device) = hardware {
                let bus = device.name.as_bytes();
                let len = bus.len().min(STRING - 1);
                info[100..100 + len].copy_from_slice(&bus[..len]);
            }
            info[180..184].copy_from_slice(&(COUNTERS.len() as u32).to_ne_bytes());
            uaccess::copy_to_user(at, &info)?;
        }
        GLINK => uaccess::write(at + 4, &u32::from(link.is_up() && link.interface.carrier()))?,
        GPERMADDR => {
            let len = match link.interface.kind {
                Kind::Bare => 0,
                _ => 6,
            };
            if uaccess::read::<u32>(at + 4)? < len {
                return Err(Errno::EINVAL);
            }
            let mac = link.interface.permanent_mac().unwrap_or(Mac::ZERO);
            uaccess::write(at + 4, &len)?;
            uaccess::copy_to_user(at + 8, &mac.0[..len as usize])?;
        }
        GSET | GLINKSETTINGS => {
            let (speed, duplex) = pace(link);
            let mut settings = [0; 60];
            settings[..4].copy_from_slice(&cmd.to_ne_bytes());
            let len = if cmd == GSET {
                settings[12..14].copy_from_slice(&(speed as u16).to_ne_bytes());
                settings[14] = duplex;
                settings[18] = autoneg(link);
                settings[28..30].copy_from_slice(&((speed >> 16) as u16).to_ne_bytes());
                44
            } else {
                settings[4..8].copy_from_slice(&speed.to_ne_bytes());
                settings[8] = duplex;
                settings[11] = autoneg(link);
                // The first query asks for the number of words in each
                // bitmap. A second supplies room for all three.
                if uaccess::read::<u8>(at + 15)? == 1 {
                    settings[15] = 1;
                    60
                } else {
                    settings[15] = u8::MAX;
                    48
                }
            };
            uaccess::copy_to_user(at, &settings[..len])?;
        }
        GSSET_INFO => {
            let mask = uaccess::read::<u64>(at + 8)? & ((1 << STATS) | (1 << FEATURES));
            uaccess::write(at + 8, &mask)?;
            let mut out = at + 16;
            for id in [STATS, FEATURES] {
                if mask & (1 << id) != 0 {
                    uaccess::write(out, &(names(id)?.len() as u32))?;
                    out += 4;
                }
            }
        }
        GSTRINGS => {
            let strings = names(uaccess::read(at + 4)?)?;
            let count = uaccess::read::<u32>(at + 8)? as usize;
            if count != 0 && count != strings.len() {
                return Err(Errno::EINVAL);
            }
            uaccess::write(at + 8, &(strings.len() as u32))?;
            for (index, text) in strings.iter().enumerate() {
                let mut field = [0; STRING];
                field[..text.len()].copy_from_slice(text.as_bytes());
                uaccess::copy_to_user(at + 12 + (index * STRING) as u64, &field)?;
            }
        }
        GSTATS => {
            let s = link.interface.stats();
            let values = [
                s.rx_packets,
                s.tx_packets,
                s.rx_bytes,
                s.tx_bytes,
                s.rx_errors,
                s.tx_errors,
                s.rx_dropped,
                s.tx_dropped,
                s.rx_multicast,
            ];
            uaccess::write(at + 4, &(values.len() as u32))?;
            for (i, v) in values.iter().enumerate() {
                uaccess::write(at + 8 + i as u64 * 8, v)?;
            }
        }
        GFEATURES => {
            let blocks = uaccess::read::<u32>(at + 4)?;
            uaccess::write(at + 4, &1u32)?;
            if blocks > 0 {
                let bits = features(link);
                let changeable = changeable(link);
                let fixed = bits & !changeable;
                for (i, value) in [changeable, bits, bits, fixed].iter().enumerate() {
                    uaccess::write(at + 8 + i as u64 * 4, value)?;
                }
            }
        }
        SFEATURES => {
            link.interface.net.require(Capability::NetAdmin)?;
            if uaccess::read::<u32>(at + 4)? != 1 {
                return Err(Errno::EINVAL);
            }
            let [which, wanted] = uaccess::read::<[u32; 2]>(at + 8)?;
            if which >> NAMES.len() != 0 {
                return Err(Errno::EINVAL);
            }
            set_features(link, which, wanted);
            if which & !changeable(link) != 0 {
                return Ok(UNSUPPORTED);
            }
        }
        SGRO => {
            link.interface.net.require(Capability::NetAdmin)?;
            if changeable(link) == 0 {
                return Err(Errno::EOPNOTSUPP);
            }
            let on = uaccess::read::<u32>(at + 4)? != 0;
            set_features(link, MERGES, if on { MERGES } else { 0 });
        }
        GRXCSUM | GTXCSUM | GSG | GTSO | GGSO | GGRO | GFLAGS => {
            let off = dev.map(|d| d.offloads()).unwrap_or_default();
            let active = match cmd {
                GRXCSUM => dev.is_some_and(|d| d.rx_checksum()),
                GTXCSUM => off.checksum,
                GSG => hardware.is_some(),
                GTSO | GGSO => off.tso4 || off.tso6,
                GGRO => features(link) & MERGES != 0,
                _ => false,
            };
            uaccess::write(at + 4, &u32::from(active))?;
        }
        _ => return Err(Errno::EOPNOTSUPP),
    }
    Ok(0)
}
