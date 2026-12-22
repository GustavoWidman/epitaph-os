//! Zones, which keep connections with the same addresses apart, and what a
//! rule says of a packet's connection before there is one.

/// A number that is part of what tells connections apart: of the packets of
/// both directions or of one, while those of the other are in zone zero.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Zone {
    pub id: u16,
    /// Whether it is that of the answers alone or of the rest alone.
    pub only: Option<bool>,
}

impl Zone {
    /// The zone of the packets of one direction.
    pub fn of(self, reply: bool) -> u16 {
        match self.only {
            Some(only) if only != reply => 0,
            _ => self.id,
        }
    }
}

/// `IPCT_*`, what may happen to a connection, a bit each.
pub mod change {
    pub const NEW: u16 = 1 << 0;
    pub const DESTROY: u16 = 1 << 2;
    pub const REPLY: u16 = 1 << 3;
    pub const ASSURED: u16 = 1 << 4;
    /// The state of its protocol.
    pub const PROTOCOL: u16 = 1 << 5;
    pub const MARK: u16 = 1 << 7;
    pub const ALL: u16 = u16::MAX;
}

/// What the target `CT` gives a packet that nobody has tracked yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Template {
    pub zone: Zone,
    /// The number of the zone is the mark of the packet.
    pub by_mark: bool,
    /// The changes of the connection to tell of, if it has a say in that.
    pub events: Option<u16>,
}

impl Template {
    /// The zone in which the connection of a packet with that mark is.
    pub fn zone(&self, mark: u32) -> Zone {
        match self.by_mark {
            true => Zone {
                id: mark as u16,
                ..self.zone
            },
            false => self.zone,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_zone_may_be_of_one_direction() {
        let zone = |only| Zone { id: 7, only };
        let both = |only| [false, true].map(|reply| zone(only).of(reply));
        assert_eq!(both(None), [7, 7]);
        assert_eq!(both(Some(false)), [7, 0]);
        assert_eq!(both(Some(true)), [0, 7]);
        let template = Template {
            zone: zone(Some(true)),
            by_mark: true,
            events: None,
        };
        let by_mark = template.zone(0x1_0005);
        assert_eq!((by_mark.id, by_mark.only), (5, Some(true)));
    }
}
