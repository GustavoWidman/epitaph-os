//! A numbered operation in the same ordered packet stream as data.
//! A switch acknowledges clean closure. Only Opened confirms the new store.
use super::*;

const CONTROL: u16 = 11;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Operation {
    Publish,
    Sync,
    Rotate,
    Flush,
    Relinquish,
    Switch,
    Opened,
}

/// Cumulative counts for one store, sampled at ordered control replies.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RotationStats {
    pub rotations: u64,
    pub spare_hits: u64,
    pub spare_misses: u64,
    pub archive_joins: u64,
    pub join_ns: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Control {
    pub id: u64,
    pub op: Operation,
    pub persistent: bool,
    pub error: i32,
    pub stats: RotationStats,
}

impl Control {
    pub fn encode(self) -> Vec<u8> {
        let mut v = start(CONTROL);
        v.extend(self.id.to_le_bytes());
        v.extend([self.op as u8, self.persistent as u8]);
        v.extend(self.error.to_le_bytes());
        let s = self.stats;
        for value in [
            s.rotations,
            s.spare_hits,
            s.spare_misses,
            s.archive_joins,
            s.join_ns,
        ] {
            v.extend(value.to_le_bytes());
        }
        finish(v)
    }
    pub fn parse(mut bytes: &[u8]) -> io::Result<Option<Self>> {
        if header(&mut bytes)? != CONTROL {
            return Ok(None);
        }
        let id = u64::from_le_bytes(array(&mut bytes)?);
        let [kind, flag] = array(&mut bytes)?;
        let error = i32::from_le_bytes(array(&mut bytes)?);
        let mut next = || array(&mut bytes).map(u64::from_le_bytes);
        let stats = RotationStats {
            rotations: next()?,
            spare_hits: next()?,
            spare_misses: next()?,
            archive_joins: next()?,
            join_ns: next()?,
        };
        if flag > 1 || error < 0 || !bytes.is_empty() {
            return Err(invalid());
        }
        use Operation::*;
        let op = *[Publish, Sync, Rotate, Flush, Relinquish, Switch, Opened]
            .get(kind as usize)
            .ok_or_else(invalid)?;
        Ok(Some(Self {
            id,
            op,
            persistent: flag != 0,
            stats,
            error,
        }))
    }
}
