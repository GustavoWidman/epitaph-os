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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Control {
    pub id: u64,
    pub op: Operation,
    pub persistent: bool,
    pub error: i32,
}

impl Control {
    pub fn encode(self) -> Vec<u8> {
        let mut v = start(CONTROL);
        v.extend(self.id.to_le_bytes());
        v.extend([self.op as u8, self.persistent as u8]);
        v.extend(self.error.to_le_bytes());
        finish(v)
    }
    pub fn parse(mut bytes: &[u8]) -> io::Result<Option<Self>> {
        if header(&mut bytes)? != CONTROL {
            return Ok(None);
        }
        let id = u64::from_le_bytes(array(&mut bytes)?);
        let [kind, flag] = array(&mut bytes)?;
        let error = i32::from_le_bytes(array(&mut bytes)?);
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
            error,
        }))
    }
}
