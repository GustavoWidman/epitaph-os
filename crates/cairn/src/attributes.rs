//! Extended attributes. A name and its value fit one item.

use super::*;
use names::Slot;

/// The longest name of an attribute.
const NAME_LIMIT: usize = 255;

fn parse(mut v: &[u8]) -> Result<(&[u8], &[u8])> {
    let len = usize::from(take(&mut v, 1)?[0]);
    let name = take(&mut v, len)?;
    Ok((name, v))
}

fn item(name: &[u8], value: &[u8]) -> Result<Vec<u8>> {
    if name.is_empty() || name.len() > NAME_LIMIT || name.contains(&0) {
        return Err(Error::Invalid);
    }
    let mut v = Vec::with_capacity(1 + name.len() + value.len());
    v.push(name.len() as u8);
    v.extend(name);
    v.extend(value);
    if v.len() > tree::MAX_VALUE {
        return Err(Error::Full);
    }
    Ok(v)
}

/// The items of all the attributes that a new object has.
pub(super) fn items(
    secret: &[u8; 16],
    id: u64,
    attributes: &[(&[u8], &[u8])],
) -> Result<Vec<(Key, Vec<u8>)>> {
    let mut items: Vec<(Key, Vec<u8>)> = Vec::with_capacity(attributes.len());
    for (name, value) in attributes {
        let mut key = Key(id, ATTRIBUTE, names::hash(secret, name));
        while items.iter().any(|(other, _)| *other == key) {
            key.2 += 1;
        }
        items.push((key, item(name, value)?));
    }
    Ok(items)
}

impl<D: Device> Volume<D> {
    fn attribute_slot(&self, id: u64, name: &[u8]) -> Result<Slot> {
        self.slot(Key(id, ATTRIBUTE, names::hash(&self.secret, name)), |v| {
            parse(v).is_ok_and(|(other, _)| other == name)
        })
    }

    pub fn attribute(&self, id: u64, name: &[u8]) -> Result<&[u8]> {
        let key = self.attribute_slot(id, name)?.taken(Error::Missing)?;
        Ok(parse(self.tree.get(key)?.ok_or(Error::Missing)?)?.1)
    }

    /// The names and values of an object's attributes.
    pub fn attributes(&self, id: u64) -> impl Iterator<Item = Result<(&[u8], &[u8])>> {
        self.tree
            .range(Key(id, ATTRIBUTE, 0), Key(id, ATTRIBUTE, u64::MAX))
            .map(|item| parse(item?.1))
    }

    /// Sets an attribute, or removes it if there is no value.
    pub fn set_attribute(&mut self, id: u64, name: &[u8], value: Option<&[u8]>) -> Result<()> {
        self.writable()?;
        self.attempt(|fs| fs.change_attribute(id, name, value))
    }

    fn change_attribute(&mut self, id: u64, name: &[u8], value: Option<&[u8]>) -> Result<()> {
        let mut inode = self.inode(id)?;
        let slot = self.attribute_slot(id, name)?;
        let item = value.map(|value| item(name, value)).transpose()?;
        let key = match (slot, &item) {
            (Slot::Taken(key), _) => key,
            (Slot::Free(free), Some(_)) => free.ok_or(Error::Full)?,
            (Slot::Free(_), None) => return Err(Error::Missing),
        };
        let old = self.tree.get(key)?.map(<[u8]>::len);
        self.reserve(match &item {
            Some(item) if old.is_none_or(|old| old < item.len()) => Needs::ITEM,
            _ => Needs::REMOVAL,
        })?;
        inode.ctime = self.now;
        self.record([(key, item), self.inode_change(id, inode)?].into())
    }
}
