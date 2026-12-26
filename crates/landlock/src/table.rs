use alloc::{sync::Arc, vec::Vec};

use abi::Errno;

use crate::Result;

/// The memory that entries are kept in comes in pages of this size.
const PAGE: usize = 4096;

/// Hears the address of each page that a ruleset takes for its rules, and
/// sees to who pays for it. The page goes back to the global allocator.
pub type Charge = fn(*const u8);

type Page<K, V> = Arc<Vec<(K, V)>>;

/// Rules sorted by what they are about, which is `K`.
///
/// How many there are is up to a program, so there may be no memory for
/// them: that is `ENOMEM`, and leaves the table as it was. Copies share each
/// page until one of them changes it.
pub(crate) struct Table<K, V>(Vec<Page<K, V>>);

impl<K: Copy + Ord, V: Clone> Table<K, V> {
    /// How many entries a page has room for.
    const ROOM: usize = PAGE / size_of::<(K, V)>();

    pub(crate) const fn new() -> Table<K, V> {
        Table(Vec::new())
    }

    pub(crate) fn try_clone(&self) -> Result<Table<K, V>> {
        let mut pages = Vec::new();
        let room = pages.try_reserve_exact(self.0.len());
        room.map_err(|_| Errno::ENOMEM)?;
        pages.extend_from_slice(&self.0);
        Ok(Table(pages))
    }

    pub(crate) fn get(&self, key: K) -> Option<&V> {
        let page = self.0.get(self.page_for(key))?;
        let place = find(page, key).ok()?;
        Some(&page[place].1)
    }

    /// All, in the order of their keys.
    pub(crate) fn entries(&self) -> impl Iterator<Item = &(K, V)> {
        self.0.iter().flat_map(|page| page.iter())
    }

    /// The value of `key`, for which it gets `new` if it has none.
    pub(crate) fn entry(&mut self, key: K, new: V, charge: Charge) -> Result<&mut V> {
        let (mut at, mut found) = match self.0.is_empty() {
            true => {
                self.reserve()?;
                self.0.push(page(&[], charge)?);
                (0, Err(0))
            }
            false => {
                let at = self.page_for(key);
                (at, find(&self.0[at], key))
            }
        };
        let len = self.0[at].len();
        if let Some(place) = found.err().filter(|_| len == Self::ROOM) {
            // Keys that come in order fill one page after the other.
            let cut = if place == len { len } else { len / 2 };
            self.split(at, cut, charge)?;
            if place >= cut {
                at += 1;
                found = Err(place - cut);
            }
        }
        // A page without entries is new, so this does not fail for it.
        let page = self.own(at, charge)?;
        let place = found.unwrap_or_else(|place| {
            page.insert(place, (key, new));
            place
        });
        Ok(&mut page[place].1)
    }

    /// The index of the page that has `key` if any does.
    fn page_for(&self, key: K) -> usize {
        let after = self.0.partition_point(|page| page[0].0 <= key);
        after.saturating_sub(1)
    }

    /// Moves what the page at `at` has from `cut` on into one after it.
    fn split(&mut self, at: usize, cut: usize, charge: Charge) -> Result<()> {
        self.reserve()?;
        let whole = &self.0[at];
        let after = page(&whole[cut..], charge)?;
        if cut < whole.len() {
            self.0[at] = page(&whole[..cut], charge)?;
        }
        self.0.insert(at + 1, after);
        Ok(())
    }

    /// Sees to it that there is room for another page.
    fn reserve(&mut self) -> Result<()> {
        self.0.try_reserve(1).map_err(|_| Errno::ENOMEM)
    }

    /// The page at `at`, which no other table has then.
    fn own(&mut self, at: usize, charge: Charge) -> Result<&mut Vec<(K, V)>> {
        if Arc::get_mut(&mut self.0[at]).is_none() {
            self.0[at] = page(&self.0[at], charge)?;
        }
        Ok(Arc::get_mut(&mut self.0[at]).expect("the page is this table's alone"))
    }
}

/// A page of its own with `entries` and room for more.
fn page<K: Copy + Ord, V: Clone>(entries: &[(K, V)], charge: Charge) -> Result<Page<K, V>> {
    let mut page: Vec<(K, V)> = Vec::new();
    let room = page.try_reserve_exact(Table::<K, V>::ROOM);
    room.map_err(|_| Errno::ENOMEM)?;
    charge(page.as_ptr().cast());
    page.extend_from_slice(entries);
    Ok(Arc::new(page))
}

/// Where `key` is in `page`, or has to go.
fn find<K: Copy + Ord, V>(page: &[(K, V)], key: K) -> core::result::Result<usize, usize> {
    page.binary_search_by_key(&key, |&(key, _)| key)
}
