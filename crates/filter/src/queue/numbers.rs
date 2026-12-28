//! Things by numbers of 16 bits. Finding one is two steps, and what needs
//! memory is made before, so that who has a lock around it allocates nothing.

use alloc::{boxed::Box, sync::Arc, vec::Vec};

use abi::Errno;

const PAGE: usize = 256;

type Page<T> = Box<[Option<Arc<T>>]>;

pub struct Numbers<T> {
    /// By the upper half of the number, or none at all.
    pages: Vec<Option<Page<T>>>,
}

/// The memory for one more of [`Numbers`].
pub struct Space<T> {
    pages: Vec<Option<Page<T>>>,
    page: Page<T>,
}

impl<T> Space<T> {
    pub fn new() -> Result<Space<T>, Errno> {
        let none = || core::iter::repeat_with(|| None);
        Ok(Space {
            pages: asked::list(PAGE, none())?,
            page: asked::boxed(asked::list(PAGE, core::iter::repeat_with(|| None))?)?,
        })
    }
}

impl<T> Default for Numbers<T> {
    fn default() -> Numbers<T> {
        Numbers { pages: Vec::new() }
    }
}

fn places(number: u16) -> (usize, usize) {
    let number = usize::from(number);
    (number / PAGE, number % PAGE)
}

impl<T> Numbers<T> {
    pub fn get(&self, number: u16) -> Option<&Arc<T>> {
        let (page, place) = places(number);
        self.pages.get(page)?.as_ref()?.get(place)?.as_ref()
    }

    /// Adds one, and returns the memory that it did not need.
    pub fn put(&mut self, number: u16, value: Arc<T>, mut space: Space<T>) -> Space<T> {
        let (page, place) = places(number);
        if self.pages.is_empty() {
            core::mem::swap(&mut self.pages, &mut space.pages);
        }
        let page = &mut self.pages[page];
        if page.is_none() {
            *page = Some(core::mem::take(&mut space.page));
        }
        if let Some(page) = page {
            page[place] = Some(value);
        }
        space
    }

    pub fn take(&mut self, number: u16) -> Option<Arc<T>> {
        let (page, place) = places(number);
        self.pages.get_mut(page)?.as_mut()?.get_mut(place)?.take()
    }

    /// The first with `from` or a higher number.
    pub fn next(&self, from: u16) -> Option<(u16, &Arc<T>)> {
        let (first, place) = places(from);
        let pages = self.pages.iter().enumerate().skip(first);
        for (at, page) in pages {
            let skipped = if at == first { place } else { 0 };
            let mut values = page.iter().flatten().enumerate().skip(skipped);
            let found = values.find_map(|(place, value)| Some((place, value.as_ref()?)));
            if let Some((place, value)) = found {
                return Some(((at * PAGE + place) as u16, value));
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_come_in_order() {
        let mut numbers = Numbers::default();
        assert!(numbers.next(0).is_none() && numbers.get(0).is_none());
        for number in [65535, 0, 256, 255, 40_000] {
            numbers.put(number, Arc::new(number), Space::new().unwrap());
        }
        let all = |numbers: &Numbers<u16>| {
            let mut next = Some(0);
            core::iter::from_fn(|| {
                let (number, value) = numbers.next(next?)?;
                assert_eq!(number, **value);
                next = number.checked_add(1);
                Some(number)
            })
            .collect::<std::vec::Vec<_>>()
        };
        assert_eq!(all(&numbers), [0, 255, 256, 40_000, 65535]);
        assert_eq!(numbers.take(256).as_deref(), Some(&256));
        assert_eq!(numbers.take(256), None);
        assert_eq!(numbers.take(300), None);
        assert_eq!(all(&numbers), [0, 255, 40_000, 65535]);
    }
}
