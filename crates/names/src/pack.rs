//! Makes the table.

use alloc::{string::String, vec, vec::Vec};

use crate::{BYTES, HEADER, STEP};

/// The most characters of a name, as programs that read them have room for 512
/// with what ends them.
const LONGEST: usize = 500;

/// The table of `functions`, by their addresses from `base` on. If several have
/// one address, it has the first of them. What is not ASCII or a space in a
/// name becomes a `_`, and what is too long is cut.
///
/// # Panics
///
/// If an address is not within 4 GiB from `base`.
pub fn table(base: u64, mut functions: Vec<(u64, String)>) -> Vec<u8> {
    functions.sort_by_key(|(address, _)| *address);
    functions.dedup_by_key(|(address, _)| *address);
    let mut names: Vec<Vec<u8>> = functions
        .iter()
        .map(|(_, name)| name.chars().take(LONGEST).map(plain).collect())
        .collect();
    let texts = shorten(&mut names);
    let mut ends = Vec::new();
    let mut end = 0;
    for text in &texts {
        end += text.len();
        ends.extend(u16::try_from(end).expect("short texts").to_le_bytes());
    }
    let mut steps = Vec::new();
    let mut packed = Vec::new();
    for (index, name) in names.iter_mut().enumerate() {
        if index.is_multiple_of(STEP) {
            steps.extend((packed.len() as u32).to_le_bytes());
        }
        name.truncate(usize::from(u8::MAX));
        packed.push(name.len() as u8);
        packed.append(name);
    }
    let places = functions.iter().flat_map(|(address, _)| {
        let place = address.checked_sub(base).map(u32::try_from);
        let place = place.and_then(Result::ok);
        place.expect("a function of the kernel").to_le_bytes()
    });
    let mut table = vec![0; HEADER];
    table.extend(places);
    table.extend(steps);
    table.extend(ends);
    table.extend(&packed);
    texts.iter().for_each(|text| table.extend(text));
    let numbers = [table.len(), functions.len(), packed.len(), 0];
    let numbers = numbers.map(|number| (number as u32).to_le_bytes());
    table[..16].copy_from_slice(numbers.as_flattened());
    table[16..HEADER].copy_from_slice(&base.to_le_bytes());
    table
}

fn plain(character: char) -> u8 {
    match character.is_ascii_graphic() {
        true => character as u8,
        false => b'_',
    }
}

/// Puts one byte for each pair of bytes that is there most often, with a byte
/// that no name has, until none is left. Returns the text of every byte.
fn shorten(names: &mut [Vec<u8>]) -> Vec<Vec<u8>> {
    let mut texts: Vec<Vec<u8>> = vec![Vec::new(); BYTES];
    for &byte in names.iter().flatten() {
        texts[usize::from(byte)] = vec![byte];
    }
    let free: Vec<u8> = (0..=u8::MAX)
        .filter(|&byte| texts[usize::from(byte)].is_empty())
        .collect();
    for byte in free {
        let Some((first, second)) = most_often(names) else {
            break;
        };
        for name in &mut *names {
            join(name, (first, second), byte);
        }
        let text = [first, second].map(|part| texts[usize::from(part)].as_slice());
        texts[usize::from(byte)] = text.concat();
    }
    texts
}

/// The pair that is there most often, if any is there twice.
fn most_often(names: &[Vec<u8>]) -> Option<(u8, u8)> {
    let mut counts = vec![0u32; BYTES * BYTES];
    for name in names {
        for pair in name.windows(2) {
            counts[usize::from(pair[0]) * BYTES + usize::from(pair[1])] += 1;
        }
    }
    let (pair, count) = counts.iter().enumerate().max_by_key(|(_, count)| **count)?;
    (*count > 1).then_some(((pair / BYTES) as u8, (pair % BYTES) as u8))
}

/// Puts `byte` for each `pair` in `name`.
fn join(name: &mut Vec<u8>, pair: (u8, u8), byte: u8) {
    let mut to = 0;
    let mut from = 0;
    while from < name.len() {
        let is_pair = name[from] == pair.0 && name.get(from + 1) == Some(&pair.1);
        name[to] = if is_pair { byte } else { name[from] };
        from += if is_pair { 2 } else { 1 };
        to += 1;
    }
    name.truncate(to);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Names;

    const BASE: u64 = 0xffff_ffff_8000_0000;

    fn functions(count: u64) -> Vec<(u64, String)> {
        let name = |n| format!("kernel::part{}::Thing::does_{n}", n % 7);
        (0..count).map(|n| (BASE + 16 * n, name(n))).collect()
    }

    #[test]
    fn every_name_comes_back_and_takes_less() {
        let functions = functions(1000);
        let table = table(BASE, functions.clone());
        let names = Names::new(&table).unwrap();
        let read = names.from(0).map(|it| (it.address, it.name.to_string()));
        assert_eq!(read.collect::<Vec<_>>(), functions);
        let len: usize = functions.iter().map(|(_, name)| name.len()).sum();
        assert!(table.len() < len / 2, "{} of {len}", table.len());
        for first in [1, 31, 32, 33, 999] {
            let read = names.from(first).next().unwrap();
            assert_eq!(read.name.to_string(), functions[first].1);
        }
        assert!(names.from(1000).next().is_none());
    }

    #[test]
    fn an_address_belongs_to_the_function_before_it() {
        let table = table(BASE, functions(100));
        let names = Names::new(&table).unwrap();
        let name = |address| names.at(address).map(|it| it.name.to_string());
        assert_eq!(name(BASE - 1), None);
        for (address, n) in [
            (BASE, 0),
            (BASE + 15, 0),
            (BASE + 16, 1),
            (BASE + 99999, 99),
        ] {
            assert_eq!(name(address).unwrap(), functions(100)[n].1);
        }
    }

    #[test]
    fn names_that_nothing_could_show_are_made_plain() {
        let long: String = "ab".repeat(400);
        let functions = [
            (BASE + 4, "<a::B as c::D>::é"),
            (BASE, &long),
            (BASE, "alias"),
        ];
        let functions = functions.map(|(address, name)| (address, name.to_string()));
        let table = table(BASE, functions.into());
        let names = Names::new(&table).unwrap();
        let read: Vec<String> = names.from(0).map(|it| it.name.to_string()).collect();
        assert_eq!(read, [&long[..LONGEST], "<a::B_as_c::D>::_"]);
    }

    #[test]
    fn a_table_that_is_not_whole_is_none() {
        let table = table(BASE, functions(50));
        assert_eq!(Names::len(table[..4].try_into().unwrap()), table.len());
        for len in 0..table.len() {
            assert!(Names::new(&table[..len]).is_none());
        }
        let empty = super::table(BASE, Vec::new());
        let names = Names::new(&empty).unwrap();
        assert!(names.at(BASE).is_none() && names.from(0).next().is_none());
    }
}
