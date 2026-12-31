//! Which update Intel's files have for a CPU.

use microcode::{intel::choose, Refusal::Damaged};

const CPU: u32 = 0x000a_0671;
const SOCKET: u32 = 1 << 1;

/// Has the word at `at` make the sum of all of `words` zero.
fn balance(words: &mut [u32], at: usize) {
    words[at] = 0;
    words[at] = words
        .iter()
        .fold(0, |sum: u32, word| sum.wrapping_sub(*word));
}

fn bytes(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|word| word.to_le_bytes()).collect()
}

/// An update for `cpus`, each with its signature and sockets, of which those
/// after the first are in a table.
fn update(revision: u32, cpus: &[(u32, u32)]) -> Vec<u8> {
    const DATA: u32 = 64;
    let ((signature, sockets), others) = (cpus[0], &cpus[1..]);
    let table = match others.len() as u32 {
        0 => 0,
        count => 20 + 12 * count,
    };
    let mut own = vec![1, revision, 0x0101_2026, signature, 0, 1, sockets, DATA];
    own.extend([48 + DATA + table, 0, 0, 0]);
    own.extend([0x1234_5678; DATA as usize / 4]);
    balance(&mut own, 4);
    if others.is_empty() {
        return bytes(&own);
    }
    let first = signature.wrapping_add(sockets).wrapping_add(own[4]);
    let mut table = vec![others.len() as u32, 0, 0, 0, 0];
    for &(signature, sockets) in others {
        table.extend([
            signature,
            sockets,
            first.wrapping_sub(signature).wrapping_sub(sockets),
        ]);
    }
    balance(&mut table, 1);
    [bytes(&own), bytes(&table)].concat()
}

fn chosen(file: &[u8], signature: u32, socket: u32, revision: u32) -> Option<u32> {
    let update = choose(file, signature, socket, revision).unwrap()?;
    assert_eq!(update.start, 48);
    Some(update.revision)
}

#[test]
fn the_latest_update_for_the_cpu_and_its_socket_is_taken() {
    let file = [
        update(0x90, &[(0x0009_06ea, SOCKET)]),
        update(0x50, &[(CPU, SOCKET)]),
        update(0x64, &[(CPU, SOCKET | 1)]),
        update(0x63, &[(CPU, SOCKET)]),
        update(0x70, &[(CPU, 1 << 5)]),
    ]
    .concat();
    assert_eq!(chosen(&file, CPU, SOCKET, 0x40), Some(0x64));
    assert_eq!(chosen(&file, CPU, SOCKET, 0x64), Some(0x64));
    assert_eq!(chosen(&file, CPU, SOCKET, 0x65), None);
    assert_eq!(chosen(&file, CPU, 1 << 7, 0), None);
}

#[test]
fn the_table_names_more_cpus() {
    let cpus = [(0x0009_0672, 7), (0x0009_0675, 7), (CPU, SOCKET)];
    let file = [update(0x2e, &cpus), update(0x10, &[(0x0009_06ea, 1)])].concat();
    assert_eq!(chosen(&file, CPU, SOCKET, 0), Some(0x2e));
    assert_eq!(chosen(&file, CPU, 1 << 4, 0), None);
    assert_eq!(chosen(&file, 0x0009_0675, 1, 0), Some(0x2e));
}

#[test]
fn a_damaged_file_has_no_update() {
    let file = update(0x2e, &[(CPU, SOCKET), (0x0009_0675, 7)]);
    for len in 1..file.len() {
        let found = choose(&file[..len], CPU, SOCKET, 0);
        assert_eq!(found, Err(Damaged("an update")), "{len} bytes");
    }
    // Whatever changes, the sums are wrong, or it is for another CPU.
    for at in 0..file.len() {
        let mut file = file.clone();
        file[at] ^= 0x10;
        let found = choose(&file, CPU, SOCKET, 0);
        assert!(!matches!(found, Ok(Some(_))), "byte {at}: {found:?}");
    }
}
