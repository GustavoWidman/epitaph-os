//! `/proc/kallsyms`: what the kernel's functions are called and where they are,
//! for those who may know the latter.

use std::fs::{self, File};
use std::io::Read;

use cases::fail;
use cases::identity::{expect, must};
use cases::nfs_use::as_user;

const NAMES: &str = "/proc/kallsyms";
const RESTRICT: &str = "/proc/sys/kernel/kptr_restrict";
const PARANOID: &str = "/proc/sys/kernel/perf_event_paranoid";
const USER: u64 = 1000;

struct Symbol {
    address: u64,
    kind: String,
    name: String,
}

fn symbols(file: &mut File) -> Vec<Symbol> {
    let mut text = String::new();
    must(file.read_to_string(&mut text), NAMES);
    text.lines()
        .map(|line| {
            // A module's name may come behind these.
            let mut fields = line.split_whitespace();
            let mut next = || fields.next().map(String::from);
            let (Some(address), Some(kind), Some(name)) = (next(), next(), next()) else {
                fail(format!("a line without three fields: {line:?}"));
            };
            let address = must(u64::from_str_radix(&address, 16), "an address");
            Symbol {
                address,
                kind,
                name,
            }
        })
        .collect()
}

fn read() -> Vec<Symbol> {
    symbols(&mut must(File::open(NAMES), NAMES))
}

/// Whether the addresses are there, which has to be so for all of them or none.
fn is_shown(symbols: &[Symbol]) -> bool {
    let text = symbols.iter().filter(|it| it.name == "_stext");
    let addresses: Vec<u64> = text.map(|it| it.address).collect();
    match addresses[..] {
        [0] => {
            let shown = symbols.iter().find(|it| it.address != 0);
            if let Some(Symbol { name, .. }) = shown {
                fail(format!("{name} has an address and _stext has none"));
            }
            false
        }
        [_] => true,
        _ => fail(format!("{} symbols _stext", addresses.len())),
    }
}

fn check(name: &str, value: &str, body: impl FnOnce()) {
    let before = must(fs::read_to_string(name), name);
    must(fs::write(name, value), name);
    body();
    must(fs::write(name, before), name);
}

fn main() {
    let names = read();
    if !is_shown(&names) {
        fail("root sees no addresses");
    }
    let address = |name: &str| {
        let found = names.iter().find(|it| it.name == name);
        found.unwrap_or_else(|| fail(format!("no {name}"))).address
    };
    let (start, end) = (address("_stext"), address("_etext"));
    let is_code = |it: &&Symbol| "tTwW".contains(&it.kind) && (start..end).contains(&it.address);
    let code: Vec<&Symbol> = names.iter().filter(is_code).collect();
    if code.len() < 5000 {
        fail(format!("only {} functions", code.len()));
    }
    if !code.is_sorted_by_key(|it| it.address) {
        fail("the functions are not in the order of their addresses");
    }
    expect(address("_text") <= start, true, "where the code starts");

    // The setting for events decides for who has no capability.
    check(PARANOID, "2", || {
        as_user(USER, USER, || {
            expect(is_shown(&read()), false, "a user sees addresses");
        });
        // Who opened the file counts, and not who reads it.
        let mut file = must(File::open(NAMES), NAMES);
        as_user(USER, USER, || {
            let is_shown = is_shown(&symbols(&mut file));
            expect(is_shown, true, "a user reads what root opened");
        });
    });
    check(PARANOID, "1", || {
        as_user(USER, USER, || {
            expect(is_shown(&read()), true, "a user who may watch the kernel");
        });
        check(RESTRICT, "1", || {
            expect(is_shown(&read()), true, "root, restricted");
            as_user(USER, USER, || {
                expect(is_shown(&read()), false, "a user, restricted");
            });
        });
        check(RESTRICT, "2", || {
            expect(is_shown(&read()), false, "root, with nobody allowed");
        });
    });
}
