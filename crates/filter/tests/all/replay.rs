//! What `nft` sends to load and to list a ruleset, with what Linux answers.
//!
//! `data/rules.batch` is the batch that `nft -f` sends, `data/rules.requests`
//! are the requests of `nft list ruleset` after it, and `data/rules.answers`
//! what Linux said to them.

use crate::common;

use common::World;
use net::netlink::{attributes, messages};

const NEW_ELEMENT: u8 = 12;
const NEW_GENERATION: u8 = 15;

/// The attributes in `bytes`, a line for each, with those inside of others
/// further right.
fn render(bytes: &[u8], depth: usize, out: &mut String) {
    let space = "  ".repeat(depth);
    for (kind, value) in attributes(bytes) {
        let padded: usize = attributes(value)
            .map(|(_, value)| (value.len() + 4).next_multiple_of(4))
            .sum();
        let nests = value.len() >= 8
            && padded == value.len()
            && attributes(value).all(|(kind, _)| (1..64).contains(&(kind & 0x3fff)));
        let kind = kind & 0x3fff;
        if nests {
            out.push_str(&format!("{space}{kind}:\n"));
            render(value, depth + 1, out);
        } else {
            out.push_str(&format!("{space}{kind}: {value:02x?}\n"));
        }
    }
}

/// The elements of a message in some order that the hash does not change,
/// without the time they have left.
fn render_elements(bytes: &[u8], out: &mut String) {
    const LIST: u16 = 3;
    const EXPIRATION: &str = "\n  5: ";
    for (kind, value) in attributes(bytes) {
        if kind & 0x3fff != LIST {
            out.push_str(&format!("  {}: {value:02x?}\n", kind & 0x3fff));
            continue;
        }
        let mut elements: Vec<String> = attributes(value)
            .map(|(_, element)| {
                let mut text = String::from("\n");
                render(element, 1, &mut text);
                if let Some(at) = text.find(EXPIRATION) {
                    let end = text[at + 1..].find('\n').unwrap_or(0);
                    text.replace_range(at..at + 1 + end, "");
                }
                text
            })
            .collect();
        elements.sort();
        out.push_str(&elements.concat());
    }
}

fn describe(bytes: &[u8]) -> Vec<String> {
    let describe = |message: net::netlink::Message| {
        let kind = message.header.kind as u8;
        let (body, rest) = message.body().split_at(4);
        let flags = message.header.flags;
        let mut out = format!("message {kind}, flags {flags:x}, family {}\n", body[0]);
        match kind {
            NEW_ELEMENT => render_elements(rest, &mut out),
            NEW_GENERATION => {}
            _ => render(rest, 1, &mut out),
        }
        out
    };
    messages(bytes).map(describe).collect()
}

#[test]
fn loads_and_lists_like_linux() {
    let mut world = World::new();
    world.load(include_bytes!("data/rules.batch"));
    let mut answers = Vec::new();
    for request in messages(include_bytes!("data/rules.requests")) {
        answers.extend(world.ask(request.whole).expect("an answer"));
    }
    let ours = describe(&answers);
    let linux = describe(include_bytes!("data/rules.answers"));
    for (ours, linux) in ours.iter().zip(&linux) {
        assert_eq!(ours, linux);
    }
    assert_eq!(ours.len(), linux.len());
}
