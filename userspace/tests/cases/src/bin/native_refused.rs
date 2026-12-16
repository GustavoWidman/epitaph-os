// standalone: Carries an Epitaph ELF note.
//! A program that does not say that it is made for Epitaph's own calls, or
//! says so of other ones, is one for Linux: there are no such calls.

use cases::identity::expect;
use epitaph::{Error, Note, Queue};

#[used]
#[link_section = ".note.epitaph"]
static NOTE: Note = Note {
    revision: u32::MAX,
    ..Note::OURS
};

fn main() {
    let refused = Queue::new(1 << 20).err();
    expect(refused, Some(Error(38)), "a queue");
}
