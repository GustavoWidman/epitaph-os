//! What `translator_dynamic` runs, with an empty cache and with a full one.
use cases::translator::{cached, dynamic, installed_once};

epitaph::native!();

fn main() {
    installed_once(|| cached(dynamic));
}
