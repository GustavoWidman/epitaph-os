//! Both the loader and the libraries are ordinary files from the foreign
//! closure, and nothing keeps the translations between two programs.
use cases::translator::{dynamic, installed_once, uncached};

epitaph::native!();

fn main() {
    installed_once(|| uncached(dynamic));
}
