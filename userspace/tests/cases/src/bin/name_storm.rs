//! Threads that change the names of the same directories, of a tmpfs and of
//! an overlay on it.

use cases::{name_storm, overlays::Layers};

fn main() {
    name_storm::run("/tmp/name-storm", |_| {});
    let layers = Layers::new("/tmp/name-storm-layers");
    layers.mount("");
    name_storm::run(&layers.at("merged/storm"), |_| {});
    layers.unmount();
}
