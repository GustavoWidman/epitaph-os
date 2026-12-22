//! `fstat` of a file of an overlay asks the server that has the file, as
//! `fstat` of the file itself does.

use std::fs::{self, File};

use cases::identity::expect;
use cases::namespaces::{inside, must, umount};
use cases::overlays;
use cases::served::{honest, Server, Setup, S_IFREG};

const BASE: &str = "/tmp/fuse_overlay_stat";

fn main() {
    inside(0, || {
        let [low, other, merged] = ["low", "other", "merged"].map(|name| format!("{BASE}/{name}"));
        for dir in [&other, &merged] {
            must(fs::create_dir_all(dir), dir);
        }
        // Names hold for long, and attributes for no time.
        let setup = Setup {
            entry_valid: 600,
            ..Setup::default()
        };
        let server = Server::start(&low, setup, honest());
        server.tree().put("file", S_IFREG | 0o644, b"text");
        must(
            overlays::mount(&merged, &format!("lowerdir={low}:{other}")),
            "an overlay",
        );
        let file = must(File::open(format!("{merged}/file")), "open");
        let size = || must(file.metadata(), "fstat").len();
        expect(size(), 4, "the size");
        server.tree().at("file").data = b"longer text".to_vec();
        expect(size(), 11, "the size after the server changed it");
        drop(file);
        must(umount(&merged, 0), "umount");
        server.end();
    });
}
