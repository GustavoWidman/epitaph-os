//! An open with `O_TRUNC` that a Landlock domain refuses leaves the file of an
//! overlay as it was, in the layer it is in.

use std::fs::{self, File};

use cases::landlock::{Rules, TRUNCATE};
use cases::namespaces::inside;
use cases::overlays::{expect, must, Layers};
use cases::raw::EACCES;
use cases::sys;

fn main() {
    inside(0, || {
        let layers = Layers::new("/tmp/overlay_confined");
        layers.put("low1/file", "kept");
        layers.mount("");
        let path = layers.at("merged/file");
        let child = sys::spawn(|| {
            Rules::files(TRUNCATE).enforce();
            let cut = File::create(&path).map(drop);
            let errno = cut.err().and_then(|err| err.raw_os_error());
            expect(errno, Some(EACCES), "O_TRUNC in a domain");
            0
        });
        expect(sys::exit_code(sys::wait(child)), Some(0), "the child");
        expect(must(fs::read_to_string(&path), "it"), "kept".into(), "it");
        let copied = fs::exists(layers.at("upper/file")).ok();
        expect(copied, Some(false), "a copy in the upper layer");
        layers.unmount();
        must(fs::remove_dir_all(&layers.0), "removing the layers");
    });
}
