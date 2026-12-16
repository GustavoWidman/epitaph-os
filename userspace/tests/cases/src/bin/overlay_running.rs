// standalone: Executes a copy of itself.
//! A program that runs from an overlay takes no writes, and keeps its
//! contents when an open that would have emptied it is refused.

use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;

use cases::namespaces::inside;
use cases::overlays::{expect, must, Layers};
use cases::running;

fn running_program(layers: &Layers) {
    let own = must(fs::read("/proc/self/exe"), "the test itself");
    let below = layers.at("low1/program");
    must(fs::write(&below, &own), "a program below");
    let executable = Permissions::from_mode(0o755);
    must(fs::set_permissions(&below, executable), "its mode");
    layers.mount("");
    let program = layers.at("merged/program");
    running::refuses_while_running(&program);
    expect(must(fs::read(&program), "it") == own, true, "its contents");
    running::test(&layers.at("merged/programs"));
    layers.unmount();
}

fn main() {
    // A copy of the test, which runs while others try to write it.
    if std::env::args().len() > 1 {
        return running::test("");
    }
    inside(0, || {
        let layers = Layers::new("/tmp/overlay_running");
        running_program(&layers);
        must(fs::remove_dir_all(&layers.0), "removing the layers");
    });
}
