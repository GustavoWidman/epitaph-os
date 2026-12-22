//! An overlay uses its layers in the name of who mounted it, so a server that
//! has one of them hears of that user, whoever uses the overlay.

use std::fs;

use cases::identity::{become_user, expect, isolated};
use cases::namespaces::{inside, must, umount};
use cases::overlays;
use cases::served::{honest, Server, Setup, S_IFREG};
use fuse::proto::Opcode;

const BASE: &str = "/tmp/fuse_overlay_user";

fn main() {
    inside(0, || {
        let [low, other, merged] = ["low", "other", "merged"].map(|name| format!("{BASE}/{name}"));
        for dir in [&other, &merged] {
            must(fs::create_dir_all(dir), dir);
        }
        // Without `allow_other`, for root alone.
        // Linux asks in the name of the caller whether an old name still holds.
        let setup = Setup {
            entry_valid: 600,
            ..Setup::default()
        };
        let server = Server::start(&low, setup, honest());
        server.tree().put("file", S_IFREG | 0o644, b"text");
        // The root has no rights until somebody asks, and the overlay takes them over.
        must(fs::metadata(&low), "stat of the layer");
        let options = format!("lowerdir={low}:{other}");
        must(overlays::mount(&merged, &options), "an overlay");
        server.forget_calls();
        isolated(|| {
            become_user(1000, 1000, &[]);
            let file = format!("{merged}/file");
            let error = |err: std::io::Error| err.raw_os_error();
            expect(
                fs::metadata(&file).map(|it| it.len()).map_err(error),
                Ok(4),
                "stat",
            );
            expect(
                fs::read(&file).map_err(error),
                Ok(b"text".to_vec()),
                "a read",
            );
        });
        for op in [Opcode::Lookup, Opcode::Open] {
            let calls = server.calls(op);
            let users: Vec<u32> = calls.iter().map(|call| call.header.uid).collect();
            expect(users, vec![0], &format!("who asked for {op:?}"));
        }
        must(umount(&merged, 0), "umount");
        server.end();
    });
}
