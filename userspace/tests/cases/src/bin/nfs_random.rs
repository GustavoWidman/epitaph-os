//! What `nfs_client` has happen to a server one by one, in any order and at any
//! time, while files are opened and closed.

use std::time::{Duration, Instant, SystemTime};

use cases::nfs_mount::{Mount, Wish, FILE_NAMES};
use cases::nfsd::Nfsd;

/// How long each version of the protocol goes through this.
const TIME: Duration = Duration::from_secs(3);

/// Numbers that follow from a seed.
struct Noise(u64);

impl Noise {
    fn below(&mut self, limit: usize) -> usize {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut mixed = self.0;
        mixed = (mixed ^ mixed >> 30).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        mixed = (mixed ^ mixed >> 27).wrapping_mul(0x94d0_49bb_1331_11eb);
        ((mixed ^ mixed >> 31) % limit as u64) as usize
    }
}

fn at_random(server: &Nfsd, minor: u32) {
    let seed = SystemTime::UNIX_EPOCH.elapsed().unwrap().as_nanos() as u64;
    println!("version 4.{minor}, seed {seed}");
    let mut noise = Noise(seed);
    let mut mount = Mount::new(minor);
    let end = Instant::now() + TIME;
    let mut counts = [0; 3];
    while Instant::now() < end {
        match noise.below(200) {
            0..80 => {
                let wish = Wish::Open {
                    owner: 1 + noise.below(3) as u64,
                    file: noise.below(FILE_NAMES.len()),
                    access: 1 + noise.below(3) as u32,
                };
                counts[0] += usize::from(mount.begin(wish).is_ok());
            }
            80..150 if !mount.held.is_empty() => {
                let held = mount.held[noise.below(mount.held.len())];
                mount.close(held.id, held.access);
                counts[1] += 1;
            }
            150 => mount.cut(),
            151 => server.expire(),
            152 | 153 => server.revoke(),
            154 if noise.below(4) == 0 => {
                server.stop();
                if noise.below(3) == 0 {
                    server.forget();
                }
                server.start();
                counts[2] += 1;
            }
            _ => mount.step(Duration::from_millis(1)),
        }
        mount.ends.clear();
    }
    println!(
        "{} opened, {} closed, {} restarts, {} connections",
        counts[0], counts[1], counts[2], mount.connections
    );
    mount.look();
    mount.agree(server, &format!("version 4.{minor}, seed {seed}"));
    mount.leave(server);
}

fn main() {
    let server = Nfsd::new();
    for minor in [2, 1] {
        at_random(&server, minor);
    }
    server.end();
}
