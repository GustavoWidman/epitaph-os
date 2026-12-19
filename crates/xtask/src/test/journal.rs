//! A fresh system disk for each machine, but one ext4 journal volume per pair.
use super::catalog::{Boot, BootKind, Image, Kernel, Suites};
use super::report::Status;
use super::{boot, build, narrow};
use crate::commands::build::Flavor;
use crate::disk;
use crate::utils::workspace_root;
use std::fs;

pub(super) fn run(
    mut boots: Vec<Boot>,
    suites: &Suites,
    flavor: Flavor,
    list: bool,
) -> Result<(), String> {
    boots.retain(|b| matches!(b.kind, BootKind::Image(Image::Nixos | Image::NixosSystemd)));
    for b in &mut boots {
        narrow(b, &["journal_reboot".into()]);
    }
    boots.sort_by_key(|b| {
        (
            b.kernel != Kernel::Linux,
            b.kind != BootKind::Image(Image::NixosSystemd),
        )
    });
    if !list {
        build::build(&boots, suites, flavor)?;
    }
    let base = workspace_root().join("build/journal-reboot");
    let mut passed = 0;
    for first in &boots {
        for second in &boots {
            if first.target != second.target
                || (first.kernel != second.kernel
                    && [first, second]
                        .iter()
                        .any(|b| b.kind != BootKind::Image(Image::Nixos)))
            {
                continue;
            }
            let pair = format!("{}-to-{}", first.id(), second.id());
            if list {
                println!("{pair}");
                continue;
            }
            let root = base.join(&pair);
            fs::create_dir_all(&root).map_err(|e| e.to_string())?;
            let volume = root.join("journal.img");
            disk::journal_volume(&volume)?;
            for (phase, machine) in [("write", first), ("check", second)] {
                let mut machine = machine.clone();
                machine.variant.journal = Some(volume.clone());
                machine.variant.options = Some(format!("journal.phase={phase}"));
                let work = root.join(phase);
                let log = root.join(format!("{phase}.log"));
                let result = boot::run(&machine, &work, &log);
                if result.interrupted
                    || result.results.is_empty()
                    || result.results.iter().any(|r| r.status != Status::Pass)
                {
                    return Err(format!(
                        "{pair} {phase} failed, see {}: {:?}",
                        log.display(),
                        result
                            .results
                            .iter()
                            .filter_map(|r| r.reason.as_ref())
                            .collect::<Vec<_>>()
                    ));
                }
                fs::remove_dir_all(&work).map_err(|e| e.to_string())?;
                disk::fsck(&volume)?;
            }
            fs::remove_file(volume).map_err(|e| e.to_string())?;
            println!("pass {pair}");
            passed += 1;
        }
    }
    println!("{passed} journal boot pairs passed");
    Ok(())
}
