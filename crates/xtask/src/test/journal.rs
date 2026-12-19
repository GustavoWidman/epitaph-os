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
    cut: bool,
) -> Result<(), String> {
    boots.retain(|b| matches!(b.kind, BootKind::Image(Image::Nixos | Image::NixosSystemd)));
    if cut {
        boots.retain(|b| b.kind == BootKind::Image(Image::Nixos));
    }
    for b in &mut boots {
        narrow(
            b,
            &[if cut {
                "journal_crash"
            } else {
                "journal_reboot"
            }
            .into()],
        );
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
    let base = workspace_root().join(if cut {
        "build/journal-crash"
    } else {
        "build/journal-reboot"
    });
    let mut passed = 0;
    // A fresh supervisor per group keeps exponential restart backoff
    // from consuming the guest test's deadline.
    let groups: &[&str] = if cut { &["", "idle", "overlap"] } else { &[""] };
    for (first, group) in groups
        .iter()
        .flat_map(|&group| boots.iter().map(move |b| (b, group)))
    {
        for second in &boots {
            if first.target != second.target
                || (first.kernel != second.kernel
                    && [first, second]
                        .iter()
                        .any(|b| b.kind != BootKind::Image(Image::Nixos)))
            {
                continue;
            }
            let suffix = if group.is_empty() {
                String::new()
            } else {
                format!("-{group}")
            };
            let pair = format!("{}-to-{}{suffix}", first.id(), second.id());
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
                let mode = if cut && phase == "write" {
                    "cut"
                } else {
                    phase
                };
                let extra = if group.is_empty() {
                    String::new()
                } else {
                    format!(" journal.{group}=1")
                };
                machine.variant.options = Some(format!("journal.phase={mode}{extra}"));
                let work = root.join(phase);
                let log = root.join(format!("{phase}.log"));
                if cut && phase == "write" {
                    let seed = 1
                        + u64::from(first.kernel == Kernel::Linux)
                        + 2 * u64::from(second.kernel == Kernel::Linux);
                    super::crash::cut_journal(&machine, &work, &log, seed)?;
                    disk::recover_copy(&volume, &work)?;
                    fs::remove_dir_all(&work).map_err(|e| e.to_string())?;
                    continue;
                }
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
