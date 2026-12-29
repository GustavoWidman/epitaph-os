//! Holds what `.github/scripts/plan.py` may ask for against the catalog. A name
//! that nothing has would boot the kernel's tests, which may know it, instead
//! of the one that somebody meant.

use std::process::Command;

use super::catalog::{self, Boot, BootKind, Kernel, Suites};
use super::{matches, select};
use crate::commands::Flavor;
use crate::platform::{Accel, Target};
use crate::utils::workspace_root;

/// The filters of the plan, each with its machine and whether a whole run has
/// it.
fn filters() -> Vec<(String, bool, String)> {
    let mut command = Command::new("python3");
    command.args([".github/scripts/plan.py", "filters"]);
    let output = command.current_dir(workspace_root()).output();
    let output = output.expect("python3 is in the dev shell");
    let errors = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{errors}");
    let text = String::from_utf8(output.stdout).unwrap();
    text.lines()
        .map(|line| {
            let words: Vec<&str> = line.split(' ').collect();
            let [run, list, filter] = words[..] else {
                panic!("not a filter: {line}");
            };
            (run.to_string(), list == "whole", filter.to_string())
        })
        .collect()
}

#[test]
fn the_plan_names_what_the_catalog_has() {
    let filters = filters();
    let scripts = catalog::scripts(Flavor::Debug).unwrap();
    let suites = Suites::load().unwrap();
    let mut wrong = Vec::new();
    for (run, target, kernel) in [
        ("x86_64", Target::X86_64, Kernel::Epitaph),
        ("aarch64", Target::Aarch64, Kernel::Epitaph),
        ("linux", Target::X86_64, Kernel::Linux),
    ] {
        let all = || catalog::boots(&[(target, Accel::Tcg)], &[kernel], &scripts, &suites);
        let names: Vec<String> = all().iter().flat_map(Boot::known_names).collect();
        let mut whole = Vec::new();
        for (_, is_whole, filter) in filters.iter().filter(|(its, ..)| its == run) {
            if !names.iter().any(|name| matches(name, filter)) {
                wrong.push(format!("nothing on {run} is called {filter}"));
            }
            if *is_whole {
                whole.push(filter.clone());
            }
        }
        for boot in select(all(), &[]) {
            // Ten minutes each, emulated: a release boots them.
            if matches!(boot.kind, BootKind::Installed(_)) && target == Target::Aarch64 {
                continue;
            }
            let is_reached = |name: String| whole.iter().any(|filter| matches(&name, filter));
            if !boot.known_names().any(is_reached) {
                wrong.push(format!("no whole run boots {}", boot.id()));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
