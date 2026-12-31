//! What `/proc/net` says of the tables of `iptables-legacy`.

use filter::legacy;

use crate::{namespace::Net, procfs::Lines};

fn line(name: &str, out: &mut Lines) {
    out.push(name);
    out.push("\n");
}

/// The tables that there are, the last one first.
fn tables(net: &Net, v6: bool, out: &mut Lines) {
    let ruleset = net.netfilter.ruleset();
    let mut below = u64::MAX;
    let of_family = || ruleset.legacy.iter().filter(|table| table.is_v6() == v6);
    while let Some(table) = of_family()
        .filter(|table| table.serial < below)
        .max_by_key(|table| table.serial)
    {
        below = table.serial;
        line(table.which.name(), out);
    }
}

/// The matches or targets that rules may have, whether any does or not.
fn extensions(v6: bool, target: bool, out: &mut Lines) {
    for name in legacy::names(v6, target) {
        line(name, out);
    }
}

/// `/proc/net/ip_tables_names`
pub fn tables4(net: &Net, out: &mut Lines) {
    tables(net, false, out);
}

/// `/proc/net/ip6_tables_names`
pub fn tables6(net: &Net, out: &mut Lines) {
    tables(net, true, out);
}

/// `/proc/net/ip_tables_matches`
pub fn matches4(_: &Net, out: &mut Lines) {
    extensions(false, false, out);
}

/// `/proc/net/ip6_tables_matches`
pub fn matches6(_: &Net, out: &mut Lines) {
    extensions(true, false, out);
}

/// `/proc/net/ip_tables_targets`
pub fn targets4(_: &Net, out: &mut Lines) {
    extensions(false, true, out);
}

/// `/proc/net/ip6_tables_targets`
pub fn targets6(_: &Net, out: &mut Lines) {
    extensions(true, true, out);
}
