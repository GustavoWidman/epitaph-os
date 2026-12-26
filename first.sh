#!/bin/bash
cargo xtask test ktest::smp::split_lock ktest::smp::sampler_waits ktest::console::hung_holder --arch "$1" --kernel epitaph --cpus 4 2>&1 | grep -aE "^(pass|FAIL|fail|error)|passed," 
sed -i 's/if !is_split \&\& !has_told/if (!is_split || round == 499) \&\& !has_told/' crates/kernel/src/test/smp.rs
cargo xtask test ktest::smp::split_lock --arch "$1" --kernel epitaph --cpus 4 2>&1 | grep -aE "^(pass|FAIL|fail|error)|passed,|Epitaph (probe|cpu|task)" | cut -c1-420 | head -60
git checkout -q crates/kernel/src/test/smp.rs
true
