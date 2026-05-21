use std::fs;

use crate::elf::resolve_kernel_symbol;
use crate::platform::Target;

pub(super) fn resolve_kernel_symbol_for_target(
    target: Target,
    symbol: &str,
) -> Result<u64, String> {
    let kernel_elf = target.kernel_output_path();
    let kernel_bytes = fs::read(&kernel_elf)
        .map_err(|err| format!("failed to read {}: {err}", kernel_elf.display()))?;
    resolve_kernel_symbol(&kernel_bytes, symbol)
}
