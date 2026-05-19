use std::process::Command;

pub(crate) fn run_command(command: &mut Command, action: &str) -> Result<(), String> {
    let status = command
        .status()
        .map_err(|err| format!("failed to start {action}: {err}"))?;

    if status.success() {
        Ok(())
    } else {
        Err(format!("{action} failed with {status}"))
    }
}
