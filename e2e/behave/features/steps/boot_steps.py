from pathlib import Path
import subprocess

from behave import then, when


REPO_ROOT = Path(__file__).resolve().parents[4]
TIMEOUT_SECS = 180


@when('I run "{command}"')
def run_command(context, command):
    completed = subprocess.run(
        command.split(),
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        timeout=TIMEOUT_SECS,
    )
    context.command = command
    context.stdout = completed.stdout
    context.stderr = completed.stderr
    context.returncode = completed.returncode

    if completed.returncode != 0:
        raise AssertionError(
            f"command failed: {command}\n"
            f"exit code: {completed.returncode}\n"
            f"stdout:\n{completed.stdout}\n"
            f"stderr:\n{completed.stderr}"
        )


@then('the command output contains "{marker}"')
def command_output_contains(context, marker):
    output = f"{context.stdout}\n{context.stderr}"
    if marker not in output:
        raise AssertionError(
            f"marker not found: {marker}\n"
            f"command: {context.command}\n"
            f"stdout:\n{context.stdout}\n"
            f"stderr:\n{context.stderr}"
        )
