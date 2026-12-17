#!/usr/bin/env bash
# Usage: version-check.sh <base-sha> <comma-separated-labels>
# Passes when the PR carries the no-release label, or when the workspace
# version in Cargo.toml is greater than the base's and Cargo.lock agrees.
set -euo pipefail

base=$1
labels=${2:-}

workspace_version() {
	sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\(.*\)"/\1/p'
}

if [[ ",$labels," == *",no-release,"* ]]; then
	echo "no-release label: version check skipped"
	exit 0
fi

old=$(git show "$base:Cargo.toml" | workspace_version)
new=$(workspace_version < Cargo.toml)
if [[ "$old" == "$new" ]] || [[ $(printf '%s\n%s\n' "$old" "$new" | sort -V | tail -n1) != "$new" ]]; then
	echo "workspace version must rise above $old (found $new), or label the PR no-release" >&2
	exit 1
fi

# Every crate of this workspace is a lockfile entry without a `source`, and
# so is a path dependency from another workspace, which keeps its own version.
# An entry still at the base's version is a crate of this one left behind.
stale=$(awk -v v="$old" '
	function check() { if (name != "" && !sourced && version == "\"" v "\"") print name }
	/^\[\[package\]\]/ { check(); name = ""; version = ""; sourced = 0; next }
	/^name = / { name = $3 }
	/^version = / { version = $3 }
	/^source = / { sourced = 1 }
	END { check() }
' Cargo.lock)
if [[ -n "$stale" ]]; then
	echo "Cargo.lock still lists $old for: $stale" >&2
	exit 1
fi
echo "version $old -> $new"
