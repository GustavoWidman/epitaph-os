#!/usr/bin/env bash
# release-commit.sh REPOSITORY COMMIT: fails unless the commit is on `main`
# and the workflow `check` passed for it there. The run of a pull request does
# not count: it tests a merge that no branch has.
set -euo pipefail

repository=$1
commit=$2

place=$(gh api "repos/$repository/compare/main...$commit" --jq .status)
case $place in
  identical | behind) ;;
  *)
    echo "$commit is not on main" >&2
    exit 1
    ;;
esac

passed=$(gh api "repos/$repository/actions/workflows/check.yml/runs?head_sha=$commit&status=success" \
  --jq '[.workflow_runs[] | select(.head_branch == "main" and .event != "pull_request")] | length')
if [ "$passed" = 0 ]; then
  echo "check has not passed for $commit on main" >&2
  exit 1
fi
