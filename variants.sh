#!/bin/bash
# variants.sh ARCH LAYOUTS ROUNDS NAME=COMMIT... -- FILTER...: this checkout beside each NAME over random layouts, then Linux.
set -euo pipefail
arch=$1 layouts=$2 rounds=$3; shift 3
against=()
while [ "$1" != -- ]; do
    name=${1%%=*} commit=${1#*=}; shift
    # NAME=@OTHER is the checkout of OTHER once more.
    case $commit in @*) against+=(--against "$name=build/${commit#@}"); continue;; esac
    [ -d "build/$name" ] || git worktree add -q -f --detach "build/$name" "$commit"
    git -C "build/$name" checkout -q -f --detach "$commit"
    against+=(--against "$name=build/$name")
done
shift
case $1 in *::*) ;; *) set -- "user::$1";; esac
cargo xtask bench "$@" --arch "$arch" --kernel epitaph "${against[@]}" --layouts "$layouts" --rounds "$rounds"
cargo xtask bench "$@" --arch "$arch" --kernel linux --rounds 3
