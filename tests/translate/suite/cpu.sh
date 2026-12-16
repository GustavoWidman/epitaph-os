#!/bin/sh
set -eu
vectors check "$(cat /bin/vector-count)"
vectors replay /bin/x86_64.txt
