# python3 from nixpkgs starts and imports the modules the other tests use.
PATH=/nix/profile/bin:/bin
out=$(python3 -c 'print(6*7)' 2>&1)
[ "$out" = 42 ] || { echo "python3 printed '$out'" >&2; exit 1; }
out=$(python3 -c 'import json, hashlib, re, threading, subprocess, os, mmap; print("imported")' 2>&1)
[ "$out" = imported ] || { echo "the imports printed '$out'" >&2; exit 1; }
