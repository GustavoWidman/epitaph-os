# Python, including thread creation and an exec of a second interpreter.
. /libexec/apps/setup.sh
python3 - <<'PY'
import concurrent.futures, subprocess, sys
with concurrent.futures.ThreadPoolExecutor(4) as pool:
    assert sum(pool.map(int, range(1000))) == 499500
assert subprocess.check_output([sys.executable, "-c", "print(6*7)"]) == b"42\n"
PY
