# A store with no room left refuses more and loses nothing.
PYTHONPATH=/libexec/firmware PYTHONDONTWRITEBYTECODE=1 exec /nix/profile/bin/python3 - <<'END'
from lib import *

import time

kept = path("EpitaphKept")
write(kept, b"kept")
written = []
start = time.monotonic()
try:
    for number in range(256):
        file = path(f"EpitaphFull{number}")
        write(file, bytes(1024))
        written.append(file)
    sys.exit("the store takes 256 KiB")
except OSError as err:
    same("a full store", errno.errorcode[err.errno], "ENOSPC")
print(f"{len(written)} variables in {time.monotonic() - start:.1f} s", flush=True)
same("a file of what did not fit", os.path.exists(file), False)
if len(written) < 8:
    sys.exit(f"only {len(written)} variables of 1 KiB fit")
for file in written:
    same(file, read(file), (KEPT, bytes(1024)))
    remove(file)
same("a removed file", os.path.exists(written[0]), False)
same("another variable", read(kept), (KEPT, b"kept"))
remove(kept)
END
