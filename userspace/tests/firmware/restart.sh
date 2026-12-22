# What is written stays when the machine starts again, which it does
# for this test.
PYTHONPATH=/libexec/firmware PYTHONDONTWRITEBYTECODE=1 exec /nix/profile/bin/python3 - <<'END'
from lib import *

kept = path("EpitaphRestart")
if os.path.exists(kept):
    same("after a restart", read(kept), (KEPT, b"from the first start"))
    remove(kept)
else:
    write(kept, b"from the first start")
END
