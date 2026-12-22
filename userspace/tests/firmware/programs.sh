# bootctl and efibootmgr find the firmware and change what it starts.
PYTHONPATH=/libexec/firmware PYTHONDONTWRITEBYTECODE=1 exec /nix/profile/bin/python3 - <<'END'
from lib import *

INDICATIONS = path("OsIndications", GLOBAL)

# bootctl asks for a boot loader that it knows, which Linux starts without.
loader = path("LoaderInfo", "4a67b082-0a4c-41cf-b6c7-440b29bb8c4f")
is_ours = not os.path.exists(loader)
if is_ours:
    write(loader, "systemd-boot 260\0".encode("utf-16-le"))
# It tells the state by its status too.
same("bootctl reads", run("bootctl", "reboot-to-firmware", status=1), "supported\n")
run("bootctl", "reboot-to-firmware", "true")
same("OsIndications", read(INDICATIONS), (KEPT, struct.pack("<Q", 1)))
same("bootctl reads it back", run("bootctl", "reboot-to-firmware"), "active\n")
run("bootctl", "reboot-to-firmware", "false")
same("OsIndications after", read(INDICATIONS), (KEPT, struct.pack("<Q", 0)))
if is_ours:
    remove(loader)

listing = run("efibootmgr")
if "BootOrder: " not in listing:
    sys.exit(f"efibootmgr: {listing}")
order = read(path("BootOrder", GLOBAL))
number = "E417"
entry = path(f"Boot{number}", GLOBAL)
# An option with a path to a file, "\\a", and nothing else.
file_path = struct.pack("<BBH", 4, 4, 10) + "\\a\0".encode("utf-16-le") + struct.pack("<BBH", 0x7F, 0xFF, 4)
write(entry, struct.pack("<IH", 1, len(file_path)) + "Epitaph test\0".encode("utf-16-le") + file_path)
if f"Boot{number}* Epitaph test" not in run("efibootmgr"):
    sys.exit(f"efibootmgr misses the entry: {run('efibootmgr')}")
run("efibootmgr", "--bootnext", number)
same("BootNext", read(path("BootNext", GLOBAL)), (KEPT, struct.pack("<H", int(number, 16))))
remove(path("BootNext", GLOBAL))
if "BootNext" in run("efibootmgr"):
    sys.exit("efibootmgr still shows BootNext")
run("efibootmgr", "--bootnum", number, "--inactive")
same("inactive", read(entry)[1][:4], bytes(4))
run("efibootmgr", "--bootnum", number, "--delete-bootnum")
same("the entry", os.path.exists(entry), False)
same("BootOrder", read(path("BootOrder", GLOBAL)), order)
END
