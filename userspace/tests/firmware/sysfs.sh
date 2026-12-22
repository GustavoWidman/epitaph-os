# What sysfs tells of the firmware.
PYTHONPATH=/libexec/firmware PYTHONDONTWRITEBYTECODE=1 exec /nix/profile/bin/python3 - <<'END'
from lib import *

EFI = "/sys/firmware/efi"
with open(f"{EFI}/fw_platform_size") as file:
    same("fw_platform_size", file.read(), "64\n")
same("mode of systab", oct(os.stat(f"{EFI}/systab").st_mode & 0o777), "0o400")
with open(f"{EFI}/systab") as file:
    tables = dict(line.split("=") for line in file.read().splitlines())
if not int(tables["ACPI20"], 16) or not int(tables.get("SMBIOS3") or tables["SMBIOS"], 16):
    sys.exit(f"systab: {tables}")
if os.uname().machine == "x86_64":
    for name in ["fw_vendor", "runtime", "config_table"]:
        with open(f"{EFI}/{name}") as file:
            if not int(file.read(), 16):
                sys.exit(f"{name} is zero")
END
