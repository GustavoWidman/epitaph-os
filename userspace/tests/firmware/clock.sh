# The clock of a machine that only the firmware can read.
PYTHONPATH=/libexec/firmware PYTHONDONTWRITEBYTECODE=1 exec /nix/profile/bin/python3 - <<'END'
from lib import *

import time

if os.uname().machine != "aarch64":
    print("the machine has a clock of its own")
    sys.exit(77)

RD_TIME, SET_TIME = 0x80247009, 0x4024700A
RTC = "/sys/class/rtc/rtc0"


def now(fd):
    fields = struct.unpack("<9i", fcntl.ioctl(fd, RD_TIME, bytes(36)))
    return fields


def seconds(fields):
    import calendar
    second, minute, hour, day, month, year = fields[:6]
    return calendar.timegm((year + 1900, month + 1, day, hour, minute, second))


with open(f"{RTC}/name") as file:
    same("name", file.read(), "rtc-efi rtc-efi.0\n")
# A service manager finds the major number by this name.
major = os.major(os.stat("/dev/rtc0").st_rdev)
with open("/proc/devices") as file:
    if f"{major:3} rtc\n" not in file:
        sys.exit("/proc/devices has no clock")
fd = os.open("/dev/rtc0", os.O_RDONLY)
fails("a second opening", errno.EBUSY, os.open, "/dev/rtc0", os.O_RDONLY)
shown = now(fd)
if abs(seconds(shown) - time.time()) > 3:
    sys.exit(f"the clock shows {shown} at {time.time()}")
date = time.gmtime(seconds(shown))
same("the day of the week", shown[6], (date.tm_wday + 1) % 7)
same("the day of the year", shown[7], date.tm_yday - 1)
with open(f"{RTC}/since_epoch") as file:
    if abs(int(file.read()) - time.time()) > 3:
        sys.exit("since_epoch is another time")

# Set it to a leap day, and back.
before = time.time()
fcntl.ioctl(fd, SET_TIME, struct.pack("<9i", 58, 59, 23, 28, 1, 124, 0, 0, 0))
time.sleep(3)
after = now(fd)
same("the date after the 28th", (after[5], after[4], after[3], after[2]), (124, 1, 29, 0))
back = time.gmtime(time.time())
fcntl.ioctl(fd, SET_TIME, struct.pack(
    "<9i", back.tm_sec, back.tm_min, back.tm_hour, back.tm_mday,
    back.tm_mon - 1, back.tm_year - 1900, 0, 0, 0))
if abs(seconds(now(fd)) - time.time()) > 3:
    sys.exit("the clock did not go back")
wrong = struct.pack("<9i", 0, 0, 0, 30, 1, 124, 0, 0, 0)
fails("the 30th of February", errno.EINVAL, fcntl.ioctl, fd, SET_TIME, wrong)
fails("an alarm", errno.EINVAL, fcntl.ioctl, fd, 0x80247008, bytes(36))
fails("no such call", errno.ENOTTY, fcntl.ioctl, fd, 0x7055, 0)
child = os.fork()
if child == 0:
    os.setuid(1000)
    fails("another user sets it", errno.EACCES, fcntl.ioctl, fd, SET_TIME, wrong)
    os._exit(0)
same("the other user", os.waitpid(child, 0)[1], 0)
os.close(fd)
run("hwclock", "--show", "--utc")
END
