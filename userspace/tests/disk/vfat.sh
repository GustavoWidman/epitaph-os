# Write a generation to a disposable ESP and leave it for the host to read.
set -eu
esp=$(findfs LABEL=TESTESP)
mkdir -p /boot
mount -t vfat -o umask=0077 "$esp" /boot
test "$(stat -f -c %t /boot)" = 4d44
test "$(stat -f -c %a /boot)" -gt 0
mkdir -p /boot/EFI/BOOT /boot/EFI/systemd /boot/loader/entries
echo 'default generation-*.conf' > /boot/loader/loader.conf
entry=/boot/loader/entries/generation-123.conf
echo old > "$entry"
echo 'title Generation 123' > /boot/loader/new-entry.tmp
mv -f /boot/loader/new-entry.tmp "$entry"
test "$(cat /boot/LOADER/Entries/GENERATION-123.CONF)" = 'title Generation 123'
test "$(stat -c %a /boot/EFI)" = 700
test "$(stat -c %a "$entry")" = 700
dd if=/fixtures/random of=/boot/EFI/systemd/kernel.efi bs=65536 count=64 conv=fsync
cp /boot/EFI/systemd/kernel.efi /boot/EFI/BOOT/BOOT.EFI
cmp /boot/EFI/systemd/kernel.efi /boot/EFI/BOOT/BOOT.EFI
mkdir /boot/obsolete
echo old > /boot/obsolete/old-generation.conf
rm /boot/obsolete/old-generation.conf
rmdir /boot/obsolete
/nix/profile/bin/python3 - <<'PYTHON'
import errno
import os

path = "/boot/temporary.bin"
with open(path, "w+b", buffering=0) as old:
    os.posix_fallocate(old.fileno(), 0, 65536)
    assert os.fstat(old.fileno()).st_size == 65536
    old.truncate(128)
    assert old.read() == bytes(128)
    os.utime(path, (1700000000, 1700000000))
    assert os.stat(path).st_mtime == 1700000000
    for fn, args in [(os.link, (path, path + ".link")),
                     (os.symlink, (path, path + ".sym")),
                     (os.chown, (path, 123, 123))]:
        try:
            fn(*args)
        except OSError as exc:
            assert exc.errno == errno.EPERM, exc
        else:
            raise AssertionError(fn)
    os.unlink(path)
    with open(path, "wb") as new:
        new.write(b"second")
    old.write(b"first")
    os.fsync(old.fileno())
with open(path, "rb") as new:
    assert new.read() == b"second"
os.unlink(path)
PYTHON
umount /boot

# A fresh mount must read back the data and apply its own masks.
mount -t vfat -o uid=42,gid=43,fmask=0177,dmask=0077,shortname=mixed,utf8,quiet "$esp" /boot
test "$(stat -c '%u:%g:%a' "$entry")" = 42:43:600
test "$(stat -c '%u:%g:%a' /boot/loader)" = 42:43:700
chown 44:45 "$entry"
test "$(stat -c '%u:%g' "$entry")" = 42:43
test "$(cat "$entry")" = 'title Generation 123'
umount /boot
mount -t vfat -o ro "$esp" /boot
test -s "$entry"
if touch /boot/forbidden; then exit 1; fi
umount /boot
