#!/bin/sh
# libfuse-tests <argument of pytest>...: runs libfuse's tests from a copy, in
# which `fusermount3` mounts for ordinary users too.
set -eu
here=$(dirname "$(dirname "$(readlink -f "$0")")")
copy=$(mktemp -d)
trap 'rm -rf "$copy"' EXIT
chmod 755 "$copy"
cp -r "$here/libfuse/." "$copy"
chmod -R u+w "$copy"
# One test asks for the size of a pointer in its program.
printf '#!/bin/sh\necho ELF 64-bit\n' > "$copy/util/file"
chmod 755 "$copy/util/file"
chmod 4755 "$copy/util/fusermount3"
user=root
if [ "${1-}" = --user ]; then
    user=$2
    shift 2
fi
cat > "$copy/run" <<'SH'
export PYTHONDONTWRITEBYTECODE=1 PATH=$1/util:$2 TMPDIR=/tmp
cd "$1"
shift 2
exec pytest -q -c test/pytest.ini -p no:cacheprovider "$@"
SH
su -s /bin/sh -c 'sh "$0" "$@"' -- "$user" "$copy/run" "$copy" "$PATH" "$@"
