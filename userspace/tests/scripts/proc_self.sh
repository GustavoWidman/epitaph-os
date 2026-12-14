# /proc/self is the reading process: its program, its name, its
# descriptors, its arguments and its mappings.
exe=$(readlink /proc/self/exe)
[ "$exe" = /bin/busybox ] || { echo "readlink /proc/self/exe is '$exe'" >&2; exit 1; }
comm=$(cat /proc/self/comm)
[ "$comm" = cat ] || { echo "/proc/self/comm of cat is '$comm'" >&2; exit 1; }
fds=$(ls /proc/self/fd | tr '\n' ' ')
[ "$fds" = "0 1 2 3 " ] || { echo "ls /proc/self/fd lists '$fds'" >&2; exit 1; }
args=$(cat /proc/self/cmdline | tr '\0' ,)
[ "$args" = "cat,/proc/self/cmdline," ] || { echo "/proc/self/cmdline of cat reads '$args'" >&2; exit 1; }
grep -q ' /bin/busybox$' /proc/self/maps || { echo "/proc/self/maps does not map /bin/busybox:" >&2; cat /proc/self/maps >&2; exit 1; }
grep -q '^Pid:	'$$'$' /proc/$$/status || { echo "/proc/$$/status does not name pid $$" >&2; exit 1; }
[ "$(readlink /proc/$$/cwd)" = / ] || { echo "/proc/$$/cwd is not /" >&2; exit 1; }
