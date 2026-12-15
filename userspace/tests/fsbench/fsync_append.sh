# The median latency of fsync after a 4 KiB append to an ext4 file, alone
# and while another file holds 64 MiB of dirty data, printed as `bench`
# lines to /dev/console by /libexec/fsync_append.
exec /libexec/fsync_append
