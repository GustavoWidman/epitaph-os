# The manager owns the name and the bus activates the two services.
set -eu
export PATH=/run/current-system/sw/bin:$PATH
busctl status org.freedesktop.systemd1 | grep '^PID=1$'
hostnamectl hostname | grep -x epitaph
timedatectl show -p CanNTP | grep -x CanNTP=yes
