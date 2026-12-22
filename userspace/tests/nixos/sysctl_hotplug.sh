# A setting of a network interface reaches one that is made after the boot,
# by the udev rule of systemd-sysctl.
set -eu
export PATH=/run/current-system/sw/bin:$PATH
mkdir -p /run/sysctl.d
conf=/run/sysctl.d/99-hotplug.conf
trap 'ip link del hotplug0 2>/dev/null || true; rm -f $conf' EXIT
echo net.ipv4.conf.hotplug0.log_martians=1 > $conf
ip link add hotplug0 type veth peer name hotplug1
value=/proc/sys/net/ipv4/conf/hotplug0/log_martians
until [ "$(cat $value)" = 1 ]; do sleep 0.1; done

# A kernel without ftrace has no setting for it, which is no failure. The
# service itself stays out of it, as its log is read by `nixos::units`.
if [ ! -e /proc/sys/kernel/ftrace_enabled ]; then
    echo kernel.ftrace_enabled=0 > $conf
    /run/current-system/systemd/lib/systemd/systemd-sysctl $conf
fi
