# The message bus starts what it is asked for, and knows who answers.
PATH=$PATH:/run/current-system/sw/bin
said=$(hostnamectl hostname; timedatectl show -p Timezone -p CanNTP; busctl status org.freedesktop.systemd1 | grep '^Comm=')
echo "$said"
[ "$said" = "epitaph
Timezone=UTC
CanNTP=yes
Comm=systemd" ]
