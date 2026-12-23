# Both managers install the same wrappers and account database.
set -eu
export PATH=/run/current-system/sw/bin:$PATH
test -u /run/wrappers/bin/su
test -x /run/wrappers/bin/newuidmap
test "$(stat -c '%a:%G' /etc/shadow)" = 640:shadow
test "$(stat -c '%a:%U' /home/visitor)" = 700:visitor
test "$(id -u visitor)" = 1000
if [ "$(cat /etc/test-suite)" = nixos ]; then
    systemctl is-active tmp.mount
    grep -q ' /tmp tmpfs ' /proc/1/mounts
    test "$(stat -c %a /tmp)" = 1777
    test "$(stat -c %a /tmp/.X11-unix)" = 1777
    test "$(readlink /init)" = /usr/lib/epitaph/init
    test "$(readlink /run/booted-system)" = "$(readlink /run/current-system)"
    test "$(cat /.epitaph-activation)" = "$(head -1 /run/current-system/epitaph-activation)"
    report=/run/current-system/epitaph-activation-report
    test -s "$report"
    if cut -f2 "$report" | grep -E '^(Bash |stage2$)'; then
        echo "expected native activation"
        exit 1
    fi
    grep -q '/bash$' /activation-interpreters
    grep -q '/perl' /activation-interpreters
    test "$(cat /run/activation-checked)" = clean
    test -f /run/current-system/epitaph-unit-scripts
    script='^ExecStartPre=/nix/store/[^/]+-unit-script-nginx-pre-start/bin/nginx-pre-start$'
    line=$(grep -nE "$script" /etc/systemd/system/nginx.service | cut -d: -f1)
    test -f "/etc/systemd/system/.epitaph-programs/nginx.service/$line.json"

    # A completed oneshot has no current PID either way. ExecMainPID
    # remembers even a short-lived command after it exits.
    for unit in systemd-tmpfiles-setup.service systemd-tmpfiles-setup-dev.service systemd-tmpfiles-setup-dev-early.service; do
        systemctl is-active "$unit"
        test "$(systemctl show -P ExecMainPID "$unit")" = 0
    done
    systemctl is-active local-fs-pre.target
    test "$(stat -c '%a:%G' /run/utmp)" = 664:utmp
    test "$(readlink /var/run)" = ../run

    # Check the installed order directly. The order in which nginx and
    # udevd finish can vary with CPU and disk load.
    narrow() {
        after=$(systemctl show -P After nginx.service)
        for unit in local-fs.target systemd-tmpfiles-setup.service systemd-sysctl.service systemd-modules-load.service; do
            case " $after " in
                *" $unit "*) ;;
                *) echo "nginx missing $unit in After=$after"; exit 1 ;;
            esac
        done
        case " $after " in
            *" sysinit.target "*|*" basic.target "*) echo "nginx still waits for After=$after"; exit 1 ;;
        esac
    }
    full() {
        after=$(systemctl show -P After nginx.service)
        for unit in sysinit.target basic.target; do
            case " $after " in
                *" $unit "*) ;;
                *) echo "nginx missing $unit in After=$after"; exit 1 ;;
            esac
        done
    }
    full
    snapshots() {
        journalctl -b --no-pager -o cat | grep -Fc "using the generation's unit snapshot"
    }
    # The journal files trail the manager's answers until a sync.
    journalctl --sync
    before=$(snapshots)
    test "$before" -gt 0
    systemctl daemon-reload
    journalctl --sync
    test "$(snapshots)" -gt "$before"
    full
    # A generation with the other setting, as far as the manager can see.
    setting=/run/current-system/epitaph-manager
    trap 'umount "$setting"; systemctl daemon-reload' EXIT
    echo barriers=narrow > /run/narrow
    mount --bind /run/narrow "$setting"
    systemctl daemon-reload
    narrow
    trap - EXIT
    umount "$setting"
    rm /run/narrow
    systemctl daemon-reload
    full
    systemctl is-active nginx.service
    for target in sysinit.target basic.target multi-user.target; do
        systemctl is-active "$target"
    done
fi
