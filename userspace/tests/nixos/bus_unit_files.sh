# The calls about unit files, as programs make them on the system bus. The
# answers are those of systemd.
set -eu
export PATH=/run/current-system/sw/bin:$PATH LC_ALL=C
units=/run/systemd/system
etc=/etc/systemd/system
preset=/run/systemd/system-preset/00-a-asked.preset
fail() {
    echo "$*"
    exit 1
}
same() { [ "$2" = "$3" ] || fail "$1: '$2' is not '$3'"; }
call() {
    busctl call org.freedesktop.systemd1 /org/freedesktop/systemd1 \
        org.freedesktop.systemd1.Manager "$@" 2>&1
}
answers() {
    expected=$1
    shift
    same "$*" "$(call "$@" || true)" "$expected"
}
refuses() {
    expected=$1
    shift
    if said=$(call "$@"); then fail "$* succeeds: $said"; fi
    same "$*" "$said" "Call failed: $expected"
}
trap 'kill $watcher 2> /dev/null || true
    rm -rf $units/asked* $units/*/asked* /tmp/asked-* $preset
    systemctl daemon-reload' EXIT
watcher=

mkdir -p $units
printf '[Service]\nExecStart=/true\n[Install]\nWantedBy=multi-user.target\nAlias=asked-alias.service\n' \
    > $units/asked.service
printf '[Service]\nExecStart=/true\n' > $units/asked-static.service

busctl monitor --match "type='signal',member='UnitFilesChanged'" org.freedesktop.systemd1 \
    > /tmp/asked-signals 2>&1 &
watcher=$!
until grep -q 'Monitoring bus' /tmp/asked-signals; do sleep 0.1; done

same "state before" "$(call GetUnitFileState s asked.service)" 's "disabled"'
wants=$units/multi-user.target.wants/asked.service
alias=$units/asked-alias.service
file=$units/asked.service
answers "ba(sss) true 2 \"symlink\" \"$alias\" \"$file\" \"symlink\" \"$wants\" \"$file\"" \
    EnableUnitFiles asbb 1 asked.service true false
same "the link" "$(readlink $wants)" $file
answers 'ba(sss) true 0' EnableUnitFiles asbb 1 asked.service true false
answers 'ba(sss) false 0' EnableUnitFiles asbb 1 asked-static.service true false
answers 's "enabled-runtime"' GetUnitFileState s asked.service
answers 's "alias"' GetUnitFileState s asked-alias.service
answers 's "static"' GetUnitFileState s asked-static.service
until grep -q 'Member=UnitFilesChanged' /tmp/asked-signals; do sleep 0.1; done

# Units in the manager are out of date from a change to the next reload.
systemctl daemon-reload
needs_reload() { systemctl show -P NeedDaemonReload asked.service; }
same loaded "$(systemctl show -P UnitFileState asked.service)" enabled-runtime
same "before the change" "$(needs_reload)" no
call DisableUnitFiles asb 1 asked.service true | grep -Fq "\"unlink\" \"$wants\" \"\"" ||
    fail "DisableUnitFiles does not name the link"
[ ! -L $wants ] || fail "the link is still there"
same "after the change" "$(needs_reload)" yes
systemctl daemon-reload
same "after the reload" "$(needs_reload)" no
same "state after" "$(systemctl show -P UnitFileState asked.service)" disabled
answers 'a(sss) 0' DisableUnitFilesWithFlags ast 1 asked.service 1
call EnableUnitFilesWithFlags ast 1 asked.service 1 | grep -q '^ba(sss) true 2 ' ||
    fail "EnableUnitFilesWithFlags"
call DisableUnitFilesWithFlagsAndInstallInfo ast 1 asked.service 1 | grep -q '^ba(sss) true 2 ' ||
    fail "DisableUnitFilesWithFlagsAndInstallInfo"

answers "a(sss) 1 \"symlink\" \"$units/asked-none.service\" \"/dev/null\"" \
    MaskUnitFiles asbb 1 asked-none.service true false
answers "a(sss) 1 \"unlink\" \"$units/asked-none.service\" \"\"" \
    UnmaskUnitFiles asb 1 asked-none.service true
refuses "File '$file' already exists" MaskUnitFiles asbb 1 asked.service true false

answers "a(ss) 1 \"$units/asked-static.service\" \"static\"" \
    ListUnitFilesByPatterns asas 1 static 1 'asked*'
[ "$(call ListUnitFiles | tr ' ' '\n' | grep -c '^"/')" -gt 100 ] || fail "few unit files"
answers 's "default.target"' GetDefaultTarget

refuses 'No such file or directory' GetUnitFileState s asked-none.service
refuses 'Invalid argument' GetUnitFileState s asked
refuses 'Unit asked-none.service does not exist' EnableUnitFiles asbb 1 asked-none.service false false
refuses 'File asked: Invalid argument' EnableUnitFiles asbb 1 asked false false
refuses 'Invalid unit name asked' DisableUnitFiles asb 1 asked false
refuses 'Invalid argument' EnableUnitFilesWithFlags ast 1 asked.service 256
# NixOS has the persistent directory in its store.
refuses "File $etc/asked-none.service: Read-only file system" \
    MaskUnitFiles asbb 1 asked-none.service false false
refuses "File $etc/asked-alias.service: Read-only file system" \
    EnableUnitFiles asbb 1 asked.service false false
refuses 'Refusing to operate on linked unit file multi-user.target' \
    SetDefaultTarget sb multi-user.target false
refuses 'Unit asked-none.target does not exist' SetDefaultTarget sb asked-none.target false

# Presets, dependencies and files elsewhere.
rm -rf $units/asked-alias.service $wants
links=$(call EnableUnitFiles asbb 1 asked.service true false)
links=$(call GetUnitFileLinks sb asked.service true)
case $links in
    "as 2 "*"\"$wants\""*) ;;
    *) fail "GetUnitFileLinks: $links" ;;
esac
call ReenableUnitFiles asbb 1 asked.service true false | grep -q '^ba(sss) true 4 "unlink" ' ||
    fail "ReenableUnitFiles"
printf '[Unit]\nDescription=asked\n' > $units/asked.target
wanted=$units/asked.target.wants/asked-static.service
answers "a(sss) 1 \"symlink\" \"$wanted\" \"$units/asked-static.service\"" \
    AddDependencyUnitFiles asssbb 1 asked-static.service asked.target Wants true false
printf '[Service]\nExecStart=/true\n' > /tmp/asked-linked.service
answers "a(sss) 1 \"symlink\" \"$units/asked-linked.service\" \"/tmp/asked-linked.service\"" \
    LinkUnitFiles asbb 1 /tmp/asked-linked.service true false
answers 's "linked-runtime"' GetUnitFileState s asked-linked.service
refuses 'File asked-linked.service: Invalid argument' \
    LinkUnitFiles asbb 1 asked-linked.service true false
mkdir -p $units/asked.service.d
printf '[Unit]\nDescription=asked\n' > $units/asked.service.d/more.conf
gone="\"unlink\" \"$units/asked.service.d/more.conf\" \"\" \"unlink\" \"$units/asked.service.d\" \"\""
answers "a(sss) 2 $gone" RevertUnitFiles as 1 asked.service
[ ! -e $units/asked.service.d ] || fail "the drop-in is still there"
[ -e $file ] || fail "a unit without one of a vendor is gone"
# NixOS has a preset that leaves every unit as it is.
answers 'ba(sss) false 0' PresetUnitFiles asbb 1 asked.service true false
answers 'a(sss) 0' PresetAllUnitFiles sbb "" true false
refuses 'Invalid argument' PresetAllUnitFiles sbb some true false
mkdir -p ${preset%/*}
echo 'disable asked.service' > $preset
answers 'ba(sss) false 0' PresetUnitFilesWithMode assbb 1 asked.service enable-only true false
call PresetUnitFiles asbb 1 asked.service true false | grep -q '^ba(sss) false 2 "unlink" ' ||
    fail "PresetUnitFiles"
[ ! -L $wants ] || fail "the preset left the link"
