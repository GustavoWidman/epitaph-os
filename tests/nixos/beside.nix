# Import in both generations of a disposable UEFI VM. Only an explicit
# start marker enables the first reboot. See docs/boot.md.
{ pkgs, ... }:
{
  systemd.services.beside-test = {
    wantedBy = [ "multi-user.target" ];
    after = [ "local-fs.target" ];
    unitConfig.ConditionPathExists = "/var/lib/beside-test/phase";
    serviceConfig.Type = "oneshot";
    path = [ pkgs.util-linux pkgs.e2fsprogs pkgs.gawk pkgs.gnugrep pkgs.diffutils
      pkgs.gnused pkgs.gzip pkgs.coreutils pkgs.bash ];
    script = ''
      set -eu
      export PATH=/run/current-system/sw/bin:$PATH
      cd /var/lib/beside-test
      phase=$(cat phase)
      if grep -qw 'epitaph.trial' /proc/cmdline; then
        case "$phase" in
          trial)
            # PID 1 keeps this disk bind busy under the overlay until reset.
            test "$(readlink /proc/1/exe)" = /usr/lib/epitaph/init
            awk '
              $5 == "/" && / - overlay / { overlay = 1 }
              $5 == "/usr/lib/epitaph" && $3 ~ /^[1-9]/ && / - ext4 / { disk = 1 }
              END { exit !(overlay && disk) }
            ' /proc/1/mountinfo
            test "$(nsenter -t 1 -m findmnt -n -M / -o FSTYPE)" = overlay
            /usr/lib/epitaph/confirm
            /usr/lib/epitaph/confirm
            echo written >data
            echo returned >phase
            touch /etc/beside-volatile
            ;;
          timeout)
            echo waiting >phase
            sync
            # Simulate a machine to which nobody can log in.
            echo 30 >/proc/sys/kernel/epitaph_trial
            exit 0
            ;;
          *) exit 1 ;;
        esac
      else
        if [ "$phase" = begin ]; then
          readlink /nix/var/nix/profiles/system >profile
          sha256sum /etc/machine-id /boot/loader/loader.conf /boot/loader/entries/nixos*.conf >expected
          bash ./bundle install
          echo trial >phase
        else
          test ! -e /etc/beside-volatile
          test "$(cat data)" = written
          test "$(readlink /nix/var/nix/profiles/system)" = "$(cat profile)"
          sha256sum -c expected
          case "$phase" in
            returned) echo timeout >phase ;;
            waiting)
              # Even a full ESP must allow removal. Preserve a subsequent
              # choice of a different boot entry throughout the cleanup.
              default=$(awk '$1 == "default" {print $2}' /boot/loader/loader.conf)
              bootctl set-oneshot "$default"
              cp /sys/firmware/efi/efivars/LoaderEntryOneShot-* selection
              dd if=/dev/zero of=/boot/beside-fill bs=1M 2>/dev/null || :
              # A large write can leave a few sectors free on FAT.
              dd if=/dev/zero of=/boot/beside-fill oflag=append conv=notrunc bs=512 2>/dev/null || :
              test "$(df -Pk /boot | awk 'END {print $4}')" = 0
              bash ./bundle remove
              cmp selection /sys/firmware/efi/efivars/LoaderEntryOneShot-*
              rm /boot/beside-fill
              bootctl set-oneshot ""
              test ! -e /boot/loader/entries/epitaph.conf
              test ! -e /boot/EFI/epitaph
              test ! -e /nix/var/nix/gcroots/epitaph
              mv phase passed
              echo "beside-test passed" >/dev/console
              exit 0
              ;;
            *) exit 1 ;;
          esac
        fi
        bash ./bundle once
      fi
      sync
      systemctl --no-block reboot
    '';
  };
}
