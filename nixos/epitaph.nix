# Boots a configuration under Epitaph's service manager, which the image
# carries at a fixed path beside the store. NixOS supplies the unit files and,
# unless compiled activation is enabled, the usual boot scripts.
{ config, lib, pkgs, ... }:
let
  manager = "/usr/lib/epitaph/init";

  units = pkgs.runCommandLocal "epitaph-units" {
    nativeBuildInputs = [ pkgs.buildPackages.python3 ];
  } ''
    python3 ${./units.py} ${config.system.build.etc}/etc/systemd/system > "$out"
  '';

  tools = [
    "halt"
    "journalctl"
    "poweroff"
    "reboot"
    "systemctl"
    "systemd-notify"
    "systemd-tmpfiles"
  ];

  # systemd with the manager in place of the programs that only talk to
  # systemd as the first process. Its unit files and settings, under
  # `example`, name the package they are in.
  systemd = pkgs.runCommandLocal "systemd-without-manager" { } ''
    mkdir -p $out/bin
    for entry in ${pkgs.systemd}/{*,bin/*}; do
      [ "$entry" = ${pkgs.systemd}/bin ] || ln -s $entry $out/''${entry#${pkgs.systemd}/}
    done
    for tool in ${toString tools}; do
      ln -sf ${manager} $out/bin/$tool
    done

    rm $out/example
    cp -r ${pkgs.systemd}/example $out/example
    chmod -R u+w $out/example
    grep -rl ${pkgs.systemd} $out/example | while read -r file; do
      substituteInPlace $file --replace-fail ${pkgs.systemd} $out
    done
  '';

  # Dynamically linked PAM session helper for the static musl service manager.
  # Compiled with the build host's clang and lld against the target's glibc
  # and linux-pam so evaluation needs no Linux builder.
  pamHelper =
    let
      llvm = pkgs.buildPackages.llvmPackages;
      arch = pkgs.stdenv.hostPlatform.parsed.cpu.name;
      glibc = pkgs.glibc;
      pam = pkgs.linux-pam;
      runtime = "${pkgs.llvmPackages.compiler-rt}/lib/linux/libclang_rt.builtins-${arch}.a";
    in
    pkgs.runCommandLocal "epitaph-pam-${arch}" { } ''
      mkdir -p $out/bin
      ${llvm.clang-unwrapped}/bin/clang \
        --target=${arch}-unknown-linux-gnu \
        -O2 -Wall -Wextra -Werror \
        -nostdinc \
        -isystem ${lib.getLib llvm.clang-unwrapped}/lib/clang/${lib.versions.major llvm.release_version}/include \
        -isystem ${glibc.dev}/include \
        -isystem ${lib.getDev pam}/include \
        -nostdlib -no-pie --ld-path=${llvm.lld}/bin/ld.lld \
        -Wl,-dynamic-linker,$(echo ${glibc}/lib/ld-linux-*.so.*),-rpath,${pam}/lib:${glibc}/lib \
        ${glibc}/lib/crt1.o ${glibc}/lib/crti.o \
        ${../userspace/init/pam.c} \
        -L${pam}/lib -lpam -L${glibc}/lib -lc ${runtime} ${glibc}/lib/crtn.o \
        -o $out/bin/epitaph-pam
    '';
in
{
  imports = [ ./activation.nix ./prefetch.nix ./firewall.nix ./compiled-units.nix ./unit-scripts.nix ];

  options.boot.epitaph.barriers = lib.mkOption {
    type = lib.types.enum [ "systemd" "narrow" ];
    default = if config.boot.epitaph.compiled.enable then "narrow" else "systemd";
    defaultText = lib.literalExpression ''if config.boot.epitaph.compiled.enable then "narrow" else "systemd"'';
    description = "Which early boot units services, sockets, timers and paths wait for by default.";
  };

  options.boot.epitaph.translator.enable = lib.mkOption {
    type = lib.types.bool;
    default = true;
    description = "Whether to include the translator for programs of the other architecture.";
  };

  config = {
    # The image builder supplies the translator beside the manager. Only
    # the choice to include it belongs to the NixOS generation.
    system.systemBuilderCommands = ''
      echo 'barriers=${config.boot.epitaph.barriers}' > "$out/epitaph-manager"
      ln -s ${units} "$out/epitaph-units"
    '' + lib.optionalString config.boot.epitaph.translator.enable ''
      touch "$out/epitaph-translator"
    '';

    nix.settings = lib.mkIf config.boot.epitaph.translator.enable {
      extra-platforms = [
        (if pkgs.stdenv.hostPlatform.isAarch64 then "x86_64-linux" else "aarch64-linux")
      ];
      # Even small wrappers such as Helix's need a foreign builder when
      # nixpkgs prefers to build them locally. Use the cache for them too.
      always-allow-substitutes = lib.mkDefault true;
    };

    # xtask supplies the registration separately because it includes the
    # generation itself. Populate the store before the daemon can start.
    systemd.services.register-nix-paths = lib.mkIf config.nix.enable {
      description = "Register Nix store paths";
      unitConfig = {
        DefaultDependencies = false;
        ConditionPathExists = "/nix-path-registration";
      };
      requiredBy = [ "sysinit.target" ];
      before = [ "sysinit.target" "nix-daemon.socket" "nix-daemon.service" ];
      after = [ "local-fs.target" "systemd-tmpfiles-setup.service" ];
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
      };
      script = ''
        ${lib.getExe' config.nix.package.out "nix-store"} --load-db < /nix-path-registration
        rm /nix-path-registration
      '';
    };

    # Journal directories supplied by the caller use systemd's disk format.
    environment.etc."epitaph/journalctl".source = "${pkgs.systemd}/bin/journalctl";
    # User managers and container machines are handled by systemd's own systemctl.
    environment.etc."epitaph/systemctl".source = "${pkgs.systemd}/bin/systemctl";
    # Dynamically linked helper that opens PAM sessions for the static manager.
    environment.etc."epitaph/pam".source = "${pamHelper}/bin/epitaph-pam";

    boot.systemdExecutable = manager;
    # With the attributes by which modules ask what systemd was built with.
    systemd.package = pkgs.systemd // {
      inherit (systemd) drvPath outPath type;
      out = systemd;
      outputs = [ "out" ];
    };
  };
}
