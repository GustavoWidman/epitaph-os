# Boots a configuration under Epitaph's service manager, which the image
# carries at a fixed path beside the store. NixOS supplies the unit files and,
# unless compiled activation is enabled, the usual boot scripts.
{ config, lib, pkgs, ... }:
let
  manager = "/usr/lib/epitaph/init";
  inherit (config.boot.epitaph) translator;

  units = pkgs.runCommandLocal "epitaph-units" {
    nativeBuildInputs = [ pkgs.buildPackages.python3 ];
  } ''
    python3 ${./units.py} ${config.system.build.etc}/etc/systemd/system > "$out"
  '';

  systemd = import ./systemd-without-manager.nix { inherit pkgs manager; };

  # The two programs that a switch looks for in systemd's package. It has the
  # manager start itself again unless the first process runs this one.
  switched = pkgs.runCommandLocal "epitaph-switched" { } ''
    mkdir -p $out/bin $out/lib/systemd
    ln -s ${systemd}/bin/systemctl $out/bin/systemctl
    ln -s ${manager} $out/lib/systemd/systemd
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
  imports = [ ./register.nix ./activation.nix ./prefetch.nix ./firewall.nix ./compiled-units.nix ./unit-scripts.nix ./network.nix ./next-kernel.nix ];

  options.boot.epitaph.barriers = lib.mkOption {
    type = lib.types.enum [ "systemd" "narrow" ];
    default = "systemd";
    description = "Which early boot units services, sockets, timers and paths wait for by default.";
  };

  options.boot.epitaph.translator.enable = lib.mkOption {
    type = lib.types.bool;
    default = true;
    description = "Whether to include the translator for programs of the other architecture.";
  };

  options.boot.epitaph.translator.saveForLogins = lib.mkOption {
    type = lib.types.bool;
    default = false;
    description = ''
      Whether login shells have the translator save its work in
      {file}`epitaph/translations` below {env}`XDG_CACHE_HOME`, or
      {file}`~/.cache` without it. Programs of the other architecture then
      start faster from the second run on. Any process of a user can put
      machine code there that the user's other translated programs run.
    '';
  };

  config = {
    # Nobody else can write to it, or the translator would not use it. A user
    # who has set the variable, also to nothing, keeps that.
    environment.loginShellInit = lib.mkIf (translator.enable && translator.saveForLogins) ''
      if [ -z "''${EPITAPH_TRANSLATOR_CACHE+set}" ] && [ -n "$HOME" ]; then
        EPITAPH_TRANSLATOR_CACHE="''${XDG_CACHE_HOME:-$HOME/.cache}/epitaph/translations"
        if [ -d "$EPITAPH_TRANSLATOR_CACHE" ] || mkdir -p -m 700 "$EPITAPH_TRANSLATOR_CACHE" 2> /dev/null; then
          export EPITAPH_TRANSLATOR_CACHE
        else
          unset EPITAPH_TRANSLATOR_CACHE
        fi
      fi
    '';

    # The image builder supplies the translator beside the manager. Only
    # the choice to include it belongs to the NixOS generation.
    system.systemBuilderCommands = lib.mkMerge [
      (''
        echo 'barriers=${config.boot.epitaph.barriers}' > "$out/epitaph-manager"
        ln -s ${units} "$out/epitaph-units"
      '' + lib.optionalString translator.enable ''
        touch "$out/epitaph-translator"
      '')
      # After the commands that install the script.
      (lib.mkIf config.system.switch.enable (lib.mkAfter ''
        substituteInPlace $out/bin/switch-to-configuration \
          --replace-fail ${systemd} ${switched}
      ''))
    ];

    nix.settings = lib.mkIf translator.enable {
      extra-platforms = [
        (if pkgs.stdenv.hostPlatform.isAarch64 then "x86_64-linux" else "aarch64-linux")
      ];
      # Even small wrappers such as Helix's need a foreign builder when
      # nixpkgs prefers to build them locally. Use the cache for them too.
      always-allow-substitutes = lib.mkDefault true;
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

    # NixOS puts the configured systemd on Podman's PATH for systemd-run,
    # which is systemd's own here as well. With the original store path the
    # wrapped Podman is the one of the binary cache.
    virtualisation.podman.package = lib.mkDefault (pkgs.podman // {
      override = args: pkgs.podman.override (args // {
        extraPackages = map
          (pkg: if pkg == config.systemd.package then pkgs.systemd else pkg)
          args.extraPackages;
      });
    });
  };
}
