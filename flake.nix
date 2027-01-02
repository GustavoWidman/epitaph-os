{
  description = "Epitaph OS development shell";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    home-manager.url = "github:nix-community/home-manager";
    home-manager.inputs.nixpkgs.follows = "nixpkgs";
    flake-utils.url = "github:numtide/flake-utils";
    rust-overlay.url = "github:oxalica/rust-overlay";
    rust-overlay.inputs.nixpkgs.follows = "nixpkgs";
  };

  outputs = { self, nixpkgs, home-manager, flake-utils, rust-overlay, ... }:
    let
      # The NixOS system that `modules` describe, for the Linux system
      # `target`, evaluated and held together on `system` with no builder of
      # the target's. See docs/nixos.md.
      nixos = { system, target, modules }:
        let
          foreign = if target == "aarch64-linux" then "x86_64-linux" else "aarch64-linux";
        in
        import "${nixpkgs}/nixos/lib/eval-config.nix" {
          system = null;
          pkgs = import ./nixos/host-builders.nix {
            host = nixpkgs.legacyPackages.${system};
            target = nixpkgs.legacyPackages.${target};
          };
          modules = modules ++ [
            {
              _module.args.foreignPkgs = nixpkgs.legacyPackages.${foreign};
              # nixpkgs checks the rules with a Linux that runs as a library.
              networking.nftables.checkRuleset =
                nixpkgs.lib.mkDefault nixpkgs.legacyPackages.${system}.stdenv.hostPlatform.isLinux;
            }
          ];
        };
      # The machine of the `nixos` boot, under Epitaph's service manager and,
      # to compare it with, under systemd.
      mixedTests = bashAccounts: [
        home-manager.nixosModules.home-manager ./nixos/epitaph.nix ./nixos/mixed-tests.nix
        { _module.args.bashAccounts = bashAccounts; }
      ] ++ nixpkgs.lib.optional (!bashAccounts) ./nixos/legacy-binsh-tests.nix;
      homeTests = [ home-manager.nixosModules.home-manager ./nixos/home-tests.nix ./nixos/switch-tests.nix ];
      # The system of a test machine. nixos/test_evaluation.py asks Nix for the
      # tests beside it, which no build evaluates.
      tested = system: arch: modules:
        let
          machine = nixos {
            inherit system;
            target = "${arch}-linux";
            modules = [
              ./nixos/configuration.nix
              ./nixos/tests.nix
            ] ++ modules;
          };
          asked = machine.extendModules { modules = [ ./nixos/evaluation-tests.nix ]; };
        in
        machine.config.system.build.toplevel // {
          inherit (asked.config.system.build) evaluationTests;
        };
    in
    {
      lib = { inherit nixos; };
      # Has a machine run Epitaph. See docs/installed.md.
      nixosModules.default = { lib, pkgs, ... }: {
        # Imported twice, it still counts once.
        key = "epitaph-os#nixosModules.default";
        imports = [ ./nixos/installed ];
        boot.epitaph.package =
          lib.mkDefault self.packages.${pkgs.stdenv.hostPlatform.system}.epitaph;
      };
    } //
    flake-utils.lib.eachDefaultSystem (system:
      let
        overlays = [ rust-overlay.overlays.default ];
        pkgs = import nixpkgs {
          inherit overlays system;
        };
        rustToolchain = extensions: pkgs.rust-bin.stable.latest.minimal.override {
          extensions = [ "clippy" "rustfmt" ] ++ extensions;
          targets = [
            "x86_64-unknown-none"
            "aarch64-unknown-none-softfloat"
            "x86_64-unknown-uefi"
            "aarch64-unknown-uefi"
            "x86_64-unknown-linux-musl"
            "aarch64-unknown-linux-musl"
          ];
        };
        linuxHeaders = {
          x86_64 = nixpkgs.legacyPackages.x86_64-linux.linuxHeaders;
          aarch64 = nixpkgs.legacyPackages.aarch64-linux.linuxHeaders;
        };
        # The boot loader, from its release: a flake input would bring another
        # nixpkgs and a build of it along.
        surtr =
          let
            version = "0.4.1";
            program = name: hash: pkgs.fetchurl {
              url = "https://github.com/GustavoWidman/surtr/releases/download/v${version}/${name}";
              inherit hash;
            };
          in
          {
            x86_64 = program "surtrx64.efi" "sha256-6NnB1XMWALCho2jjfpIQaJ1BVC0Ltbosx+XpLsfZbYY=";
            aarch64 = program "surtraa64.efi" "sha256-aazGTv405M1U8vIpVImLsyRcSHZqz+tEbXSknnD5DsU=";
            # Its NixOS module.
            source = pkgs.fetchFromGitHub {
              owner = "GustavoWidman";
              repo = "surtr";
              tag = "v${version}";
              hash = "sha256-F60KuZxUay2fw162Fw9YDXU9KujfuQVrIKCYM5PPRJQ=";
            };
          };
        busybox = {
          x86_64 = nixpkgs.legacyPackages.x86_64-linux.pkgsStatic.busybox;
          aarch64 = nixpkgs.legacyPackages.aarch64-linux.pkgsStatic.busybox;
        };
        # The glibc programs of the nix image, and the CA certificates its
        # curl checks servers against, by store path only: the dev shell
        # does not download them, `cargo xtask` substitutes them when it
        # builds that image.
        nixPrograms = system:
          storePaths (p: [ p.bash p.coreutils p.python3 p.openssh p.curl p.ethtool p.cacert ]) system;
        translatedPrograms = storePaths (p: [ p.bash p.coreutils ]);
        # Tools for mounting, checking and encrypting images in the disk
        # boot, `free` for the swap boot, and `inotifywait` for
        # `kexec::nfs_watched`.
        diskTools = storePaths (p: [
          p.util-linux p.e2fsprogs p.procps p.cryptsetup p.lvm2.bin
          p.inotify-tools
        ]);
        # What a packet filter is set up with, likewise, for that disk.
        filterTools = storePaths (p: [ p.nftables p.iptables p.ipset ]);
        # What runs a container, likewise, for `kexec::container`, whose disk
        # alone holds it.
        containerTools = storePaths (p: [ p.crun ]);
        # A network of Tailscale and its control server, for `kexec::tailnet`.
        tailnetTools = storePaths (p: [ p.tailscale p.headscale ]);
        # Programs that use `io_uring`, for `kexec::databases`.
        databaseTools = storePaths (p: [ p.postgresql p.nodejs ]);
        # The same for `kexec::mariadb`.
        mariadbTools = storePaths (p: [ p.mariadb ]);
        # What the store image's disk holds, likewise: nix, what its tests
        # build with, programs that isolate others with namespaces, and a
        # tunnel and what measures it.
        storePrograms = storePaths (p: [
          p.nix p.bash p.coreutils
          p.util-linux p.bubblewrap p.runc p.crun p.iproute2
          p.iperf3 p.wireguard-go p.wireguard-tools
          p.nftables p.iptables p.ipset p.conntrack-tools p.acl
          p.usbutils p.systemd p.evtest p.kbd
          p.fuse3 p.bindfs p.sshfs-fuse p.openssh
        ]);
        # What the apps image's disk holds, likewise.
        appPrograms = storePaths (p: with p; [
          bash
          gcc
          python3
          coreutils
          e2fsprogs
          fio
          fuse-overlayfs
          git
          jdk25_headless
          nodejs
          parted
          podman
          postgresql
          python3Packages.pytest
          qemu-utils
          runc
          shadow
          tcpdump
          util-linux
          valkey
        ]);
        # What `apps::bench_proxy` measures on that disk, and with what. Its
        # disk alone holds them.
        proxies = storePaths (p: with p; [
          curl
          diffutils
          gawk
          haproxy
          iproute2
          nghttp2
          nginx
          openssl
        ]);
        # What the xfstests image's disk holds, likewise: the tests, and the
        # tools that they look for.
        xfstestsPrograms = storePaths (p: with p; [
          xfstests
          acl
          attr
          bash
          bc
          coreutils
          diffutils
          e2fsprogs
          file
          findutils
          fio
          fsverity-utils
          gawk
          getconf
          gnugrep
          gnused
          gnutar
          gzip
          keyutils
          libcap
          lvm2.bin
          openssl
          perl
          procps
          psmisc
          python3
          quota
          sqlite
          thin-provisioning-tools
          util-linux
          which
          xfsprogs
          xz
        ]);
        # What the debug image's disk holds, likewise: the debuggers, and
        # programs to use them on.
        debugPrograms = storePaths (p: [ p.bash p.coreutils p.python3 p.gdbHostCpuOnly p.perf p.strace ]);
        # The firmware of QEMU's board sbsa-ref, Arm's Trusted Firmware and edk2,
        # as QEMU's own tests take it: what its two flash chips hold.
        sbsaFirmware = pkgs.linkFarm "sbsa-ref-firmware" (builtins.mapAttrs
          (name: sha256: pkgs.fetchurl {
            url = "https://artifacts.codelinaro.org/artifactory/linaro-419-sbsa-ref/20241122-189881/edk2/${name}";
            inherit sha256;
          })
          {
            "SBSA_FLASH0.fd.xz" = "76eb89d42eebe324e4395329f47447cda9ac920aabcf99aca85424609c3384a5";
            "SBSA_FLASH1.fd.xz" = "f850f243bd8dbd49c51e061e0f79f1697546938f454aeb59ab7d93e5f0d412fc";
          });
        # What the firmware image's disk holds, likewise: what reads and sets
        # the firmware's variables and clock.
        firmwarePrograms = storePaths (p: [
          p.bash p.coreutils p.python3 p.util-linux p.e2fsprogs p.systemd p.efibootmgr
        ]);
        # A derivation the hello image's nix builds, from sources and a
        # compiler `cargo xtask` substitutes.
        helloDerivation = system:
          builtins.unsafeDiscardOutputDependency
            nixpkgs.legacyPackages.${system}.hello.drvPath;
        # liburing's tests, which the store and apps images' disks also hold.
        liburingTests = target: import ./userspace/tests/liburing {
          host = pkgs;
          target = nixpkgs.legacyPackages.${target};
        };
        libfuseTests = target: import ./userspace/tests/libfuse {
          host = pkgs;
          target = nixpkgs.legacyPackages.${target};
        };
        # The programs of xfstests that use io_uring, which its image also holds.
        xfstestsUring = target: import ./userspace/tests/xfstests/uring.nix {
          host = pkgs;
          target = nixpkgs.legacyPackages.${target};
        };
        ltpTests = target: import ./userspace/tests/ltp {
          host = pkgs;
          target = nixpkgs.legacyPackages.${target};
        };
        storePaths = select: system:
          builtins.concatStringsSep " "
            (map (pkg: builtins.unsafeDiscardStringContext (toString pkg))
              (select nixpkgs.legacyPackages.${system}));
        linuxKernel = {
          x86_64 = nixpkgs.legacyPackages.x86_64-linux.linuxPackages_latest.kernel;
          aarch64 = nixpkgs.legacyPackages.aarch64-linux.linuxPackages_latest.kernel;
        };
        # The modules of those kernels, by store path only, like the nix
        # image's programs: `cargo xtask` substitutes them when it builds the
        # disk boot's initramfs for Linux.
        linuxModules = kernel:
          builtins.unsafeDiscardStringContext (toString kernel.modules);
        # What puts images together and boots them.
        bootPackages = [
          pkgs.qemu
          pkgs.dosfstools
          pkgs.mtools
          pkgs.e2fsprogs
          pkgs.xz
        ];
        imagePackages = bootPackages ++ [
          (pkgs.perl.withPackages (p: [ p.FileSlurp p.JSON ]))
          pkgs.openssl
          # The unit tests run the same snapshot builder as the image.
          pkgs.python3
        ];
        scriptTestPackages = [
          pkgs.shfmt
          pkgs.bash
          # What apps/run/run.sh takes, but for QEMU.
          pkgs.curl
          pkgs.zstd
        ];
        lintPackages = [ pkgs.actionlint pkgs.shellcheck ];
        # LLVM's symbolizer for a machine whose tests mostly pass. It is fetched
        # when a kernel stops and its backtrace needs names: LLVM is larger than
        # the rest of the shell.
        symbolizer = pkgs.writeShellScriptBin "llvm-symbolizer" ''
          llvm=${builtins.unsafeDiscardStringContext (toString pkgs.llvmPackages.llvm)}
          nix build --max-jobs 0 --no-link "$llvm" >&2
          exec "$llvm/bin/llvm-symbolizer" "$@"
        '';
        # The C compiler for the `abi` tests and the translator's test inputs.
        clangShellHook = ''
          export EPITAPH_CLANG="${pkgs.llvmPackages.clang-unwrapped}/bin/clang"
        '';
        # What the tests of the `abi` and `activation` crates compare them with.
        abiShellHook = clangShellHook + ''
          export EPITAPH_USERS_SCRIPT="${nixpkgs}/nixos/modules/config/update-users-groups.pl"
          export EPITAPH_LINUX_HEADERS_X86_64="${linuxHeaders.x86_64}"
          export EPITAPH_LINUX_HEADERS_AARCH64="${linuxHeaders.aarch64}"
          # Linux leaves the SCSI generic header to libc.
          export EPITAPH_GLIBC_HEADERS_X86_64="${nixpkgs.legacyPackages.x86_64-linux.glibc.dev}"
          export EPITAPH_GLIBC_HEADERS_AARCH64="${nixpkgs.legacyPackages.aarch64-linux.glibc.dev}"
        '';
        imageShellHook = ''
          export EPITAPH_OVMF_CODE="${nixpkgs.legacyPackages.x86_64-linux.OVMF.fd}/FV/OVMF_CODE.fd"
          export EPITAPH_OVMF_VARS="${nixpkgs.legacyPackages.x86_64-linux.OVMF.fd}/FV/OVMF_VARS.fd"
          export EPITAPH_OVMF_SECURE_CODE="${pkgs.qemu}/share/qemu/edk2-x86_64-secure-code.fd"
          # The build of AAVMF in nixpkgs never hears its timer on a GICv3 under
          # Apple's hypervisor.
          export EPITAPH_AAVMF_CODE="${pkgs.qemu}/share/qemu/edk2-aarch64-code.fd"
          export EPITAPH_AAVMF_VARS="${pkgs.qemu}/share/qemu/edk2-arm-vars.fd"
          export EPITAPH_SBSA_FIRMWARE="${sbsaFirmware}"
          export EPITAPH_SURTR_X64="${surtr.x86_64}"
          export EPITAPH_SURTR_AA64="${surtr.aarch64}"
          export EPITAPH_SURTR_SOURCE="${surtr.source}"
          export EPITAPH_BUSYBOX_X86_64="${busybox.x86_64}"
          export EPITAPH_BUSYBOX_AARCH64="${busybox.aarch64}"
          export EPITAPH_NIX_X86_64="${nixPrograms "x86_64-linux"}"
          export EPITAPH_NIX_AARCH64="${nixPrograms "aarch64-linux"}"
          export EPITAPH_TRANSLATED_X86_64="${translatedPrograms "x86_64-linux"}"
          export EPITAPH_TRANSLATED_AARCH64="${translatedPrograms "aarch64-linux"}"
          export EPITAPH_DISK_X86_64="${diskTools "x86_64-linux"}"
          export EPITAPH_DISK_AARCH64="${diskTools "aarch64-linux"}"
          export EPITAPH_FILTERS_X86_64="${filterTools "x86_64-linux"}"
          export EPITAPH_FILTERS_AARCH64="${filterTools "aarch64-linux"}"
          export EPITAPH_CONTAINERS_X86_64="${containerTools "x86_64-linux"}"
          export EPITAPH_CONTAINERS_AARCH64="${containerTools "aarch64-linux"}"
          export EPITAPH_TAILNET_X86_64="${tailnetTools "x86_64-linux"}"
          export EPITAPH_TAILNET_AARCH64="${tailnetTools "aarch64-linux"}"
          export EPITAPH_DATABASES_X86_64="${databaseTools "x86_64-linux"}"
          export EPITAPH_DATABASES_AARCH64="${databaseTools "aarch64-linux"}"
          export EPITAPH_MARIADB_X86_64="${mariadbTools "x86_64-linux"}"
          export EPITAPH_MARIADB_AARCH64="${mariadbTools "aarch64-linux"}"
          export EPITAPH_STORE_X86_64="${storePrograms "x86_64-linux"}"
          export EPITAPH_STORE_AARCH64="${storePrograms "aarch64-linux"}"
          export EPITAPH_APPS_X86_64="${appPrograms "x86_64-linux"}"
          export EPITAPH_APPS_AARCH64="${appPrograms "aarch64-linux"}"
          export EPITAPH_PROXIES_X86_64="${proxies "x86_64-linux"}"
          export EPITAPH_PROXIES_AARCH64="${proxies "aarch64-linux"}"
          export EPITAPH_XFSTESTS_X86_64="${xfstestsPrograms "x86_64-linux"}"
          export EPITAPH_XFSTESTS_AARCH64="${xfstestsPrograms "aarch64-linux"}"
          export EPITAPH_DEBUG_X86_64="${debugPrograms "x86_64-linux"}"
          export EPITAPH_DEBUG_AARCH64="${debugPrograms "aarch64-linux"}"
          export EPITAPH_FIRMWARE_X86_64="${firmwarePrograms "x86_64-linux"}"
          export EPITAPH_FIRMWARE_AARCH64="${firmwarePrograms "aarch64-linux"}"
          export EPITAPH_HELLO_X86_64="${helloDerivation "x86_64-linux"}"
          export EPITAPH_HELLO_AARCH64="${helloDerivation "aarch64-linux"}"
          export EPITAPH_LINUX_X86_64="${linuxKernel.x86_64}/bzImage"
          export EPITAPH_LINUX_AARCH64="${linuxKernel.aarch64}/Image"
          export EPITAPH_LINUX_MODULES_X86_64="${linuxModules linuxKernel.x86_64}"
          export EPITAPH_LINUX_MODULES_AARCH64="${linuxModules linuxKernel.aarch64}"
        '';
      in {
        packages = import ./nixos/installed/package.nix {
          inherit pkgs;
          rust = rustToolchain [ ];
        } // {
          nixos-x86_64 = tested system "x86_64" (homeTests ++ [ ./nixos/test-esp.nix ./nixos/agenix-tests.nix ./nixos/epitaph.nix ./nixos/compiled-tests.nix ]);
          nixos-aarch64 = tested system "aarch64" (homeTests ++ [ ./nixos/test-esp.nix ./nixos/agenix-tests.nix ./nixos/epitaph.nix ./nixos/compiled-tests.nix ]);
          nixos-x86_64-mixed = tested system "x86_64" (mixedTests false);
          nixos-x86_64-mixed-bash = tested system "x86_64" (mixedTests true);
          nixos-aarch64-mixed = tested system "aarch64" (mixedTests false);
          nixos-aarch64-mixed-bash = tested system "aarch64" (mixedTests true);
          nixos-x86_64-systemd = tested system "x86_64" (homeTests ++ [ ./nixos/test-esp.nix ./nixos/agenix-tests.nix ]);
          nixos-aarch64-systemd = tested system "aarch64" (homeTests ++ [ ./nixos/test-esp.nix ./nixos/agenix-tests.nix ]);
          nixos-x86_64-server = tested system "x86_64" [ ./nixos/server.nix ./nixos/test-esp.nix ];
          nixos-x86_64-server-epitaph = tested system "x86_64" [ ./nixos/server.nix ./nixos/test-esp.nix ./nixos/epitaph.nix ./nixos/compiled-tests.nix ];
          nixos-aarch64-server = tested system "aarch64" [ ./nixos/server.nix ./nixos/test-esp.nix ];
          nixos-aarch64-server-epitaph = tested system "aarch64" [ ./nixos/server.nix ./nixos/test-esp.nix ./nixos/epitaph.nix ./nixos/compiled-tests.nix ];
          nixos-x86_64-mail = tested system "x86_64" [ ./nixos/mail.nix ];
          nixos-x86_64-mail-epitaph = tested system "x86_64" [ ./nixos/mail.nix ./nixos/epitaph.nix ./nixos/compiled-tests.nix ];
          nixos-aarch64-mail = tested system "aarch64" [ ./nixos/mail.nix ];
          nixos-aarch64-mail-epitaph = tested system "aarch64" [ ./nixos/mail.nix ./nixos/epitaph.nix ./nixos/compiled-tests.nix ];
          nixos-x86_64-containers = tested system "x86_64" [ ./nixos/containers.nix ./nixos/epitaph.nix ./nixos/compiled-tests.nix ];
          nixos-aarch64-containers = tested system "aarch64" [ ./nixos/containers.nix ./nixos/epitaph.nix ./nixos/compiled-tests.nix ];
          # The standalone commands at the start of ipset's test files,
          # before the checks that need its host scripts and reference dumps.
          ipset-tests = pkgs.runCommand "ipset-tests" { } ''
            tar -xjf ${nixpkgs.legacyPackages.x86_64-linux.ipset.src}
            cd ipset-*/tests
            for suite in bitmap:ip hash:ip,mark hash:net hash:net6 hash:net,net hash:net6,net6; do
              sed -n '/^# .*List set/q; /^[01] ipset /p' "$suite.t" >> "$out"
              echo '0 ipset destroy test' >> "$out"
            done
          '';
          ltp-tests-x86_64 = ltpTests "x86_64-linux";
          ltp-tests-aarch64 = ltpTests "aarch64-linux";
          libfuse-tests-x86_64 = libfuseTests "x86_64-linux";
          libfuse-tests-aarch64 = libfuseTests "aarch64-linux";
          xfstests-uring-x86_64 = xfstestsUring "x86_64-linux";
          xfstests-uring-aarch64 = xfstestsUring "aarch64-linux";
          liburing-tests-x86_64 = liburingTests "x86_64-linux";
          liburing-tests-aarch64 = liburingTests "aarch64-linux";
          rust-vendored = import ./toolchain/vendored.nix {
            inherit pkgs;
            rust = rustToolchain [ "rust-src" ];
            shell = self.devShells.${system}.epitaph;
          };
        };

        # Boots the latest release in QEMU.
        apps.default = import ./apps/run { pkgs = nixpkgs.legacyPackages.${system}; };

        # What `cargo xtask test` and the lints need, and nothing that only a
        # person does.
        devShells.ci = pkgs.mkShell {
          packages = [ (rustToolchain [ ]) pkgs.llvmPackages.llvm ] ++ imagePackages ++ lintPackages;
          shellHook = clangShellHook + imageShellHook;
        };

        # What boots the products of `cargo xtask products --boots-on`. It has no
        # compiler.
        devShells.ci-boot = pkgs.mkShellNoCC {
          packages = [ symbolizer ] ++ bootPackages;
          shellHook = imageShellHook;
        };

        # What the host tests need.
        devShells.ci-unit = pkgs.mkShell {
          packages = [ (rustToolchain [ ]) ] ++ imagePackages ++ scriptTestPackages;
          shellHook = abiShellHook + imageShellHook;
        };

        devShells.epitaph = import ./toolchain {
          inherit pkgs;
          rust = rustToolchain [ "rust-src" ];
          linux = nixpkgs.legacyPackages;
        };

        devShells.default = let toolchain = rustToolchain [ "rust-docs" "rust-src" ];
        in pkgs.mkShell {
          packages = (with pkgs; [
            toolchain
            llvmPackages.lld
            llvmPackages.llvm
            cargo-binutils
            nasm
            nushell
            just
          ]) ++ imagePackages ++ lintPackages ++ scriptTestPackages;

          shellHook = ''
            export RUST_SRC_PATH="${toolchain}/lib/rustlib/src/rust/library"
          '' + abiShellHook + imageShellHook;
        };
      });
}
