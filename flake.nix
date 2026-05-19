{
  description = "Epitaph OS development shell";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";
    rust-overlay.url = "github:oxalica/rust-overlay";
    systemd-boot-assets.url = "github:GustavoWidman/systemd-boot-assets";
    systemd-boot-assets.inputs.nixpkgs.follows = "nixpkgs";
    systemd-boot-assets.inputs.flake-utils.follows = "flake-utils";
  };

  outputs = { nixpkgs, flake-utils, rust-overlay, systemd-boot-assets, ... }:
    flake-utils.lib.eachDefaultSystem (system:
      let
        overlays = [ rust-overlay.overlays.default ];
        pkgs = import nixpkgs {
          inherit overlays system;
        };
        rustToolchain = pkgs.rust-bin.stable.latest.default.override {
          extensions = [ "clippy" "rust-src" "rustfmt" ];
          targets = [
            "x86_64-unknown-none"
            "aarch64-unknown-none"
            "x86_64-unknown-uefi"
            "aarch64-unknown-uefi"
          ];
        };
        qemuFirmware = pkgs.symlinkJoin {
          name = "epitaph-qemu-firmware";
          paths = [ pkgs.OVMF pkgs.pkgsCross.aarch64-multiplatform.OVMF ];
        };
        ovmfCode = if pkgs.stdenv.hostPlatform.isDarwin then "QEMU_EFI.fd" else "OVMF_CODE.fd";
        ovmfVars = if pkgs.stdenv.hostPlatform.isDarwin then "QEMU_VARS.fd" else "OVMF_VARS.fd";
        bootAssets = systemd-boot-assets.packages.${system}.default;
        imagePackages = [
          pkgs.qemu
          qemuFirmware
          bootAssets
          pkgs.dosfstools
          pkgs.mtools
        ];
        imageShellHook = ''
          export EPITAPH_OVMF_CODE="${pkgs.OVMF.fd}/FV/${ovmfCode}"
          export EPITAPH_OVMF_VARS="${pkgs.OVMF.fd}/FV/${ovmfVars}"
          export EPITAPH_AAVMF_CODE="${pkgs.pkgsCross.aarch64-multiplatform.OVMF.fd}/FV/AAVMF_CODE.fd"
          export EPITAPH_AAVMF_VARS="${pkgs.pkgsCross.aarch64-multiplatform.OVMF.fd}/FV/AAVMF_VARS.fd"
          export EPITAPH_SYSTEMD_BOOT_X64="${bootAssets}/systemd-bootx64.efi"
          export EPITAPH_SYSTEMD_BOOT_AA64="${bootAssets}/systemd-bootaa64.efi"
        '';
      in {
        devShells.default = pkgs.mkShell {
          packages = (with pkgs; [
            rustToolchain
            llvmPackages.lld
            llvmPackages.llvm
            cargo-binutils
            nasm
            nushell
            just
          ]) ++ imagePackages;

          shellHook = ''
            export RUST_SRC_PATH="${rustToolchain}/lib/rustlib/src/rust/library"
          '' + imageShellHook;
        };
      });
}
