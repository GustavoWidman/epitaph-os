# What `nix run` starts: run.sh with the programs it takes. `pkgs` is nixpkgs
# without overlays, so that nothing else of the flake is fetched for it.
{ pkgs }:
let
  inherit (pkgs) lib;
  bash = lib.getExe pkgs.bashNonInteractive;
  # The smallest QEMU of nixpkgs that the binary cache has.
  qemu = pkgs.qemu_test;
  programs = [ qemu pkgs.curl pkgs.zstd pkgs.coreutils pkgs.findutils ];
  script = ''
    #!${bash}
    export PATH=${lib.makeBinPath programs}
    export FIRMWARE=${qemu}/share/qemu
    export SSL_CERT_FILE=''${SSL_CERT_FILE:-${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt}
    ${builtins.readFile ./run.sh}'';
  # The writers of nixpkgs take its stdenv, which nothing here needs.
  program = derivation {
    name = "epitaph";
    inherit (pkgs.stdenv.hostPlatform) system;
    inherit script;
    builder = bash;
    PATH = "${pkgs.coreutils}/bin";
    args = [ "-c" ''printf '%s' "$script" > "$out" && chmod +x "$out"'' ];
  };
in
{
  type = "app";
  program = "${program}";
  meta.description = "Boot the latest release of Epitaph in QEMU";
}
