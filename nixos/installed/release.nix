# The programs of the release that release.json names, for this machine.
{ lib, pkgs }:
let
  release = lib.importJSON ./release.json;
  arch = pkgs.stdenv.hostPlatform.parsed.cpu.name;
  hash = release.hashes.${arch} or null;
in
if hash == null then
  throw ''
    There is no release of Epitaph for ${arch} yet. Set boot.epitaph.package to
    the package `epitaph` of Epitaph's flake, which builds it from source.
  ''
else
  pkgs.runCommandLocal "epitaph-${release.version}" {
    src = pkgs.fetchurl {
      url = "https://github.com/GustavoWidman/epitaph-os/releases/download/v${release.version}/epitaph-${arch}.tar.gz";
      inherit hash;
    };
  } ''
    mkdir $out
    tar -xzf $src -C $out
  ''
