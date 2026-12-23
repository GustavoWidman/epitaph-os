# Epitaph for an installed machine, built from source: the packages `kernel`,
# `loader` and `init`, and `epitaph`, which has all three and is what
# `boot.epitaph.package` takes. `rust` is the toolchain with every target.
{ pkgs, rust }:
let
  inherit (pkgs) lib;
  arch = pkgs.stdenv.hostPlatform.parsed.cpu.name;
  root = ../..;
  # Names what no build reads, not what one does: the crates also take files
  # from `targets`, `docs` and `tests`, and a new one must not be missing here.
  # The flake has only the files that git tracks.
  src = lib.fileset.toSource {
    inherit root;
    fileset = lib.fileset.difference root (lib.fileset.unions [
      ../../.github
      ../../flake.lock
      ../../flake.nix
      ../../nixos/installed
      ../../readme.md
    ]);
  };
  # Each of the three workspaces that the parts are in has a lockfile.
  vendor = pkgs.symlinkJoin {
    name = "epitaph-crates";
    paths = map (lockFile: pkgs.rustPlatform.importCargoLock { inherit lockFile; }) [
      ../../Cargo.lock
      ../../userspace/init/Cargo.lock
      ../../userspace/translator/Cargo.lock
    ];
  };
  version = (lib.importTOML ../../Cargo.toml).workspace.package.version;

  part = name: description: pkgs.stdenv.mkDerivation {
    pname = "epitaph-${name}";
    inherit version src;
    nativeBuildInputs = [ rust pkgs.removeReferencesTo ];
    dontConfigure = true;
    buildPhase = ''
      runHook preBuild
      export CARGO_HOME=$NIX_BUILD_TOP/cargo CARGO_NET_OFFLINE=true
      mkdir -p $CARGO_HOME
      cat > $CARGO_HOME/config.toml <<EOF
      [source.crates-io]
      replace-with = "vendor"
      [source.vendor]
      directory = "${vendor}"
      EOF
      cargo xtask package ${arch} $out --part ${name}
      # The place of a panic names a file of the crates' sources. The name and
      # the line stay, but for Nix the program no longer needs the sources,
      # which are ten times its size.
      find $out -type f -exec remove-references-to -t ${vendor} {} +
      runHook postBuild
    '';
    allowedReferences = [ ];
    dontInstall = true;
    # They are for no Linux loader, or static already.
    dontFixup = true;
    meta = {
      inherit description;
      homepage = "https://github.com/GustavoWidman/epitaph-os";
    };
  };
in
rec {
  kernel = part "kernel" "The kernel of Epitaph";
  loader = part "loader" "The EFI program that starts the kernel of Epitaph";
  init = part "init" "The service manager of Epitaph and the programs beside it";
  epitaph = pkgs.symlinkJoin {
    name = "epitaph-${version}";
    paths = [ kernel loader init ];
    # A machine can fetch all of it, and needs no builder even for the links.
    allowSubstitutes = true;
  };
}
