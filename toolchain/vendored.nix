# The Rust tests' program, compiled in Nix's sandbox. Its dependencies lie in a
# vendored directory there, and not in Cargo's own.
{ pkgs, rust, shell }:
let
  vendor = pkgs.rustPlatform.importCargoLock {
    lockFile = ../userspace/tests/rust/Cargo.lock;
  };
in pkgs.runCommand "epitaph-vendored" {
  nativeBuildInputs = [ pkgs.stdenv.cc rust ];
} ''
  ${shell.shellHook}
  export CARGO_HOME=$PWD/cargo CARGO_TARGET_DIR=$PWD/target
  mkdir $CARGO_HOME
  cat > $CARGO_HOME/config.toml <<EOF
  [source.crates-io]
  replace-with = "vendored"
  [source.vendored]
  directory = "${vendor}"
  EOF
  cargo check --frozen --manifest-path ${../.}/userspace/tests/rust/Cargo.toml \
    --target ${pkgs.stdenv.hostPlatform.parsed.cpu.name}-unknown-epitaph
  touch $out
''
