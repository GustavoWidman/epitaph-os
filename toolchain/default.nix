{ pkgs, rust, linux }:
let
  llvm = pkgs.llvmPackages;
  sysroot = pkgs.runCommand "epitaph-std-${rust.version}" {
    nativeBuildInputs = [ rust pkgs.python3 pkgs.jq ];
    RUSTC_BOOTSTRAP = "1";
  } ''
    export RUST_TARGET_PATH=$out CARGO_TARGET_DIR=$PWD/target
    mkdir -p $out/lib/rustlib
    host=$(rustc -vV | sed -n 's/^host: //p')
    ln -s ${rust}/lib/rustlib/$host $out/lib/rustlib/
    cp -RL ${rust}/lib/rustlib/src/rust/library .
    chmod -R u+w library
    python3 ${./prepare.py} $out
    cd library
    patch -p1 --fuzz=0 < ${./os.patch}
    # Build the same crates as Rust's distribution, offline from rust-src.
    export RUSTFLAGS='-Zunstable-options -Zforce-unstable-if-unmarked -Cembed-bitcode=yes -Aexplicit_builtin_cfgs_in_flags --cfg target_os="linux"'
    # The directory of the build is another one each time. With its name in the
    # crates, what was compiled against one build would not fit the next.
    commit=$(rustc -vV | sed -n 's/^commit-hash: //p')
    RUSTFLAGS+=" --remap-path-prefix=''${PWD%/library}=/rustc/$commit"
    # What `-Cprofile-generate` links is C, which rust-src lacks. Rust's
    # distribution has it compiled for musl, and on x86_64 it calls a function
    # that only the C part of compiler-builtins has. The build takes one file,
    # so each target is a build of its own.
    for arch in aarch64 x86_64; do
      musl=${rust}/lib/rustlib/$arch-unknown-linux-musl/lib
      mkdir ../profiler-$arch
      (
        cd ../profiler-$arch
        ${llvm.llvm}/bin/llvm-ar x $musl/libprofiler_builtins-*.rlib
        ${llvm.llvm}/bin/llvm-ar x $musl/libcompiler_builtins-*.rlib
        ${llvm.llvm}/bin/llvm-ar rcs libprofiler.a *InstrProf*.o *GCDA*.o *popcountdi2.o
      )
      # std's build script expects a single OS name.
      LLVM_PROFILER_RT_LIB=''${PWD%/library}/profiler-$arch/libprofiler.a \
        cargo -Ztarget-applies-to-host -Zhost-config --config 'host.runner=["env","CARGO_CFG_TARGET_OS=linux"]' \
          build --frozen --release -j "$NIX_BUILD_CORES" -p sysroot --features backtrace,profiler \
            --target $arch-unknown-epitaph --message-format=json-render-diagnostics
    done > artifacts

    for arch in aarch64 x86_64; do
      target=$arch-unknown-epitaph
      lib=$out/lib/rustlib/$target/lib
      mkdir -p $lib/self-contained
      jq -r --arg t "/$target/" \
        '.filenames[]? | select(contains($t) and endswith(".rlib"))' artifacts |
        while read -r file; do cp "$file" "$lib/"; done
      cp ${rust}/lib/rustlib/$arch-unknown-linux-musl/lib/self-contained/* $lib/self-contained/
      ${llvm.clang-unwrapped}/bin/clang --target=$arch-unknown-linux-musl \
        -c ${./note.S} -o $lib/self-contained/epitaph.o
      echo 'fn main() { println!("{}", std::env::consts::OS); }' |
        rustc -Zunstable-options --sysroot $out --target "$target" -Cstrip=symbols -o probe -
      python3 ${./check-note.py} probe
    done
  '';
  compiler = pkgs.writeShellScriptBin "rustc" ''
    # Cargo tells compilers apart by this, and builds again what another
    # standard library went into.
    if [ "$*" = -vV ]; then
      ${rust}/bin/rustc -vV && exec echo "std: ${sysroot}"
    fi
    for arg in "$@"; do
      case "$arg" in
        *-unknown-epitaph)
          export RUST_TARGET_PATH=${sysroot} RUSTC_BOOTSTRAP=1
          exec ${pkgs.python3}/bin/python3 ${./cfg.py} rustc \
            ${rust}/bin/rustc -Zunstable-options --sysroot ${sysroot} "$@"
          ;;
      esac
    done
    exec ${rust}/bin/rustc "$@"
  '';
  # cargo-clippy has Cargo call the clippy-driver beside itself, which knows
  # neither the targets nor their standard library.
  clippy = pkgs.runCommand "clippy" { } ''
    mkdir -p $out/bin
    cp ${rust}/bin/cargo-clippy $out/bin/
    cp ${driver} $out/bin/clippy-driver
    # Where it looks for the compiler's library.
    ln -s ${rust}/lib $out/lib
  '';
  driver = pkgs.writeShellScript "clippy-driver" ''
    for arg in "$@"; do
      case "$arg" in
        *-unknown-epitaph)
          rustc=$1
          shift
          export RUST_TARGET_PATH=${sysroot} RUSTC_BOOTSTRAP=1
          exec ${pkgs.python3}/bin/python3 ${./cfg.py} rustc \
            ${rust}/bin/clippy-driver "$rustc" -Zunstable-options --sysroot ${sysroot} "$@"
          ;;
      esac
    done
    exec ${rust}/bin/clippy-driver "$@"
  '';
  runner = pkgs.writeShellScript "build-script" ''
    exec ${pkgs.python3}/bin/python3 ${./cfg.py} build "$@"
  '';
  cc = arch: pkgs.writeShellScript "clang-${arch}" ''
    # cc-rs supplies its own --target. Use the musl triple for Clang,
    # including the link probes run by configure scripts.
    crt=${sysroot}/lib/rustlib/${arch}-unknown-epitaph/lib/self-contained
    link=(-static -nostdlib --ld-path=${llvm.lld}/bin/ld.lld
          "$crt/crt1.o" "$crt/crti.o" "$crt/crtbegin.o" "$crt/epitaph.o"
          "$crt/libc.a" "$crt"/../libcompiler_builtins-*.rlib
          "$crt/crtend.o" "$crt/crtn.o")
    for arg in "$@"; do
      case "$arg" in -c|-E|-S|-M|-MM|--version|-v) link=();; esac
    done
    exec ${llvm.clang-unwrapped}/bin/clang -D_GNU_SOURCE \
      -isystem ${linux."${arch}-linux".pkgsStatic.stdenv.cc.libc.dev}/include \
      "$@" --target=${arch}-unknown-linux-musl "''${link[@]}"
  '';
in pkgs.mkShell {
  packages = [ rust ];
  shellHook = ''
    export PATH=${compiler}/bin:${clippy}/bin:$PATH
    export RUSTC=${compiler}/bin/rustc RUSTC_WRAPPER=
    # Cargo's host runner supplies the target environment for build scripts.
    export RUSTC_BOOTSTRAP=1 CARGO_UNSTABLE_TARGET_APPLIES_TO_HOST=true
    export CARGO_UNSTABLE_HOST_CONFIG=true CARGO_HOST_RUNNER=${runner}
    export CC_aarch64_unknown_epitaph=${cc "aarch64"}
    export CC_x86_64_unknown_epitaph=${cc "x86_64"}
    export AR_aarch64_unknown_epitaph=${llvm.llvm}/bin/llvm-ar
    export AR_x86_64_unknown_epitaph=${llvm.llvm}/bin/llvm-ar
  '';
}
