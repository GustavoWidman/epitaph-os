# liburing's own tests, as programs in `bin` beside `liburing-tests`, which
# runs them, for the Linux system whose packages are `target`.
#
# nixpkgs does not build them, and a compiler that runs on the target would
# need a machine or an emulator of it. `host`'s clang builds them instead,
# against the target's glibc.
{ host, target }:
let
  inherit (target) glibc lib;
  llvm = host.llvmPackages;
  arch = target.stdenv.hostPlatform.parsed.cpu.name;
  # What the compiler calls for arithmetic the processor lacks.
  runtime = "${target.llvmPackages.compiler-rt}/lib/linux/libclang_rt.builtins-${arch}.a";
  cc = host.writeShellScript "${arch}-cc" ''
    includes=(
      -nostdinc
      -isystem ${lib.getLib llvm.clang-unwrapped}/lib/clang/${lib.versions.major llvm.release_version}/include
      -isystem ${glibc.dev}/include
    )
    for arg; do
      if [ "$arg" = -c ]; then
        exec ${llvm.clang-unwrapped}/bin/clang --target=${arch}-unknown-linux-gnu "''${includes[@]}" "$@"
      fi
    done
    exec ${llvm.clang-unwrapped}/bin/clang --target=${arch}-unknown-linux-gnu "''${includes[@]}" \
      -nostdlib -no-pie --ld-path=${llvm.lld}/bin/ld.lld \
      -Wl,-dynamic-linker,$(echo ${glibc}/lib/ld-linux-*.so.*),-rpath,${glibc}/lib \
      ${glibc}/lib/crt1.o ${glibc}/lib/crti.o "$@" \
      -L${glibc}/lib -lc ${runtime} ${glibc}/lib/crtn.o
  '';
in
host.stdenvNoCC.mkDerivation {
  pname = "liburing-tests-${arch}";
  inherit (target.liburing) version src;
  nativeBuildInputs = [ llvm.llvm ];
  # A thread of the kernel that polls the queue may be done with all of it
  # before the test, which looks at the ring in between, counts what is left.
  postPatch = ''
    substituteInPlace test/fdinfo.c \
      --replace-fail 'if (!mixed && ret != BUFFERS)' 'if (!sqthread && !mixed && ret != BUFFERS)' \
      --replace-fail 'else if (mixed && ret !=' 'else if (!sqthread && mixed && ret !='
  '';
  # `configure` is not autoconf's.
  configurePhase = ''
    patchShebangs configure
    ./configure --cc=${cc} --cxx=false
  '';
  makeFlags = [
    "AR=llvm-ar"
    "RANLIB=llvm-ranlib"
    "ENABLE_SHARED=0"
    "CFLAGS=-O2"
  ];
  enableParallelBuilding = true;
  buildPhase = ''
    runHook preBuild
    make -C src -j$NIX_BUILD_CORES $makeFlags "''${makeFlagsArray[@]}"
    make -C test -j$NIX_BUILD_CORES $makeFlags "''${makeFlagsArray[@]}"
    runHook postBuild
  '';
  installPhase = ''
    mkdir -p $out/bin
    for test in test/*.t; do
      llvm-strip -o $out/bin/$(basename $test) $test
    done
    install -m 755 ${./run.sh} $out/bin/liburing-tests
  '';
  dontFixup = true;
}
