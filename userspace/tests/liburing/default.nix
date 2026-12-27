# liburing's own tests, as programs in `bin` beside `liburing-tests`, which
# runs them, for the Linux system whose packages are `target`.
#
# nixpkgs does not build them, and a compiler that runs on the target would
# need a machine or an emulator of it. `host`'s clang builds them instead,
# against the target's glibc.
{ host, target }:
let
  llvm = host.llvmPackages;
  arch = target.stdenv.hostPlatform.parsed.cpu.name;
  cc = import ../linux-cc.nix { inherit host target; };
in
host.stdenvNoCC.mkDerivation {
  pname = "liburing-tests-${arch}";
  inherit (target.liburing) version src;
  nativeBuildInputs = [ llvm.llvm ];
  # A thread of the kernel that polls the queue may be done with all of it
  # before the test, which looks at the ring in between, counts what is left.
  # It says so only after the completions of a round, so that the count that
  # `io_uring_submit` returns may have the entries of the last round in it.
  # `bind-listen` waits for as long as what lies on its stack says, and reads
  # the completion without asking whether there is one.
  postPatch = ''
    substituteInPlace test/fdinfo.c \
      --replace-fail 'if (!mixed && ret != BUFFERS)' 'if (!sqthread && !mixed && ret != BUFFERS)' \
      --replace-fail 'else if (mixed && ret !=' 'else if (!sqthread && mixed && ret !='
    substituteInPlace test/reg-fd-only.c \
      --replace-fail 'if (ret != todo)' 'if (ret != todo && !(ring->flags & IORING_SETUP_SQPOLL))'
    substituteInPlace test/bind-listen.c \
      --replace-fail 'io_uring_wait_cqe_timeout(&ring, &cqe, &ts);' 'msec_to_ts(&ts, 1000);
      if (io_uring_wait_cqe_timeout(&ring, &cqe, &ts))
        return T_EXIT_FAIL;'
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
