# The Linux Test Project programs and helpers for the apps boot.
{ host, target }:
let
  llvm = host.llvmPackages;
  arch = target.stdenv.hostPlatform.parsed.cpu.name;
  cc = import ../linux-cc.nix { inherit host target; };
  inherit (host) lib;
  # What cases are only built with.
  libraries = with target; [
    acl
    attr
    libaio
    libcap
  ];
  headers = map (library: "-I${lib.getDev library}/include") libraries;
  linked = map (library: "-L${lib.getLib library}/lib -Wl,-rpath,${lib.getLib library}/lib") libraries;
  tests = host.stdenv.mkDerivation rec {
    pname = "ltp-${arch}";
    version = "20260930";
    src = host.fetchurl {
      url = "https://github.com/linux-test-project/ltp/releases/download/${version}/ltp-full-${version}.tar.xz";
      hash = "sha256-uYN0gRNPpuq86RwvulfZZpX4E2BGj4PhHmmCWErU0p0=";
    };
    nativeBuildInputs = [ llvm.llvm host.bison host.flex host.pkg-config ];
    configurePhase = ''
      patchShebangs configure lib/gen_version.sh
      CPPFLAGS="${toString headers}" LDFLAGS="-Wl,-s ${toString linked}" HOSTCC=cc CC=${cc} AR=llvm-ar RANLIB=llvm-ranlib ./configure \
        --build=${host.stdenv.buildPlatform.config} --host=${arch}-unknown-linux-gnu \
        --prefix=$out --without-modules --without-numa --without-tirpc
    '';
    buildPhase = ''
      make -j$NIX_BUILD_CORES -C lib libltp.a
      make -j$NIX_BUILD_CORES libs-all
      # The directories share the libraries but no object files.
      for file in testcases/kernel/{syscalls/*,ipc,pty,watchqueue,security/prot_hsymlinks}/Makefile \
          testcases/network/nfsv4/locks/Makefile tools/apicmds/Makefile \
          testcases/{cve,lib,commands/keyctl}/Makefile testcases/network/{can/cve,iptables,packet,sctp,sockets}/Makefile \
          testcases/kernel/{containers/userns,controllers/cgroup,crypto,io/direct_io,io/writetest,sound}/Makefile \
          testcases/kernel/{fs/*,mem/ksm,mem/thp,mem/vma,sched/*,security/dirty*}/Makefile; do
        dirname "$file"
      done | xargs -P "$NIX_BUILD_CORES" -n 1 make -o "$PWD/lib/libltp.a" all install -C
    '';
    installPhase = ''
      mkdir -p $out/runtest
      cp runtest/{syscalls,pty,watchqueue,fcntl-locktests,cve,fs,dio,sched} $out/runtest/
    '';
    dontFixup = true;
  };
in
host.runCommand "ltp-tests-${arch}-${tests.version}" { } ''
  mkdir -p $out/bin
  ln -s ${tests}/{testcases,runtest} $out
  install -m 755 ${./run.sh} $out/bin/ltp-tests
''
