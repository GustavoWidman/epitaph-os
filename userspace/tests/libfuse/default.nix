# libfuse's own tests: `libfuse-tests` in `bin` runs them with pytest, for the
# Linux system whose packages are `target`.
#
# nixpkgs does not install them. `host`'s clang builds them, and the examples
# whose filesystems they mount, against the target's glibc.
{ host, target }:
let
  llvm = host.llvmPackages;
  arch = target.stdenv.hostPlatform.parsed.cpu.name;
  cc = import ../linux-cc.nix { inherit host target; };
  cross = host.writeText "cross-${arch}" ''
    [binaries]
    c = '${cc}'
    ar = '${llvm.llvm}/bin/llvm-ar'
    strip = '${llvm.llvm}/bin/llvm-strip'
    [host_machine]
    system = 'linux'
    cpu_family = '${arch}'
    cpu = '${arch}'
    endian = 'little'
  '';
in
host.stdenvNoCC.mkDerivation {
  pname = "libfuse-tests-${arch}";
  inherit (target.fuse3) version src;
  nativeBuildInputs = [
    host.meson
    host.ninja
    llvm.llvm
  ];
  # The examples in C++ would need another library for the target.
  configurePhase = ''
    meson setup build --cross-file ${cross} --default-library=static \
      -Dudevrulesdir=/none -Denable-io-uring=false
  '';
  buildPhase = ''
    ninja -C build
  '';
  installPhase = ''
    mkdir -p $out/bin
    for part in example test util; do
      mkdir -p $out/libfuse/$part
      for program in $(find build/$part -maxdepth 1 -type f -perm -100 ! -name '*.py'); do
        llvm-strip -o $out/libfuse/$part/$(basename $program) $program
      done
    done
    cp test/*.py test/pytest.ini $out/libfuse/test
    install -m 755 ${./run.sh} $out/bin/libfuse-tests
  '';
  dontFixup = true;
}
