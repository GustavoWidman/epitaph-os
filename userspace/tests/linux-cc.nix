# Compile and link the guest tests with the host's clang and the guest's glibc.
{ host, target }:
let
  inherit (target) glibc lib;
  llvm = host.llvmPackages;
  arch = target.stdenv.hostPlatform.parsed.cpu.name;
  # What the compiler calls for arithmetic the processor lacks.
  runtime = "${target.llvmPackages.compiler-rt}/lib/linux/libclang_rt.builtins-${arch}.a";
in
host.writeShellScript "${arch}-cc" ''
  includes=(
    -nostdinc
    -isystem ${lib.getLib llvm.clang-unwrapped}/lib/clang/${lib.versions.major llvm.release_version}/include
    -isystem ${glibc.dev}/include
  )
  for arg; do
    case "$arg" in
      -c|-E|-S|-M|-MM)
        exec ${llvm.clang-unwrapped}/bin/clang --target=${arch}-unknown-linux-gnu "''${includes[@]}" "$@"
        ;;
    esac
  done
  exec ${llvm.clang-unwrapped}/bin/clang --target=${arch}-unknown-linux-gnu "''${includes[@]}" \
    -nostdlib -no-pie --ld-path=${llvm.lld}/bin/ld.lld \
    -Wl,-dynamic-linker,$(echo ${glibc}/lib/ld-linux-*.so.*),-rpath,${glibc}/lib \
    ${glibc}/lib/crt1.o ${glibc}/lib/crti.o "$@" \
    -L${glibc}/lib -lc ${runtime} ${glibc}/lib/crtn.o
''
