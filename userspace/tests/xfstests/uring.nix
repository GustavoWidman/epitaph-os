# The programs of xfstests that use io_uring, in `bin`, for the Linux system
# whose packages are `target`.
#
# nixpkgs builds the suite without liburing, so that its own programs say that
# there is no io_uring. `host`'s clang builds these three from the same source,
# against the target's glibc.
{ host, target }:
let
  inherit (host) lib;
  arch = target.stdenv.hostPlatform.parsed.cpu.name;
  cc = import ../linux-cc.nix { inherit host target; };
  libraries = [ target.libaio target.liburing ];
  headers = libraries ++ [ target.xfsprogs target.libuuid ];
  # What the suite's `configure` would find.
  config = host.writeText "config.h" (lib.concatMapStrings (name: "#define ${name} 1\n") [
    "HAVE_ASSERT_H"
    "HAVE_COPY_FILE_RANGE"
    "HAVE_DIRENT_H"
    "HAVE_ERRNO_H"
    "HAVE_ERR_H"
    "HAVE_LIBAIO_H"
    "HAVE_LIBGEN_H"
    "HAVE_LIBURING"
    "HAVE_LINUX_FALLOC_H"
    "HAVE_MALLOC_H"
    "HAVE_STDLIB_H"
    "HAVE_STRINGS_H"
    "HAVE_STRING_H"
    "HAVE_STRUCT_MOUNT_ATTR"
    "HAVE_SYS_FCNTL_H"
    "HAVE_SYS_IOCTL_H"
    "HAVE_SYS_MMAN_H"
    "HAVE_SYS_PARAM_H"
    "HAVE_SYS_STATVFS_H"
    "HAVE_SYS_STAT_H"
    "HAVE_SYS_TIME_H"
    "HAVE_SYS_TYPES_H"
    "HAVE_SYS_WAIT_H"
    "HAVE_TIME_H"
    "HAVE_UNISTD_H"
    "HAVE_XFS_XFS_H"
    "HAVE_XFS_XQM_H"
    "STDC_HEADERS"
  ]);
in
host.stdenvNoCC.mkDerivation {
  pname = "xfstests-uring-${arch}";
  inherit (target.xfstests) version src;
  dontConfigure = true;
  buildPhase = ''
    runHook preBuild
    cp ${config} include/config.h
    flags=(
      -O2 -D_GNU_SOURCE -DAIO -DURING -DFALLOCATE -Iinclude -Isrc
      ${lib.concatMapStringsSep " " (library: "-isystem ${lib.getDev library}/include") headers}
    )
    mkdir built
    for program in src/feature src/uring_read_fault ltp/fsx; do
      ${cc} "''${flags[@]}" -o built/$(basename $program) $program.c \
        ${lib.concatMapStringsSep " " (library: "-L${lib.getLib library}/lib -Wl,-rpath,${lib.getLib library}/lib") libraries} \
        -laio -luring
    done
    runHook postBuild
  '';
  installPhase = ''
    install -D -m 755 -t $out/bin built/*
  '';
  dontFixup = true;
}
