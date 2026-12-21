# Check the complete pre-/usr-merge snippet. The option is interpolated
# between double quotes, so require a literal store path there.
environment: text:
let
  shell = environment.binsh or null;
in if environment ? createBinSh || shell == null
  || builtins.match "/nix/store/[0-9abcdfghijklmnpqrsvwxyz]{32}-[a-zA-Z0-9+._?=-]+(/[a-zA-Z0-9+._?=-]+)*" (toString shell) == null
  || text != ''
    # Create the required /bin/sh symlink; otherwise lots of things
    # (notably the system() function) won't work.
    mkdir -p /bin
    chmod 0755 /bin
    ln -sfn "${shell}" /bin/.sh.tmp
    mv /bin/.sh.tmp /bin/sh # atomically replace /bin/sh
  ''
then null else shell
