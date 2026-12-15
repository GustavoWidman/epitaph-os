# `run name script`: the derivation `name`, which bash builds by running
# `script` with the coreutils at hand. bash ends it, and not a program it has
# become: the coreutils close their output before they exit, and nix kills a
# builder whose output is closed.
let
  store = name: builtins.storePath (builtins.getEnv name);
in
name: script:
derivation {
  inherit name;
  system = builtins.currentSystem;
  builder = "${store "BASH_PATH"}/bin/bash";
  args = [ "-euc" "${script}\nexit" ];
  PATH = "${store "COREUTILS_PATH"}/bin";
}
