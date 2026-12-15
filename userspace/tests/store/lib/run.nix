# `run name script`: the derivation `name`, which bash builds by running
# `script` with the coreutils at hand.
let
  store = name: builtins.storePath (builtins.getEnv name);
in
name: script:
derivation {
  inherit name;
  system = builtins.currentSystem;
  builder = "${store "BASH_PATH"}/bin/bash";
  args = [ "-euc" script ];
  PATH = "${store "COREUTILS_PATH"}/bin";
}
