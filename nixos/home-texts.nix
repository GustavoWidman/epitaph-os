# What Home Manager's own activation entries do, as digests of their texts.
#
# The entries are written once more from Home Manager's modules, with fixed
# values for all that differs between homes, and with the text of a script in
# the place of its store path. Equal texts do the same. What has no fixed value
# here is the user's: a setting that changes an entry changes its digest.
{ lib, pkgs, user, generate }:
let
  inherit (user) home xdg;
  script = name: text: "<${baseNameOf name}: ${text}>";
  package = name: { type = "derivation"; inherit name; outPath = "<${name}>"; meta.mainProgram = name; };
  fixed = {
    pkgs = pkgs // lib.genAttrs [ "bash" "coreutils" "diffutils" "findutils" "gettext" "gnugrep"
      "gnused" "jq" "ncurses" ] package // {
      writeShellScript = script;
      writeText = script;
      replaceVars = file: values: script (toString file) (builtins.readFile file + builtins.toJSON values);
      runCommand = name: _: script name;
    };
    config = user // {
      home = home // {
        username = "user";
        homeDirectory = "/home/user";
        profileDirectory = "/profile";
        path = "<packages>";
        uid = null;
        activation = { };
        extraActivationPath = [ ];
        extraBuilderCommands = "";
        emptyActivationPath = true;
        backupCommand = null;
        backupFileExtension = null;
        overwriteBackup = false;
        version = home.version // { full = "<version>"; };
        internal = home.internal or { } // { filePutterConfig = "<putter>"; };
        file.note = {
          enable = true;
          target = "note";
          source = builtins.toFile "note" "";
          force = true;
          onChange = "<hook>";
        };
      };
      home-files = "<files>";
      xdg = xdg // lib.genAttrs [ "cacheHome" "configHome" "dataHome" "stateHome" ] (dir: "/home/user/<${dir}>");
      lib = user.lib // { bash = user.lib.bash // { initHomeManagerLib = "<library>"; }; };
      nix = user.nix // { enable = true; package = package "nix"; };
      programs = user.programs // { bat = user.programs.bat // { package = package "bat"; }; };
    };
  };
  # The helper does what these say. A new text needs a review of the helper.
  # Of two, the first is of Home Manager's master branch and the second of its
  # release 26.05. `script` is what stands around the entries.
  reviewed = {
    batCache = [ "5367a092573b87d1af1c41460bf14646d82fc87d91c07d02515354a058b5d62e" ];
    checkFilesChanged = [ "8a8696960c066730d1611ddca9c7d631474ae4b74b71d0972be825cb2d2d13ce" ];
    checkLinkTargets = [
      "25d1c755e8438e0a7ea1a34f702c3f80c8f118d3d04cb7850c687a433163d35c"
      "52e273be5e45d9f864ce3135b706b0283876feb3e52dbb98aa5efc48404b3c69"
    ];
    installPackages = [ "708fb53abccd060e9b8b1d2dc8db02adcdadedffd2851ba8ffb2186dc1e1114f" ];
    linkGeneration = [
      "fa2cef83143a2d013786ec7e7c0998a6dc99d91d1ddc50d276dc722af4615de1"
      "ea9804058b1ec299e7ba1361697745d7f94943223c575eb7be4b2d35c5cd965a"
    ];
    onFilesChange = [ "d520dcf30cac0cce95967f6385c27c3d09322e382b5fd31f3e5c80880aad741d" ];
    script = [
      "97285dc9d61c9e283516d7b0a8630b967d8b7788061eacbe785c1d9a742f1635"
      "7c85e05f73323a6a7be9d128fb82165e301c6892ce7ed563b58e5f58f7daa553"
    ];
    writeBoundary = [ "7b3e06c16298273ae439dbd1b70fca98731429788f47d163f3cdce7c422d972b" ];
  };
  written = generate fixed;
in rec {
  digests = lib.mapAttrs (_: text: builtins.hashString "sha256" (builtins.unsafeDiscardStringContext text))
    (lib.mapAttrs (_: entry: entry.data) written.entries // { inherit (written) script; });
  # No user manager runs before the first login, so reloadSystemd does nothing.
  known = name: name == "reloadSystemd" || builtins.elem (digests.${name} or null) reviewed.${name} or [ ];
}
