{ config, lib, options, pkgs, ... }:
let
  tree = pkgs.runCommandLocal "recursive-home-files" { } ''
    mkdir -p "$out/sub"
    echo first > "$out/a"
    echo second > "$out/sub/b"
  '';
in
{
  imports = [ ./register.nix ];
  systemd.services.tests.after = lib.mkIf (config.boot.epitaph.compiled.enable or false)
    [ "epitaph-home-manager-reader.service" ];
  specialisation.home-change.configuration.home-manager.users.reader.home.file = {
    "old/deep/file".enable = false;
    "added".text = "new";
    watched.text = lib.mkForce "second";
  };
  nix.enable = lib.mkForce true;
  users.users.reader = {
    isNormalUser = true;
    uid = 1001;
    extraGroups = [ "audio" ];
  };
  boot = lib.optionalAttrs (options ? boot.epitaph.compiled.homeAfterBoot) {
    epitaph.compiled.homeAfterBoot = [ "createControlPath" ];
  };
  home-manager = {
    useGlobalPkgs = true;
    useUserPackages = true;
    backupFileExtension = "bak";
    enableLegacyProfileManagement = true;
    users.reader = {
      home.stateVersion = "26.05";
      manual.manpages.enable = false;
      xdg.mime.enable = false;
      home.file = {
        note.text = "managed";
        tree = { source = tree; recursive = true; };
        "bin/example" = { text = "#!/bin/sh\necho example\n"; executable = true; };
        "old/deep/file".text = "obsolete";
        watched = {
          text = "first";
          onChange = ''cat "$HOME/watched" >> "$HOME/changes"; echo >> "$HOME/changes"'';
        };
      };
      programs.bat.enable = true;
      # A fallback to bat's builtin assets must be observable.
      programs.bat.syntaxes.example.src = pkgs.writeText "example.sublime-syntax" ''
        %YAML 1.2
        ---
        name: EpitaphExample
        file_extensions: [epexample]
        scope: source.epexample
        contexts:
          main:
            - match: 'example'
              scope: keyword.control.example
      '';
      home.activation.createControlPath = {
        after = [ "writeBoundary" ];
        before = [ ];
        data = "mkdir --parents ~/.ssh/control";
      };
    };
  };
  environment.etc."test-home".source = config.home-manager.users.reader.home.activationPackage;
}
