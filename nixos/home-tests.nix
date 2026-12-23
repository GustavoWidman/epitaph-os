{ config, lib, options, pkgs, ... }:
let
  tree = pkgs.runCommandLocal "recursive-home-files" { } ''
    mkdir -p "$out/sub"
    echo first > "$out/a"
    echo second > "$out/sub/b"
  '';
  # A strict build takes no entry that needs Bash.
  entries = !(config.boot.epitaph.compiled.strict or false);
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
  # Entries of its own before, between and behind Home Manager's. Each says
  # what it finds, and the later ones use what the earlier ones left.
  users.users.writer = lib.mkIf entries {
    isNormalUser = true;
    uid = 1005;
  };
  home-manager.users.writer = lib.mkIf entries ({ lib, ... }:
    let
      record = name: ''
        {
          echo "== ${name}: $- $(shopt -po pipefail) $PWD ''${PATH##*:}"
          echo "''${oldGenPath-none} $newGenPath $genProfilePath $hmDriverVersion"
          echo "''${DRY_RUN-none} $VERBOSE_ECHO $VERBOSE_RUN [$VERBOSE_ARG] [$DRY_RUN_CMD] $DRY_RUN_NULL"
          echo "$(type -t run verboseEcho warnEcho nixProfileRemove | xargs) ''${left-none}"
          trap -p EXIT
          for path in .linked .cache/bat/themes.bin .hook .local/state/home-manager/gcroots/*; do
            if [[ -e ~/$path ]]; then echo "$path"; fi
          done
        } >> ~/record
      '';
    in
    {
      home.stateVersion = "26.05";
      manual.manpages.enable = false;
      xdg.mime.enable = false;
      programs.bat.enable = true;
      home.file.".linked" = { text = "linked"; onChange = ''
        touch ~/.hook
        echo "hook: $PWD ''${PATH##*:} $left" >> ~/record
      ''; };
      home.activation = {
        ahead = lib.hm.dag.entryBefore [ "checkLinkTargets" ] ''
          ${record "ahead"}
          left="by ahead"
          function said() { run echo "said $1" >> ~/record; }
          PATH="$PATH:/left/by/ahead"
          cd /var
        '';
        between = lib.hm.dag.entryBetween [ "onFilesChange" "batCache" ] [ "linkGeneration" ] ''
          ${record "between"}
          said between
          left="$left and between"
          if [[ -e ~/stop ]]; then false; fi
        '';
        behind = lib.hm.dag.entryAfter [ "installPackages" "reloadSystemd" "batCache" "onFilesChange" ] ''
          ${record "behind"}
          said behind
        '';
      };
    });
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
