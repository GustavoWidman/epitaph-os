{ pkgs, foreignPkgs, ... }:
{
  system.stateVersion = "26.05";
  users.users.root.initialPassword = "epitaph";
  environment.systemPackages = [ pkgs.hello pkgs.curl ];
  environment.etc."foreign/uname".source = "${foreignPkgs.coreutils}/bin/uname";

  services.vector = {
    enable = true;
    journaldAccess = true;
    validateConfig = false;
    settings = {
      sources.journal = {
        type = "journald";
        current_boot_only = false;
        emit_cursor = true;
      };
      sinks.file = {
        type = "file";
        inputs = [ "journal" ];
        path = "/var/lib/vector/events.json";
        encoding.codec = "json";
      };
    };
  };
}
