# Units and file systems that differ between the machine and its
# specialisation `units-change`. nixos::switch_units starts those of the
# machine and switches. Each service writes down what is run for it, and of
# which generation.
{ lib, pkgs, ... }:
let
  note = pkgs.writeShellScript "switch-note" ''
    echo "$GENERATION $*" >> /run/switch-log
  '';
  service = settings: lib.mkMerge [
    {
      environment.GENERATION = lib.mkDefault "first";
      serviceConfig = {
        ExecStartPre = "${note} %N starts";
        ExecStart = "${pkgs.coreutils}/bin/sleep infinity";
        ExecStopPost = "${note} %N stops";
      };
    }
    settings
  ];
  tmpfs = device: options: {
    inherit device options;
    fsType = "tmpfs";
  };
  changed = [ "kept" "stopped" "restarted" "reloaded" "socketed" ];
in
{
  systemd.services = {
    switch-kept = service { restartIfChanged = false; };
    switch-stopped = service { };
    switch-restarted = service { stopIfChanged = false; };
    switch-reloaded = service {
      reloadIfChanged = true;
      serviceConfig.ExecReload = "${note} %N reloads";
    };
    switch-same = service { };
    switch-removed = service { };
    switch-socketed = service { };
    switch-timed = service { };
  };
  systemd.sockets.switch-socketed = {
    listenStreams = [ "127.0.0.1:7791" ];
    # The service takes no connection. One that waits would start it again when
    # it is stopped before its socket.
    socketConfig.FlushPending = true;
  };
  systemd.timers.switch-timed.timerConfig.OnCalendar = lib.mkDefault "*-*-* 03:00:00";
  # The test mounts them, no other boot of the machine does.
  fileSystems = {
    "/run/switch/remounted" = tmpfs "one" (lib.mkDefault [ "noauto" "size=1M" ]);
    "/run/switch/replaced" = tmpfs "one" [ "noauto" "size=1M" ];
    "/run/switch/removed" = tmpfs "one" [ "noauto" "size=1M" ];
    "/run/switch/visited" = tmpfs "one" [ "noauto" "x-systemd.automount" "size=1M" ];
  };

  specialisation.units-change.configuration = {
    systemd.services = lib.mkMerge [
      (lib.genAttrs (map (name: "switch-${name}") changed) (_: {
        environment.GENERATION = "second";
      }))
      {
        switch-removed.enable = false;
        switch-added = service {
          environment.GENERATION = "second";
          wantedBy = [ "multi-user.target" ];
        };
        switch-failing = {
          wantedBy = [ "multi-user.target" ];
          serviceConfig = {
            Type = "oneshot";
            ExecStart = "${pkgs.coreutils}/bin/false";
          };
        };
      }
    ];
    systemd.timers.switch-timed.timerConfig.OnCalendar = "*-*-* 04:00:00";
    fileSystems = {
      "/run/switch/remounted".options = [ "noauto" "size=2M" ];
      "/run/switch/replaced".device = lib.mkForce "two";
      "/run/switch/removed".enable = false;
      "/run/switch/visited".enable = false;
      "/run/switch/added" = tmpfs "two" [ "size=1M" ];
    };
  };
}
