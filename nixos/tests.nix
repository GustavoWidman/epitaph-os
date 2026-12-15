# What the `nixos` boot adds to the machine it tests: a user to log in as,
# and the tests, which run once the system is up and then switch it off.
{ pkgs, ... }:
{
  users.users.visitor = {
    isNormalUser = true;
    uid = 1000;
  };

  systemd.services.tests = {
    description = "Tests of the running system";
    wantedBy = [ "multi-user.target" ];
    after = [ "multi-user.target" ];
    unitConfig = {
      ConditionPathExists = "/tests";
      # A target comes after what it wants, unless that says otherwise.
      DefaultDependencies = false;
    };
    path = [ pkgs.openssh ];
    serviceConfig = {
      Type = "oneshot";
      ExecStart = "/usr/lib/epitaph/runner";
      ExecStopPost = "/run/current-system/sw/bin/systemctl poweroff";
      StandardOutput = "tty";
      TimeoutStartSec = "infinity";
    };
  };

  # Says when nginx takes connections, in time since the kernel started.
  systemd.services.listening = {
    wantedBy = [ "multi-user.target" ];
    wants = [ "nginx.service" ];
    after = [ "nginx.service" ];
    unitConfig.ConditionPathExists = "/tests";
    serviceConfig = {
      Type = "oneshot";
      ExecStart = "/usr/lib/epitaph/listening 80 /run/listening";
      # It starts after nginx, so a longer wait means that nginx failed.
      TimeoutStartSec = "20s";
      RemainAfterExit = true;
    };
  };
}
