# What the containers boot adds to the machine: Docker, Podman and containers of
# NixOS, as somebody with a server has them. `userspace/tests/containers` has
# them go on under one kernel after another.
{ lib, pkgs, ... }:
let
  # Put together by the host, which may be of another architecture.
  host = pkgs.buildPackages;
  image = host.dockerTools.buildImage {
    name = "tools";
    tag = "latest";
    architecture = pkgs.stdenv.hostPlatform.go.GOARCH;
    copyToRoot = host.buildEnv {
      name = "tools";
      paths = [ pkgs.busybox pkgs.socat pkgs.valkey ];
      pathsToLink = [ "/bin" ];
    };
    config.Env = [ "PATH=/bin" ];
  };

  compose = builtins.toJSON {
    name = "shop";
    volumes.pages = { };
    services = {
      web = {
        image = "tools:latest";
        command = [ "httpd" "-f" "-p" "80" "-h" "/pages" ];
        ports = [ "8090:80" ];
        volumes = [ "pages:/pages" ];
        init = true;
        healthcheck = {
          test = [ "CMD" "wget" "-qO-" "http://127.0.0.1/" ];
          interval = "2s";
          timeout = "10s";
          retries = 3;
        };
      };
      cache = {
        image = "tools:latest";
        command = [ "valkey-server" "--save" "" "--protected-mode" "no" ];
        ports = [ "6379:6379" ];
        init = true;
        mem_limit = "96m";
        pids_limit = 50;
        cpus = 0.5;
      };
      echo = {
        image = "tools:latest";
        command = [ "socat" "TCP-LISTEN:7000,fork,reuseaddr" "EXEC:cat" ];
        ports = [ "7000:7000" ];
      };
      ticker = {
        image = "tools:latest";
        command = [ "sh" "-c" "i=0; while :; do echo tick $$i; i=$$((i+1)); sleep 0.5; done" ];
        restart = "unless-stopped";
      };
    };
  };

  guest = local: text: {
    autoStart = true;
    privateNetwork = true;
    hostAddress = "192.168.${local}.10";
    localAddress = "192.168.${local}.11";
    config = {
      system.stateVersion = "25.11";
      documentation.enable = false;
      # The machine has no daemon of Nix for it.
      nix.enable = false;
      networking.firewall.allowedTCPPorts = [ 80 ];
      services.nginx.enable = true;
      services.nginx.virtualHosts.localhost.locations."/".return = "200 '${text}'";
    };
  };
in
{
  networking.useDHCP = lib.mkForce true;
  # Podman's name server reads the file. The card of a test machine reaches
  # nothing beyond QEMU, which tells no name server over DHCP then.
  networking.resolvconf.enable = lib.mkForce true;
  networking.nameservers = [ "10.0.2.3" ];
  # The machines of the containers have addresses of their own.
  networking.dhcpcd.denyInterfaces = [ "veth*" "ve-*" "br-*" "docker*" "podman*" "out*" ];

  # An encrypted one has to go before the next kernel starts.
  swapDevices = [ ];

  virtualisation.docker.enable = true;
  virtualisation.docker.daemon.settings.live-restore = true;
  virtualisation.docker.rootless.enable = true;
  virtualisation.podman.enable = true;
  virtualisation.podman.defaultNetwork.settings.dns_enabled = true;
  virtualisation.oci-containers.backend = "podman";
  virtualisation.oci-containers.containers.declared = {
    image = "tools:latest";
    imageFile = image;
    cmd = [ "httpd" "-f" "-p" "80" "-h" "/bin" ];
    ports = [ "8091:80" ];
  };

  containers.guest = guest "100" "from the guest";
  # With users of its own, on filesystems that are mounted for their ids.
  containers.mapped = guest "101" "from the mapped one" // {
    ephemeral = true;
    privateUsers = "pick";
  };

  # A user whose containers run without a login.
  users.users.visitor = {
    linger = lib.mkForce true;
    autoSubUidGidRange = true;
  };
  # Podman takes the ids of `--userns auto` from this one.
  users.users.containers = {
    isSystemUser = true;
    uid = 990;
    group = "containers";
    subUidRanges = [ { startUid = 2000000; count = 1000000; } ];
    subGidRanges = [ { startGid = 2000000; count = 1000000; } ];
  };
  users.groups.containers.gid = 990;
  # Compiled activation gives no numbers of its own, and nixpkgs has none for
  # these.
  users.users.dhcpcd.uid = 991;
  users.groups.dhcpcd.gid = 991;
  users.groups.podman.gid = 992;
  users.groups.resolvconf.gid = 993;

  environment.etc = {
    "containers-test/image.tar".source = image;
    "containers-test/compose.yaml".text = compose;
    # What containers run from the store of the machine.
    "containers-test/tools".text = lib.makeBinPath [
      pkgs.postgresql
      pkgs.docker
      pkgs.iptables
      pkgs.busybox
    ];
  };
  environment.systemPackages = [
    pkgs.conntrack-tools
    pkgs.curl
    pkgs.iptables
    # It reads the kernel from the partition of the firmware.
    pkgs.mtools
    pkgs.nftables
    pkgs.socat
    pkgs.valkey
  ];
}
