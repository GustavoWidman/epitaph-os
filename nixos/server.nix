# What the server boots add to the machine: the services of a server that
# watches others and runs containers, with a system message bus.
# Nothing checks their settings before the boot, as that takes programs of the
# server's on the host that puts it together.
{ config, lib, pkgs, ... }:
{
  networking.useDHCP = lib.mkForce true;
  networking.resolvconf.enable = lib.mkForce true;
  # The card of a test machine reaches nothing beyond QEMU, which tells
  # neither a router nor a name server over DHCP then.
  networking.nameservers = [ "10.0.2.3" ];
  # dhcpcd 10.3 keeps a timer for an interface that went soon after it came up,
  # and crashes when it runs out.
  networking.dhcpcd.denyInterfaces = [ "veth*" ];
  services.dbus.implementation = "broker";

  services.redis = {
    package = pkgs.valkey;
    servers.cache = {
      enable = true;
      appendOnly = true;
      appendFsync = "always";
    };
  };

  services.caddy = {
    enable = true;
    configFile = pkgs.writeText "Caddyfile" ''
      {
        auto_https disable_redirects
        skip_install_trust
      }
      https://localhost:8443 {
        tls internal
        reverse_proxy 127.0.0.1:8081
      }
    '';
  };

  services.restic.backups.local = {
    paths = [ "/srv/archive" ];
    repository = "/var/lib/backups";
    passwordFile = "/run/backup-password";
    initialize = true;
    createWrapper = true;
    timerConfig = null;
  };

  services.postgresql = {
    enable = true;
    ensureDatabases = [ "app" ];
    ensureUsers = [
      {
        name = "app";
        ensureDBOwnership = true;
      }
    ];
  };

  # server::nfs_server restarts it, and Linux's lets nobody open a file for as
  # long as grace-time says then.
  services.nfs = {
    server = {
      enable = true;
      createMountPoints = true;
      exports = ''
        /srv/shared 127.0.0.1(ro,no_subtree_check)
        /srv/changed 127.0.0.1(rw,no_root_squash,no_subtree_check)
      '';
    };
    settings.nfsd = {
      lease-time = 10;
      grace-time = 10;
    };
  };

  # rpc.mountd ends if it wants its list before exportfs has written the first
  # one, which the units have it do later.
  systemd.services.nfs-mountd.preStart = "touch /var/lib/nfs/etab";

  services.prometheus = {
    enable = true;
    checkConfig = false;
    # Each scrape asks the service manager about every unit and reads every
    # process. On an emulated CPU that takes over a second, and scraping
    # back to back starves the rest of the machine.
    globalConfig.scrape_interval = "5s";
    scrapeConfigs = [
      {
        job_name = "node";
        static_configs = [ { targets = [ "127.0.0.1:9100" ]; } ];
      }
    ];
    exporters.node = {
      enable = true;
      enabledCollectors = [ "systemd" "processes" ];
    };
    exporters.blackbox = {
      enable = true;
      enableConfigCheck = false;
      configFile = pkgs.writeText "blackbox.yml" ''
        modules:
          icmp:
            prober: icmp
          http:
            prober: http
      '';
    };
    alertmanager = {
      enable = true;
      checkConfig = false;
      configuration = {
        route.receiver = "nobody";
        receivers = [ { name = "nobody"; } ];
      };
    };
  };

  services.loki = {
    enable = true;
    configFile = pkgs.writeText "loki.json" (builtins.toJSON {
      auth_enabled = false;
      server.http_listen_port = 3100;
      common = {
        path_prefix = "/var/lib/loki";
        replication_factor = 1;
        ring = {
          instance_addr = "127.0.0.1";
          kvstore.store = "inmemory";
        };
        storage.filesystem = {
          chunks_directory = "/var/lib/loki/chunks";
          rules_directory = "/var/lib/loki/rules";
        };
      };
      schema_config.configs = [
        {
          from = "2024-01-01";
          store = "tsdb";
          object_store = "filesystem";
          schema = "v13";
          index = {
            prefix = "index_";
            period = "24h";
          };
        }
      ];
    });
  };

  # The journal goes to Loki. Vector stops first, as it waits for whom it has
  # something left to tell.
  systemd.services.vector.after = [ "loki.service" ];
  services.vector = {
    enable = true;
    journaldAccess = true;
    validateConfig = false;
    settings = {
      sources.journal.type = "journald";
      sinks.loki = {
        type = "loki";
        inputs = [ "journal" ];
        endpoint = "http://127.0.0.1:3100";
        encoding.codec = "json";
        labels.source = "journal";
      };
    };
  };

  # Headscale requires a region even when the nodes can connect directly.
  # Its own relay and STUN server keep discovery inside the guest.
  services.headscale = {
    address = "127.0.0.1";
    enable = true;
    port = 8085;
    settings = {
      server_url = "http://127.0.0.1:8085";
      dns.magic_dns = false;
      dns.override_local_dns = false;
      derp.urls = [ ];
      derp.auto_update_enabled = false;
      derp.server = {
        enabled = true;
        region_id = 999;
        region_code = "guest";
        region_name = "Guest";
        stun_listen_addr = "127.0.0.1:3478";
        ipv4 = "127.0.0.1";
      };
    };
  };
  # Both daemons reach the relay on the control server's HTTP port.
  systemd.services.tailscaled.environment.TS_DEBUG_USE_DERP_HTTP = "true";
  services.tailscale = {
    enable = true;
    disableUpstreamLogging = true;
  };
  virtualisation.podman.enable = true;
  virtualisation.docker.enable = true;
  # A user who runs containers has a range of ids for those inside.
  users.users.visitor.autoSubUidGidRange = true;

  # server::generators: a container that Quadlet's generator starts at boot,
  # and a generator of the configuration's own.
  environment.etc."containers/systemd/generated-boot.container".text =
    let
      # Put together by the host, which may be of another architecture.
      image = pkgs.buildPackages.dockerTools.buildImage {
        name = "generated";
        tag = "latest";
        architecture = pkgs.stdenv.hostPlatform.go.GOARCH;
        copyToRoot = pkgs.coreutils;
      };
    in
    ''
      [Container]
      Image=docker-archive:${image}
      Exec=/bin/sleep infinity
      Network=none

      # Podman loads the image first, which outlasts the default 90 seconds on
      # a busy host.
      [Service]
      TimeoutStartSec=300

      [Install]
      WantedBy=multi-user.target
    '';
  systemd.generatorPath = [ pkgs.hello ];
  systemd.generatorEnvironment.TESTED = "from the configuration";
  systemd.generators.tested = pkgs.writeShellScript "tested-generator" ''
    {
      ${pkgs.coreutils}/bin/env
      ${pkgs.coreutils}/bin/touch /etc/tested-generator 2> /dev/null || echo read-only
    } > /run/tested-generator
    # What the process has from the manager, and what it had at boot.
    {
      ${pkgs.gnugrep}/bin/grep -E '^Sig(Blk|Ign|Cgt)' /proc/self/status
      ${pkgs.coreutils}/bin/cat /proc/self/limits
      read -r -a stat < /proc/self/stat
      echo "tty ''${stat[6]} nice ''${stat[18]} policy ''${stat[40]}"
      echo "oom $(< /proc/self/oom_score_adj) umask $(umask)"
      echo "descriptors $(${pkgs.coreutils}/bin/ls /proc/self/fd | ${pkgs.coreutils}/bin/tr '\n' ' ')"
    } > /run/tested-generator-process
    [ -e /run/tested-generator-boot ] || {
      ${pkgs.coreutils}/bin/cp /run/tested-generator-process /run/tested-generator-boot
      ${pkgs.coreutils}/bin/cp /run/tested-generator /run/tested-generator-environment
    }
    ${pkgs.coreutils}/bin/touch /tmp/tested-generator
    ${pkgs.coreutils}/bin/mkdir "$1/multi-user.target.wants"
    ${pkgs.coreutils}/bin/cat > "$1/tested-generator.service" <<UNIT
    [Service]
    Type=oneshot
    RemainAfterExit=yes
    ExecStart=${pkgs.coreutils}/bin/true
    UNIT
    ${pkgs.coreutils}/bin/ln -s ../tested-generator.service "$1/multi-user.target.wants/"
  '';

  # A swap file, which systemd makes and turns on at boot.
  swapDevices = [
    {
      device = "/var/lib/swapfile";
      size = 32;
    }
  ];

  # What its tests use besides.
  environment.systemPackages = [ pkgs.jq pkgs.socat ];
}
