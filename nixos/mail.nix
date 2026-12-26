# What the mail boots add to the machine: two mail servers that deliver to each
# other, with the services that nixpkgs has for them.
#
# Every address is one of the loopback device's, taken from the ranges for
# documentation, as Rspamd neither checks SPF nor DKIM for private ones.
#
#   192.0.2.1      mx.one.test, the server of the Postfix module
#   192.0.2.2      mx.two.test, a second Postfix with a queue of its own
#   198.51.100.7   the server that may send for third.test
#   198.51.100.66  anybody else
{ config, lib, pkgs, ... }:
let
  keys = "/var/lib/mail-keys";
  postfix = config.services.postfix.package;
  sasl = "/run/dovecot2/postfix-auth";
  lmtp = "lmtp:unix:/run/dovecot2/lmtp";
  addresses = [ "192.0.2.1" "192.0.2.2" "198.51.100.7" "198.51.100.66" ];

  # user@domain, password and what else Dovecot has to know of them.
  users = [
    "alice@one.test:{PLAIN}secret-alice::::::"
    "bob@one.test:{PLAIN}secret-bob::::::"
    "full@one.test:{PLAIN}secret-full::::::userdb_quota_storage_size=100K"
    "carol@two.test:{PLAIN}secret-carol::::::"
  ];
  mailboxes = lib.concatMapStrings (user: "${lib.head (lib.splitString ":" user)} here\n") users;

  authenticated = {
    smtpd_sasl_auth_enable = "yes";
    smtpd_client_restrictions = "permit_sasl_authenticated,reject";
    milter_macro_daemon_name = "ORIGINATING";
  };

  # Names for the filter of AdGuard Home, which answers for them itself.
  record = name: type: value: "||${name}^$dnsrewrite=NOERROR;${type};${value}";
  zone = domain: server: [
    (record domain "MX" "10 mx.${domain}")
    (record "mx.${domain}" "A" server)
    (record domain "TXT" "v=spf1 ip4:${server} -all")
    (record "_dmarc.${domain}" "TXT" "v=DMARC1; p=reject; adkim=s; aspf=s")
  ];
  names = zone "one.test" "192.0.2.1" ++ zone "two.test" "192.0.2.2" ++ zone "third.test" "198.51.100.7" ++ [
    (record "dead.test" "MX" "10 mx.dead.test")
    (record "mx.dead.test" "A" "192.0.2.9")
    (record "1.2.0.192.in-addr.arpa" "PTR" "mx.one.test.")
    (record "2.2.0.192.in-addr.arpa" "PTR" "mx.two.test.")
    (record "7.100.51.198.in-addr.arpa" "PTR" "mx.third.test.")
  ];

  # The second server. Its settings are what the module writes for the first,
  # as far as they matter here.
  two = pkgs.linkFarm "postfix-two" {
    "main.cf" = pkgs.writeText "main.cf" ''
      compatibility_level = ${postfix.version}
      myhostname = mx.two.test
      mydestination =
      inet_interfaces = 192.0.2.2
      inet_protocols = ipv4
      smtp_bind_address = 192.0.2.2
      mynetworks = 192.0.2.2
      message_size_limit = 40000000
      queue_directory = /var/lib/postfix-two/queue
      data_directory = /var/lib/postfix-two/data
      mail_owner = postfix
      setgid_group = postdrop
      default_privs = nobody
      meta_directory = ${postfix}/etc/postfix
      command_directory = ${postfix}/bin
      daemon_directory = ${postfix}/libexec/postfix
      sendmail_path = ${postfix}/bin/sendmail
      newaliases_path = ${postfix}/bin/newaliases
      mailq_path = ${postfix}/bin/mailq
      shlib_directory = no
      alias_maps =
      alias_database =
      virtual_mailbox_domains = two.test
      virtual_mailbox_maps = texthash:${pkgs.writeText "mailboxes" mailboxes}
      virtual_transport = ${lmtp}
      smtpd_milters = inet:127.0.0.1:11332
      milter_default_action = tempfail
      smtpd_tls_chain_files = ${keys}/server.key, ${keys}/server.pem
      smtpd_tls_security_level = may
      smtp_tls_CAfile = ${keys}/ca.pem
      smtp_tls_security_level = verify
    '';
    # Its smtpd sees nothing of the machine but its queue.
    "master.cf" = pkgs.writeText "master.cf" ''
      smtp      inet  n - y - - smtpd
      pickup    unix  n - n 60 1 pickup
      cleanup   unix  n - n - 0 cleanup
      qmgr      unix  n - n 300 1 qmgr
      tlsmgr    unix  - - n 1000? 1 tlsmgr
      rewrite   unix  - - n - - trivial-rewrite
      bounce    unix  - - n - 0 bounce
      defer     unix  - - n - 0 bounce
      trace     unix  - - n - 0 bounce
      verify    unix  - - n - 1 verify
      flush     unix  n - n 1000? 0 flush
      proxymap  unix  - - n - - proxymap
      smtp      unix  - - n - - smtp
      relay     unix  - - n - - smtp
      showq     unix  n - n - - showq
      error     unix  - - n - - error
      retry     unix  - - n - - error
      discard   unix  - - n - - discard
      lmtp      unix  - - n - - lmtp
      anvil     unix  - - n - 1 anvil
      scache    unix  - - n - 1 scache
    '';
  };
in
{
  networking.interfaces.lo.ipv4.addresses = map (address: { inherit address; prefixLength = 32; }) addresses;
  networking.hosts = lib.mkForce { "127.0.0.1" = [ "localhost" ]; };
  environment.etc."resolv.conf".text = "nameserver 127.0.0.1\n";

  # An authority, a certificate for both servers and a key for each domain
  # that signs, made by the first boot.
  systemd.services.mail-keys = {
    description = "Keys of the mail servers";
    wantedBy = [ "multi-user.target" ];
    before = [ "adguardhome.service" "dovecot.service" "postfix.service" "postfix-two.service" "rspamd.service" ];
    requiredBy = [ "adguardhome.service" "dovecot.service" "postfix.service" "postfix-two.service" "rspamd.service" ];
    path = [ pkgs.openssl ];
    unitConfig.ConditionPathExists = "!${keys}/names.txt";
    serviceConfig = {
      Type = "oneshot";
      RemainAfterExit = true;
      StateDirectory = "mail-keys";
    };
    script = ''
      cd ${keys}
      openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3650 \
        -subj "/CN=Mail test authority" -addext "keyUsage=critical,keyCertSign,cRLSign" \
        -keyout ca.key -out ca.pem 2> /dev/null
      openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3650 \
        -subj "/CN=mx.one.test" -addext "subjectAltName=DNS:mx.one.test,DNS:mx.two.test,DNS:localhost" \
        -addext "basicConstraints=critical,CA:FALSE" -CA ca.pem -CAkey ca.key \
        -keyout server.key -out server.pem 2> /dev/null
      cp ${pkgs.writeText "names" (lib.concatLines names)} names.new
      for domain in one.test two.test; do
        openssl genpkey -algorithm ed25519 -out $domain.key
        chown rspamd $domain.key
        # The key itself is the end of its DER form. One of RSA is longer than
        # the one string that AdGuard Home makes of a rule.
        public=$(openssl pkey -in $domain.key -pubout -outform DER | tail -c 32 | openssl base64 -A)
        echo "||mail._domainkey.$domain^\$dnsrewrite=NOERROR;TXT;v=DKIM1; k=ed25519; p=$public" >> names.new
      done
      chmod 644 names.new
      sync
      mv names.new names.txt
    '';
  };

  services.adguardhome = {
    enable = true;
    mutableSettings = false;
    settings = {
      http.address = "127.0.0.1:3000";
      dns = {
        bind_hosts = [ "127.0.0.1" ];
        port = 53;
        # Nobody listens there. It has the answers to everything the
        # machine asks for.
        upstream_dns = [ "127.0.0.1:5300" ];
        bootstrap_dns = [ "127.0.0.1:5300" ];
        ratelimit = 0;
        use_private_ptr_resolvers = false;
      };
      filtering = {
        filtering_enabled = true;
        protection_enabled = true;
        safe_fs_patterns = [ "${keys}/*" ];
      };
      filters = [
        {
          enabled = true;
          id = 1;
          name = "names";
          url = "${keys}/names.txt";
        }
      ];
    };
  };

  services.redis = {
    package = pkgs.valkey;
    servers.rspamd.enable = true;
  };
  users.users.rspamd.extraGroups = [ "redis-rspamd" ];
  # Compiled activation gives no numbers of its own, and nixpkgs has none for
  # these.
  users.users.redis-rspamd.uid = 990;
  users.groups.redis-rspamd.gid = 990;
  users.users.vmail.uid = 991;
  users.groups.vmail.gid = 991;

  services.rspamd = {
    enable = true;
    postfix.enable = true;
    workers.rspamd_proxy.bindSockets = lib.mkForce [
      {
        socket = "/run/rspamd/rspamd-milter.sock";
        mode = "0660";
        owner = "rspamd";
        group = "postfix";
      }
      "127.0.0.1:11332"
    ];
    locals = {
      "redis.conf".text = ''servers = "/run/redis-rspamd/redis.sock";'';
      "options.inc".text = ''
        dns { nameserver = [ "127.0.0.1" ]; }
      '';
      "worker-controller.inc".text = ''
        password = "controller";
        secure_ip = "127.0.0.1";
      '';
      "dkim_signing.conf".text = ''
        path = "${keys}/$domain.key";
        selector = "mail";
        use_domain = "header";
        sign_authenticated = true;
        allow_username_mismatch = true;
      '';
      "milter_headers.conf".text = ''
        use = [ "authentication-results", "x-spamd-result" ];
        authenticated_headers = [ "authentication-results" ];
      '';
      "classifier-bayes.conf".text = ''
        min_learns = 5;
      '';
    } // lib.genAttrs
      # What needs others on the internet, or refuses a first message.
      [ "asn.conf" "fuzzy_check.conf" "greylist.conf" "mx_check.conf" "phishing.conf" "rbl.conf" "surbl.conf" ]
      (_: { text = "enabled = false;\n"; });
  };

  services.postfix = {
    enable = true;
    enableSubmission = true;
    enableSubmissions = true;
    submissionOptions = authenticated // { smtpd_tls_security_level = "encrypt"; };
    submissionsOptions = authenticated;
    virtual = ''
      postmaster@one.test alice@one.test
      team@one.test alice@one.test, bob@one.test
    '';
    mapFiles.mailboxes = pkgs.writeText "mailboxes" mailboxes;
    settings.main = {
      myhostname = "mx.one.test";
      mydestination = [ "localhost" ];
      inet_interfaces = [ "192.0.2.1" "127.0.0.1" ];
      inet_protocols = "ipv4";
      smtp_bind_address = "192.0.2.1";
      mynetworks = [ "127.0.0.1" "192.0.2.1" ];
      message_size_limit = 40000000;
      virtual_mailbox_domains = [ "one.test" ];
      virtual_mailbox_maps = "hash:/etc/postfix/mailboxes";
      virtual_transport = lmtp;
      smtpd_sasl_type = "dovecot";
      smtpd_sasl_path = sasl;
      smtpd_tls_chain_files = [ "${keys}/server.key" "${keys}/server.pem" ];
      smtp_tls_CAfile = "${keys}/ca.pem";
      smtp_tls_security_level = "verify";
      smtp_tls_policy_maps = "inline:{dead.test=none}";
      smtp_connect_timeout = "3s";
      smtp_helo_timeout = "3s";
      milter_default_action = lib.mkForce "tempfail";
    };
  };

  systemd.services.postfix-two = {
    description = "Postfix mail server of two.test";
    wantedBy = [ "multi-user.target" ];
    after = [ "network.target" "postfix-setup.service" ];
    requires = [ "postfix-setup.service" ];
    path = [ postfix ];
    preStart = ''
      mkdir -p /var/lib/postfix-two/{data,queue/etc} /etc/postfix-two
      cp -L ${two}/* /etc/postfix-two/
      cp /etc/resolv.conf /etc/hosts /etc/services /var/lib/postfix-two/queue/etc/
      postfix -c /etc/postfix-two set-permissions
    '';
    serviceConfig = config.systemd.services.postfix.serviceConfig // {
      PIDFile = "/var/lib/postfix-two/queue/pid/master.pid";
      ExecStart = "${postfix}/bin/postfix -c /etc/postfix-two start";
      ExecStop = "${postfix}/bin/postfix -c /etc/postfix-two stop";
      ExecReload = "${postfix}/bin/postfix -c /etc/postfix-two reload";
      # It keeps a copy of its settings in /etc.
      ProtectSystem = true;
    };
  };

  services.dovecot2 = {
    enable = true;
    createMailUser = true;
    settings = {
      dovecot_config_version = pkgs.dovecot.version;
      dovecot_storage_version = pkgs.dovecot.version;
      protocols = [ "imap" "pop3" "lmtp" "sieve" ];
      mail_uid = "vmail";
      mail_gid = "vmail";
      mail_home = "/var/vmail/%{user | domain}/%{user | username}";
      mail_driver = "maildir";
      mail_path = "~/Maildir";
      auth_mechanisms = [ "plain" "login" ];
      ssl_server_cert_file = "${keys}/server.pem";
      ssl_server_key_file = "${keys}/server.key";
      "passdb passwd-file".passwd_file_path = "${pkgs.writeText "mail-users" (lib.concatLines users)}";
      "userdb passwd-file".passwd_file_path = "${pkgs.writeText "mail-users" (lib.concatLines users)}";
      mail_plugins = {
        quota = true;
        fts = true;
        fts_flatcurve = true;
      };
      "quota user".quota_driver = "count";
      # Outside of the quota, where the field of a user goes before it.
      quota_storage_size = "200M";
      quota_storage_grace = 0;
      "fts flatcurve" = { };
      fts_autoindex = true;
      "language en".default = true;
      language_tokenizers = [ "generic" "email-address" ];
      "protocol imap".mail_plugins.imap_quota = true;
      "protocol lmtp" = {
        mail_plugins.sieve = true;
        postmaster_address = "postmaster@one.test";
        # Postfix delivers over up to twenty connections at once, and has to
        # wait minutes after a refusal.
        lmtp_user_concurrency_limit = 20;
      };
      "sieve_script personal" = {
        path = "~/sieve";
        active_path = "~/.dovecot.sieve";
      };
      "namespace inbox" = {
        inbox = true;
        separator = "/";
        "mailbox Junk" = {
          auto = "create";
          special_use = "\\Junk";
        };
      };
      "service auth"."unix_listener postfix-auth" = {
        mode = "0660";
        user = "postfix";
        group = "postfix";
      };
      "service lmtp"."unix_listener lmtp" = {
        mode = "0600";
        user = "postfix";
        group = "postfix";
      };
    };
  };
  environment.pathsToLink = [ "/lib/dovecot" ];

  # The test of a reset has it look at the files while nothing uses them.
  systemd.services.mail-look = {
    description = "Look at the mail after a reset";
    wantedBy = [ "multi-user.target" ];
    before = [ "postfix-setup.service" "postfix.service" "postfix-two.service" "dovecot.service" ];
    path = [ postfix ];
    unitConfig.ConditionPathExists = [ "/var/lib/mail-taken" "!/var/lib/mail-looked" ];
    serviceConfig = {
      Type = "oneshot";
      ExecStart = "${pkgs.python3}/bin/python3 /etc/mail-tests/look.py";
    };
  };

  systemd.tmpfiles.rules = [ "d /var/vmail 0750 vmail vmail -" ];

  # What its tests use besides.
  environment.systemPackages = [ pkgs.dovecot.passthru.dovecot_pigeonhole pkgs.python3 pkgs.valkey ];
  environment.etc."mail-tests/mail.py".source = ../userspace/tests/mail/mail.py;
  environment.etc."mail-tests/look.py".source = ../userspace/tests/mail/look.py;
}
