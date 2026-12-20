# agenix with secrets of every kind it installs, for the nixos disks under
# both service managers. The identities are throwaway keys in the store,
# but for one that the compiled disk makes for itself at its first boot.
{ config, extendModules, lib, options, pkgs, ... }:
let
  agenix = builtins.fetchTarball {
    url = "https://github.com/ryantm/agenix/archive/60b6a60f2503f93d131b74c2f7f8600dc6ffbb28.tar.gz";
    sha256 = "sha256-yPlK2RCDORlzdflKxIudPZ1fspEGTvHxrdUl54R1mOk=";
  };
  fixtures = pkgs.runCommandLocal "agenix-test-secrets" {
    nativeBuildInputs = with pkgs.buildPackages; [ age openssh openssl ];
  } ''
    mkdir "$out"
    cd "$out"
    touch empty
    age-keygen -o x25519 2>/dev/null
    age-keygen -pq -o pq 2>/dev/null
    ssh-keygen -q -t ed25519 -N "" -C agenix-test -f ssh
    seal() { age -r "$(age-keygen -y "$1")" -o "$2.age"; }
    printf 'default secret' | seal x25519 default
    printf 'copied secret' | seal pq copied
    printf 'linked secret' | seal x25519 linked
    printf 'owned secret' | seal pq owned
    openssl passwd -6 -salt agenix secret | seal x25519 password
    # Only age reads an SSH key, so this one is decrypted by age.
    printf 'ssh secret' | age -R ssh.pub -o ssh.age
  '';
  secret = name: extra: { file = "${fixtures}/${name}.age"; } // extra;

  compiled = config.boot.epitaph.compiled.enable or false;
  expectFailures = modules: expected: {
    inherit expected;
    expr = map (a: a.message)
      (lib.filter (a: !a.assertion) (extendModules { inherit modules; }).config.assertions);
  };
  tests = lib.debug.throwTestFailures {
    description = "compiled agenix tests";
    failures = lib.runTests {
      testAddedCode = expectFailures [
        { _file = "extra.nix"; system.activationScripts.agenixInstall.text = lib.mkAfter "echo extra"; }
      ] [ "extra.nix added code to compiled activation snippet 'agenixInstall'. Remove the added code or disable compiled activation." ];
      testDependencyOnly = expectFailures [
        { system.activationScripts.agenixInstall.deps = [ "keysReady" ]; }
        { system.activationScripts.keysReady = ""; }
      ] [ ];
      testLateIdentity = expectFailures [
        { _file = "keys.nix"; system.activationScripts.agenixInstall.deps = [ "makeKey" ]; }
        { system.activationScripts.makeKey = "echo key"; }
      ] [
        ("Compiled activation snippet 'agenixInstall' depends on 'makeKey' (declared in keys.nix), "
          + "which compiled activation can't run before it. Drop the dependency or provide its result before activation.")
      ];
      testMissingFixedIds = expectFailures [
        {
          users.users.agenix-owner.uid = lib.mkForce null;
          users.groups.agenix-test.gid = lib.mkForce null;
        }
      ] [
        "Compiled activation requires a fixed UID for agenix-owner."
        "Compiled activation requires a fixed GID for agenix-test."
      ];
      testUnknownOwner = expectFailures [
        { age.secrets.default = { owner = "nobody-here"; group = "nogroup-here"; }; }
      ] [
        "Compiled activation can't find the owner 'nobody-here' of agenix secret 'default'. Declare the user or give a numeric ID."
        "Compiled activation can't find the group 'nogroup-here' of agenix secret 'default'. Declare the group or give a numeric ID."
      ];
    };
  };
in
{
  imports = [ "${agenix}/modules/age.nix" ];

  system.checks = lib.mkIf compiled (builtins.seq tests [ ]);

  age.identityPaths = [ "${fixtures}/empty" "${fixtures}/x25519" "${fixtures}/pq" "${fixtures}/ssh" ]
    ++ lib.optional compiled "/etc/age/test_key";
  # The disk image has no /etc/age.
  boot = lib.optionalAttrs (options ? boot.epitaph.compiled.agenix) {
    epitaph.compiled.agenix.createIdentities = [ { path = "/etc/age/test_key"; } ];
  };
  environment.systemPackages = lib.mkIf compiled [ pkgs.age ];
  age.secrets = {
    default = secret "default" { };
    copied = secret "copied" {
      path = "/var/lib/agenix-test/copied";
      symlink = false;
    };
    linked = secret "linked" { path = "/var/lib/agenix-test/linked"; };
    owned = secret "owned" {
      owner = "agenix-owner";
      group = "agenix-test";
      mode = "0440";
    };
    password = secret "password" { };
    ssh = secret "ssh" { };
  };
  users.groups.agenix-test.gid = 1100;
  users.users.agenix-owner = {
    isSystemUser = true;
    uid = 1100;
    group = "agenix-test";
  };
  users.users.agenix-login = {
    isSystemUser = true;
    uid = 1101;
    group = "agenix-test";
    hashedPasswordFile = config.age.secrets.password.path;
  };
}
