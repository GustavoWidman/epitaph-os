# `epitaph-next-kernel`: another kernel under the running programs. The settings
# of its unit are those of an image without NixOS.
{ config, lib, pkgs, ... }:
let
  # The unit of the system's bus names the path of all packages together, and so
  # restarts if this one changes. That is why it has only a link, which is the
  # same in every version of Epitaph. The builder is on one line because
  # `test_restarts.py` puts a comment into each that has several, and this one
  # only ever changes on purpose.
  program = pkgs.runCommandLocal "epitaph-next-kernel" { }
    "mkdir -p $out/bin && ln -s /usr/lib/epitaph/init $out/bin/epitaph-next-kernel";

  lines = lib.splitString "\n" (builtins.readFile ../userspace/init/units/epitaph-next-kernel.service);
  # The settings below the line `[name]`. One that is there more than once is a
  # list.
  section = name:
    let
      add = found: line:
        let
          header = builtins.match "\\[(.*)]" line;
          setting = builtins.match "([A-Za-z]+)=(.*)" line;
        in
        if header != null then found // { inside = lib.head header == name; }
        else if found.inside && setting != null then
          found // { settings = found.settings ++ [{ ${lib.head setting} = lib.last setting; }]; }
        else found;
      found = lib.foldl' add { inside = false; settings = [ ]; } lines;
    in
    lib.zipAttrsWith (_: values: if lib.length values == 1 then lib.head values else values) found.settings;
  command = name: value: if lib.hasPrefix "Exec" name then "${program}/bin/${value}" else value;
in
{
  environment.systemPackages = [ program ];
  systemd.services.epitaph-next-kernel = {
    unitConfig = section "Unit";
    serviceConfig = lib.mapAttrs command (section "Service");
    # It asks the manager with `systemctl`.
    path = [ config.systemd.package ];
    # A switch must not end a change.
    restartIfChanged = false;
  };
}
