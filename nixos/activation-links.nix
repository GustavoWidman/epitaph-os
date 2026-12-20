# Older releases always manage /usr/bin/env, including its removal when
# usrbinenv is null. Their binsh script writes through /bin, which may
# already be a symlink on rollback. Leave that layout to the script.
environment: {
  env = if environment.createUsrBinEnv or true then environment.usrbinenv else null;
  sh = if environment.createBinSh or false then environment.binsh else null;
}
