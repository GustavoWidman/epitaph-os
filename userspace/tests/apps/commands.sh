# Run the profile's own shell and coreutils on data supplied by the native shell.
. /libexec/apps/setup.sh
result=$(printf '%s\n' beta alpha beta | bash -c 'sort -u | tr "\n" " "')
test "$result" = 'alpha beta '
