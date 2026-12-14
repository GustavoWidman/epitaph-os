out=$(sh -c 'trap "echo got-usr1" USR1; kill -USR1 $$; echo after-kill')
[ "$out" = "got-usr1
after-kill" ] || { echo "trap USR1; kill -USR1 \$\$ gave:" $out >&2; exit 1; }
