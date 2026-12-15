# git keeps a history.
. /libexec/apps/setup.sh
cd $(mktemp -d)
git init -q .
git config user.name user; git config user.email user@example.org
for i in 1 2 3; do echo $i > file$i; git add .; git commit -qm "commit $i"; done
[ "$(git log --oneline | wc -l)" = 3 ] || fail "$(git log)"
git gc -q
git fsck --strict
git clone -q . copy
for i in 1 2 3; do cmp file$i copy/file$i; done
