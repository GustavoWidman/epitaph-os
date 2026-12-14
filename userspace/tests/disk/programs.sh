# bash and python3 run from the ext4 /nix/store: a bash script, and a
# python3 program that imports modules with C extensions and hashes a
# fixture.
PATH=/nix/profile/bin:/bin
cat > /tmp/script.sh <<'SCRIPT'
declare -A seen=([ext4]=read-only)
words=(alpha beta gamma)
echo "${seen[ext4]} ${#words[@]} $((6 * 7))"
SCRIPT
got=$(bash /tmp/script.sh) || exit 1
[ "$got" = "read-only 3 42" ] || { echo "bash printed $got" >&2; exit 1; }

python3 - <<'PROGRAM'
import decimal, hashlib, json, sqlite3, ssl, unittest
want = dict(line.split()[::-1] for line in open("/etc/fixtures/md5"))
with open("/fixtures/files/block", "rb") as file:
    got = hashlib.md5(file.read()).hexdigest()
assert got == want["/fixtures/files/block"], got
db = sqlite3.connect(":memory:")
db.execute("create table t (n integer)")
db.executemany("insert into t values (?)", [(n,) for n in range(10)])
assert db.execute("select sum(n) from t").fetchone() == (45,)
assert json.loads(json.dumps({"d": str(decimal.Decimal("1.10") * 3)})) == {"d": "3.30"}
assert ssl.OPENSSL_VERSION
PROGRAM
