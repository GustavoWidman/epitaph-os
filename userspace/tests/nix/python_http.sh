# python3's http.server serving a directory from a thread on a dual-stack
# socket, as `python3 -m http.server` does, fetched with urllib over
# 127.0.0.1, ::1 and localhost, and getaddrinfo resolving localhost from
# /etc/hosts for either family.
PATH=/nix/profile/bin:/bin
cat > /tmp/fetch_page.py <<'PROGRAM'
import functools, http.server, os, socket, threading, urllib.request

root = "/tmp/http-root"
os.makedirs(root, exist_ok=True)
body = b"served over loopback\n" * 200
with open(os.path.join(root, "page.txt"), "wb") as page:
    page.write(body)

class Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass

class DualStack(http.server.ThreadingHTTPServer):
    address_family = socket.AF_INET6

    def server_bind(self):
        self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        super().server_bind()

def resolve(family):
    infos = socket.getaddrinfo("localhost", 80, family, socket.SOCK_STREAM)
    return {info[4][0] for info in infos}

# glibc stops at the first line of /etc/hosts that names localhost unless
# asked for one family.
addresses = resolve(socket.AF_UNSPEC)
assert addresses and addresses <= {"127.0.0.1", "::1"}, addresses
assert resolve(socket.AF_INET) == {"127.0.0.1"}, resolve(socket.AF_INET)
assert resolve(socket.AF_INET6) == {"::1"}, resolve(socket.AF_INET6)

server = DualStack(("::", 0), functools.partial(Quiet, directory=root))
port = server.server_address[1]
threading.Thread(target=server.serve_forever, daemon=True).start()
for host in ("127.0.0.1", "[::1]", "localhost"):
    url = f"http://{host}:{port}/page.txt"
    with urllib.request.urlopen(url, timeout=5) as response:
        status, got = response.status, response.read()
    assert status == 200, (url, status)
    assert got == body, (url, len(got), got[:40])
server.shutdown()
server.server_close()
print("ok")
PROGRAM
out=$(python3 /tmp/fetch_page.py 2>&1)
rm -rf /tmp/fetch_page.py /tmp/http-root
[ "$out" = ok ] || { echo "the program printed: $out" >&2; exit 1; }
