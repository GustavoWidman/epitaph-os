# python3's http.server answering GETs over loopback TCP, a new connection
# for each, timed like `nix::bench` and printed as its line
# `bench python_http_get <requests per second> req/s`.
PATH=/nix/profile/bin:/bin
set -eu
console=/dev/console
[ -w "$console" ] || console=/dev/stderr
cat > /tmp/http_bench.py <<'PROGRAM'
import http.client, subprocess, sys, time

SERVER = """
import http.server

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"ok"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass

server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
print(server.server_address[1], flush=True)
server.serve_forever()
"""

server = subprocess.Popen([sys.executable, "-c", SERVER], stdout=subprocess.PIPE)
port = int(server.stdout.readline())
requests = 300
start = time.monotonic()
for _ in range(requests):
    connection = http.client.HTTPConnection("127.0.0.1", port)
    connection.request("GET", "/")
    response = connection.getresponse()
    assert response.status == 200 and response.read() == b"ok", response.status
    connection.close()
took = time.monotonic() - start
server.kill()
server.wait()
print(f"{requests / took:.0f}")
PROGRAM
rate=$(python3 /tmp/http_bench.py)
echo "bench python_http_get $rate req/s" > "$console"
rm /tmp/http_bench.py
