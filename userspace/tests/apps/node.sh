# Node serves and fetches over HTTP.
. /libexec/apps/setup.sh
node -e '
const http = require("http");
const server = http.createServer((q, r) => r.end("served")).listen(0, "127.0.0.1", async () => {
  const text = await (await fetch(`http://127.0.0.1:${server.address().port}/`)).text();
  console.log(text, process.version, require("os").cpus().length);
  server.close();
  process.exit(text === "served" ? 0 : 1);
});'
