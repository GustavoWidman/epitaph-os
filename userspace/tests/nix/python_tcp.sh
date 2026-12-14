# A python3 asyncio TCP echo server and three clients over 127.0.0.1, then
# over ::1.
PATH=/nix/profile/bin:/bin
cat > /tmp/tcp.py <<'PROGRAM'
import asyncio

async def echo(reader, writer):
    while line := await reader.readline():
        writer.write(line.upper())
        await writer.drain()
    writer.close()
    await writer.wait_closed()

async def client(host, port, n):
    reader, writer = await asyncio.open_connection(host, port)
    replies = []
    for i in range(3):
        writer.write(f"client {n} line {i}\n".encode())
        await writer.drain()
        replies.append(await reader.readline())
    writer.close()
    await writer.wait_closed()
    return replies

async def serve(host):
    server = await asyncio.start_server(echo, host, 0)
    port = server.sockets[0].getsockname()[1]
    async with server:
        results = await asyncio.gather(*(client(host, port, n) for n in range(3)))
    for n, replies in enumerate(results):
        expected = [f"CLIENT {n} LINE {i}\n".encode() for i in range(3)]
        assert replies == expected, (host, n, replies)

async def main():
    for host in ("127.0.0.1", "::1"):
        await serve(host)
    print("ok")

asyncio.run(main())
PROGRAM
out=$(python3 /tmp/tcp.py 2>&1)
rm -f /tmp/tcp.py
[ "$out" = ok ] || { echo "the program printed: $out" >&2; exit 1; }
