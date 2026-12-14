# A python3 asyncio program: an echo server and three clients on a Unix
# socket, a subprocess whose piped output the loop reads, and sleeps that
# take as long as asked.
PATH=/nix/profile/bin:/bin
cat > /tmp/loop.py <<'PROGRAM'
import asyncio, os, time

PATH = "/tmp/echo.sock"

async def echo(reader, writer):
    while line := await reader.readline():
        writer.write(line.upper())
        await writer.drain()
    writer.close()
    await writer.wait_closed()

async def client(n):
    reader, writer = await asyncio.open_unix_connection(PATH)
    replies = []
    for i in range(3):
        writer.write(f"client {n} line {i}\n".encode())
        await writer.drain()
        replies.append(await reader.readline())
    writer.close()
    await writer.wait_closed()
    return replies

async def main():
    if os.path.exists(PATH):
        os.remove(PATH)
    server = await asyncio.start_unix_server(echo, PATH)
    async with server:
        results = await asyncio.gather(*(client(n) for n in range(3)))
    for n, replies in enumerate(results):
        assert replies == [f"CLIENT {n} LINE {i}\n".encode() for i in range(3)], replies

    proc = await asyncio.create_subprocess_exec(
        "seq", "1", "500", stdout=asyncio.subprocess.PIPE)
    out, _ = await proc.communicate()
    assert proc.returncode == 0, proc.returncode
    assert out.split() == [str(i).encode() for i in range(1, 501)], out[:40]

    start = time.monotonic()
    await asyncio.gather(asyncio.sleep(0.2), asyncio.sleep(0.1))
    took = time.monotonic() - start
    assert 0.2 <= took < 1.0, took
    print("ok")

asyncio.run(main())
PROGRAM
out=$(python3 /tmp/loop.py 2>&1)
rm -f /tmp/loop.py /tmp/echo.sock
[ "$out" = ok ] || { echo "the program printed: $out" >&2; exit 1; }
