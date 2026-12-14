# python3's default selector, which is epoll on Linux, over a socket pair.
PATH=/nix/profile/bin:/bin
out=$(python3 -c '
import selectors, socket
sel = selectors.DefaultSelector()
a, b = socket.socketpair()
sel.register(b, selectors.EVENT_READ, "b")
assert sel.select(timeout=0) == []
a.sendall(b"ping")
ready = sel.select(timeout=1)
assert [(key.data, events) for key, events in ready] == [("b", selectors.EVENT_READ)], ready
assert b.recv(4) == b"ping"
print(type(sel).__name__)
' 2>&1)
[ "$out" = EpollSelector ] || { echo "python printed: $out" >&2; exit 1; }
