# tcpdump, which gets packets through the ring that libpcap has a packet socket
# make: what goes over lo in datagrams of many sizes comes out of a capture as
# it was sent, in blocks of packets as well as one by one, and with a filter.
. /libexec/apps/setup.sh
cd $(mktemp -d)
cat > send.py << EOF
import random, socket
random.seed(7)
out = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
into = [socket.socket(socket.AF_INET, socket.SOCK_DGRAM) for _ in range(2)]
for port, end in zip((4000, 4001), into):
    end.bind(("127.0.0.1", port))
with open("sent", "wb") as sent:
    for number in range(500):
        size = 40000 if number % 100 == 50 else random.randrange(4, 1400)
        data = number.to_bytes(4, "big") + random.randbytes(size - 4)
        for port, end in zip((4000, 4001), into):
            out.sendto(data, ("127.0.0.1", port))
            end.recv(65536)
        sent.write(data)
EOF
cat > read.py << EOF
import struct, sys
file = open(sys.argv[1], "rb")
magic, _, _, _, _, _, link = struct.unpack("=IHHiIII", file.read(24))
assert (magic, link) == (0xA1B2C3D4, 1), (hex(magic), link)
last, count = 0, 0
with open(sys.argv[1] + ".data", "wb") as data:
    while header := file.read(16):
        secs, micros, kept, whole = struct.unpack("=IIII", header)
        assert kept == whole, (kept, whole)
        assert last <= secs * 1000000 + micros, "a packet from before the last"
        last = secs * 1000000 + micros
        packet = file.read(kept)
        assert packet[36:38] == (4000).to_bytes(2, "big"), packet[:42]
        data.write(packet[42:])
        count += 1
assert count == 500, count
EOF
for mode in "" --immediate-mode; do
    tcpdump -i lo -n $mode -c 500 -w packets udp dst port 4000 2> log &
    until_ grep -q "listening on lo" log
    python3 send.py
    wait $! || fail "tcpdump $mode: $(cat log)"
    grep -q "^0 packets dropped by kernel" log || fail "tcpdump $mode: $(cat log)"
    python3 read.py packets || fail "what tcpdump $mode wrote"
    cmp packets.data sent || fail "tcpdump $mode wrote other data"
done
tcpdump -n -r packets -c 1 2> /dev/null | grep -q "127.0.0.1.4000: UDP, length" ||
    fail "a line for a packet"
