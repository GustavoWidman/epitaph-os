# glibc's getrandom, through which python3 reads random bytes, takes them
# from the vDSO: it goes on working where a seccomp filter refuses the system
# call to a thread that has its key, two threads never get the same bytes, and
# neither do a process and its child.
PATH=/nix/profile/bin:/bin
exec python3 - <<'PROGRAM'
import ctypes, os, struct, sys, threading

PR_SET_NO_NEW_PRIVS, PR_SET_SECCOMP, FILTER = 38, 22, 2
GETRANDOM = {"x86_64": 318, "aarch64": 278}[os.uname().machine]
LOAD, EQUAL, RETURN = 0x20, 0x15, 0x06
ERRNO, ALLOW, EINVAL = 0x50000, 0x7FFF0000, 22

libc = ctypes.CDLL(None, use_errno=True)


def refuse_getrandom():
    ops = [
        (LOAD, 0, 0, 0),
        (EQUAL, 0, 1, GETRANDOM),
        (RETURN, 0, 0, ERRNO | EINVAL),
        (RETURN, 0, 0, ALLOW),
    ]
    code = ctypes.create_string_buffer(b"".join(struct.pack("HBBI", *op) for op in ops))
    program = struct.pack("HxxxxxxQ", len(ops), ctypes.addressof(code))
    assert libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0
    assert libc.prctl(PR_SET_SECCOMP, FILTER, program, 0, 0) == 0
    assert libc.syscall(GETRANDOM, None, 0, 0) == -1
    assert ctypes.get_errno() == EINVAL


def draw(out):
    try:
        out.extend(os.urandom(16) for _ in range(1000))
        out.append(os.urandom(100_000))
    except OSError:
        out.clear()


def attempt():
    """Whether two threads get bytes without the call."""
    refused = threading.Barrier(2)
    drawn = [[], []]

    def other():
        os.urandom(16)
        refused.wait()
        refused.wait()
        draw(drawn[1])

    thread = threading.Thread(target=other)
    thread.start()
    os.urandom(16)
    refused.wait()
    # A filter is its thread's own; the others take it from the caller with
    # SECCOMP_FILTER_FLAG_TSYNC alone, so only this thread is refused.
    refuse_getrandom()
    refused.wait()
    draw(drawn[0])
    thread.join()
    every = drawn[0] + drawn[1]
    return len(drawn[0]) == 1001 and len(set(every)) == len(every)


def in_child(work):
    child = os.fork()
    if child == 0:
        os._exit(0 if work() else 1)
    return os.waitpid(child, 0)[1] == 0


# The kernel may take a new key in the middle, which needs the call, but not
# time after time.
if not any(in_child(attempt) for _ in range(10)):
    sys.exit("os.urandom makes the system call")

# A child does not go on from where its parent's bytes do.
os.urandom(16)
read_end, write_end = os.pipe()
child = os.fork()
bytes_of = [os.urandom(16) for _ in range(100)]
if child == 0:
    os.write(write_end, b"".join(bytes_of))
    os._exit(0)
os.waitpid(child, 0)
theirs = os.read(read_end, 1600)
theirs = {theirs[at : at + 16] for at in range(0, 1600, 16)}
if len(theirs) != 100 or theirs & set(bytes_of):
    sys.exit("a child has bytes of its parent")
PROGRAM
