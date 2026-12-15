# Timers, message queues, System V IPC and scheduling through glibc, whose
# wrappers prepare the arguments of some of these calls themselves.
PATH=/nix/profile/bin:/bin
python3 - <<'PYTHON'
import ctypes, os, threading

libc = ctypes.CDLL(None, use_errno=True)


def must(result, what):
    if result == -1:
        raise SystemExit(f"{what}: {os.strerror(ctypes.get_errno())}")
    return result


class Timespec(ctypes.Structure):
    _fields_ = [("seconds", ctypes.c_long), ("nanos", ctypes.c_long)]


class Itimerspec(ctypes.Structure):
    _fields_ = [("interval", Timespec), ("value", Timespec)]


CALLBACK = ctypes.CFUNCTYPE(None, ctypes.c_void_p)


class Sigevent(ctypes.Structure):
    _fields_ = [
        ("value", ctypes.c_void_p),
        ("signo", ctypes.c_int),
        ("notify", ctypes.c_int),
        ("function", CALLBACK),
        ("attributes", ctypes.c_void_p),
        ("pad", ctypes.c_byte * 32),
    ]


# A timer that starts a thread: glibc has one thread of its own wait for the
# signals and starts others from there.
SIGEV_THREAD = 2
CLOCK_MONOTONIC = 1
rang = threading.Event()
got = []


@CALLBACK
def ring(value):
    got.append(value)
    rang.set()


event = Sigevent(value=42, notify=SIGEV_THREAD, function=ring)
timer = ctypes.c_void_p()
must(libc.timer_create(CLOCK_MONOTONIC, ctypes.byref(event), ctypes.byref(timer)), "timer_create")
once = Itimerspec(value=Timespec(0, 1_000_000))
must(libc.timer_settime(timer, 0, ctypes.byref(once), None), "timer_settime")
if not rang.wait(5) or got != [42]:
    raise SystemExit(f"the timer gave {got}")
must(libc.timer_delete(timer), "timer_delete")


# A message queue of 4 messages of 64 bytes, in a struct mq_attr.
room = (ctypes.c_long * 8)(0, 4, 64, 0)
queue = must(libc.mq_open(b"/glibc", os.O_CREAT | os.O_RDWR, 0o600, ctypes.byref(room)), "mq_open")
for text, priority in ((b"low", 1), (b"high", 9)):
    must(libc.mq_send(queue, text, len(text), priority), "mq_send")
buffer = ctypes.create_string_buffer(64)
priority = ctypes.c_uint()
for want in ((b"high", 9), (b"low", 1)):
    length = must(libc.mq_receive(queue, buffer, 64, ctypes.byref(priority)), "mq_receive")
    if (buffer.raw[:length], priority.value) != want:
        raise SystemExit(f"mq_receive gave {buffer.raw[:length]} of {priority.value}")
must(libc.mq_close(queue), "mq_close")
must(libc.mq_unlink(b"/glibc"), "mq_unlink")

# Shared memory and semaphores of System V, as PostgreSQL has them.
IPC_PRIVATE, IPC_CREAT, IPC_RMID = 0, 0o1000, 0
SETVAL, GETVAL, SEM_UNDO = 16, 12, 0x1000
segment = must(libc.shmget(IPC_PRIVATE, 8192, IPC_CREAT | 0o600), "shmget")
libc.shmat.restype = ctypes.c_void_p
address = libc.shmat(segment, None, 0)
if address == ctypes.c_void_p(-1).value:
    raise SystemExit("shmat failed")
semaphores = must(libc.semget(IPC_PRIVATE, 2, IPC_CREAT | 0o600), "semget")
must(libc.semctl(semaphores, 1, SETVAL, 3), "semctl")
child = os.fork()
if child == 0:
    operation = (ctypes.c_short * 3)(1, -2, SEM_UNDO)
    taken = libc.semop(semaphores, operation, 1)
    ctypes.memmove(address, b"written", 7)
    os._exit(0 if taken == 0 and libc.semctl(semaphores, 1, GETVAL) == 1 else 1)
if os.waitpid(child, 0)[1] != 0:
    raise SystemExit("the child could not take the semaphore")
if ctypes.string_at(address, 7) != b"written" or libc.semctl(semaphores, 1, GETVAL) != 3:
    raise SystemExit("what the child left is wrong")
must(libc.shmdt(ctypes.c_void_p(address)), "shmdt")
must(libc.shmctl(segment, IPC_RMID, None), "shmctl")
must(libc.semctl(semaphores, 0, IPC_RMID), "semctl")

# Policies.
os.sched_setscheduler(0, os.SCHED_RR, os.sched_param(10))
if (os.sched_getscheduler(0), os.sched_getparam(0).sched_priority) != (os.SCHED_RR, 10):
    raise SystemExit("the policy is not what was set")
if os.sched_rr_get_interval(0) != 0.1:
    raise SystemExit(f"a turn is {os.sched_rr_get_interval(0)} s")
os.sched_setscheduler(0, os.SCHED_BATCH, os.sched_param(0))
if os.sched_getscheduler(0) != os.SCHED_BATCH:
    raise SystemExit("the policy is not SCHED_BATCH")
PYTHON
