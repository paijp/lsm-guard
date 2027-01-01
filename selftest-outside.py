# A process outside a user namespace uses descriptors that were made inside. Its owner has
# every right there, so the kernel takes these requests. All are harmless. Exit 0 if the
# kernel takes the request, 1 if it is refused, 77 if it cannot be tried here.
import ctypes, os, socket, struct, sys, time

libc = ctypes.CDLL(None, use_errno=True)
a, b = socket.socketpair()
uid, gid = os.getuid(), os.getgid()
child = os.fork()
if child == 0:
    if libc.unshare(0x10000000 | 0x40000000):
        os._exit(77)
    for f, t in (("setgroups", "deny"), ("uid_map", f"0 {uid} 1"), ("gid_map", f"0 {gid} 1")):
        open("/proc/self/" + f, "w").write(t)
    fds = [socket.socket(16, 3, p).detach() for p in (12, 0)]
    socket.send_fds(b, [b"x"], fds)
    time.sleep(5)
    os._exit(0)
b.close()
fds = socket.recv_fds(a, 9, 9)[1]
if len(fds) < 2:
    sys.exit(77)
nf, rt = (socket.socket(fileno=f) for f in fds)

def ask(s, kind, body):
    s.send(struct.pack("IHHII", 16 + len(body), kind, 5, 1, 0) + body)

try:
    {"netfilter": lambda: ask(nf, 10 << 8 | 16, bytes(4)),
     "tc": lambda: ask(rt, 37, struct.pack("BxHiIII", 0, 0, 0x7ffffff0, 0, 0xffffffff, 0))}[sys.argv[1]]()
except OSError as e:
    sys.exit(e.errno == 1)
finally:
    os.kill(child, 9)
