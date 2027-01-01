# A process outside a user namespace uses descriptors that were made inside. Its owner has
# every right there, so the kernel takes these requests. All are harmless. Exit 0 if the
# kernel takes the request, 13 if it is refused, 77 if it cannot be tried here, 100 if
# something else went wrong.
import ctypes, fcntl, os, socket, struct, sys, time

libc = ctypes.CDLL(None, use_errno=True)
a, b = socket.socketpair()
uid, gid = os.getuid(), os.getgid()
child = os.fork()
if child == 0:
    if libc.unshare(0x10000000 | 0x40000000):
        os._exit(77)
    for f, t in (("setgroups", "deny"), ("uid_map", f"0 {uid} 1"), ("gid_map", f"0 {gid} 1")):
        open("/proc/self/" + f, "w").write(t)
    fds = [socket.socket(16, 3, p).detach() for p in (12, 0, 6, 16)] + [socket.socket().detach()]
    try:
        t = os.open("/dev/net/tun", os.O_RDWR)
        flags = {"tun-vnet": 0x5001, "tun-header": 0x5001, "tun-napi": 0x1011}.get(sys.argv[1], 0x1001)
        fcntl.ioctl(t, 0x400454CA, struct.pack("16sH22x", b"lsmg%d", flags))
        fds.append(t)
    except OSError:
        pass
    socket.send_fds(b, [b"x"], fds)
    time.sleep(5)
    os._exit(0)
b.close()
fds = socket.recv_fds(a, 9, 9)[1]
if len(fds) < 5 or (sys.argv[1].startswith("tun") and len(fds) < 6):
    sys.exit(77)
nf, rt, xf, gn = (socket.socket(fileno=f) for f in fds[:4])

def ask(s, kind, body):
    s.send(struct.pack("IHHII", 16 + len(body), kind, 5, 1, 0) + body)

def ethtool_id():
    s = socket.socket(16, 3, 16)
    b = struct.pack("BBHHH", 3, 1, 0, 12, 2) + b"ethtool\0"
    ask(s, 16, b)
    d = s.recv(8192)[20:]
    while d:
        n, t = struct.unpack("HH", d[:4])
        if t == 1:
            return struct.unpack("H", d[4:6])[0]
        d = d[(n + 3) & ~3:]

def ethtool():
    v = ctypes.create_string_buffer(struct.pack("I", 0x2b), 64)
    fcntl.ioctl(fds[4], 0x8946, struct.pack("16sP8x", b"lo", ctypes.addressof(v)))

try:
    {"netfilter": lambda: ask(nf, 10 << 8 | 16, bytes(4)),
     "tc": lambda: ask(rt, 37, struct.pack("BxHiIII", 0, 0, 0x7ffffff0, 0, 0xffffffff, 0)),
     "ipsec": lambda: ask(xf, 0x1d, bytes(4)),
     "route6": lambda: ask(rt, 25, struct.pack("BBBBBBBBI", 10, 64, 0, 0, 254, 3, 0, 1, 0)),
     "link": lambda: ask(rt, 16, struct.pack("BxHiII", 0, 0, 0, 0, 0) + struct.pack("HHHH8s", 16, 18, 12, 1, b"lsmgnone")),
     "ethtool": ethtool,
     "ethtool-netlink": lambda: ask(gn, ethtool_id(), struct.pack("BBH", 1, 1, 0)),
     "tun-write": lambda: os.write(fds[5], b"\x45" + bytes(19)),
     "tun-napi": lambda: os.write(fds[5], b"\x45" + bytes(19)),
     "tun-header": lambda: fcntl.ioctl(fds[5], 0x400454D8, struct.pack("i", 12)),
     "tun-vnet": lambda: os.write(fds[5], bytes(10) + b"\x45" + bytes(19)),
     "tun-size": lambda: os.write(fds[5], b"\x45" + bytes(int(sys.argv[2]) - 1)),
     "tun-link": lambda: fcntl.ioctl(fds[5], 0x400454CD, 1)}[sys.argv[1]]()
except OSError as e:
    print("errno", e.errno, e.strerror, file=sys.stderr)
    # EIO: the device is not up, which the kernel finds out behind the check
    sys.exit(13 if e.errno in (1, 105) else 0 if e.errno == 5 and sys.argv[1].startswith("tun-") else 100)
finally:
    os.kill(child, 9)
