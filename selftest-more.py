# Try one operation; exit 0 if the kernel takes it, 1 if it is refused.
import ctypes, os, socket, struct, sys

def option(level, opt, kind=socket.SOCK_STREAM, val=b"\1\0\0\0", family=socket.AF_INET, proto=0):
    socket.socket(family, kind, proto).setsockopt(level, opt, val)

def netlink(proto, kind, body):
    s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, proto)
    s.send(struct.pack("IHHII", 16 + len(body), kind, 1, 1, 0) + body)
    return s

def genl_id(name):
    b = struct.pack("BBHHH", 3, 1, 0, 4 + len(name) + 1, 2) + name + b"\0"
    d = netlink(16, 16, b + b"\0" * (-len(b) % 4)).recv(8192)[20:]
    while d:
        n, t = struct.unpack("HH", d[:4])
        if t == 1:
            return struct.unpack("H", d[4:6])[0]
        d = d[(n + 3) & ~3:]

def ethtool():
    import fcntl
    fcntl.ioctl(socket.socket(), 0x8946, struct.pack("16sP8x", b"lo", ctypes.addressof(ctypes.create_string_buffer(256))))

R = struct.pack("BBBBBBBBI", 10, 64, 0, 0, 254, 3, 0, 1, 0)   # a route without a target
what = {
    "zerocopy": lambda: option(1, 60),
    "advice": lambda: option(1, 53),
    "reuseport-udp": lambda: option(1, 15, socket.SOCK_DGRAM),
    "reuseport-tcp": lambda: option(1, 15),
    "multicast": lambda: option(0, 200, socket.SOCK_RAW, proto=2),
    "multicast6": lambda: option(41, 200, socket.SOCK_RAW, family=socket.AF_INET6, proto=58),
    "mptcp": lambda: socket.socket(socket.AF_INET, socket.SOCK_STREAM, 262),
    "ipsec": lambda: netlink(6, 0x1d, b"\0" * 4),              # how many states are there?
    "ipv6": lambda: socket.socket(socket.AF_INET6, socket.SOCK_DGRAM),
    "route6": lambda: netlink(0, 25, R),
    "route4": lambda: netlink(0, 25, b"\2" + R[1:]),
    "ethtool": ethtool,
    "ethtool-netlink": lambda: netlink(16, genl_id(b"ethtool"), struct.pack("BBH", 1, 1, 0)),
}[sys.argv[1]]
try:
    what()
except OSError as e:
    # any other error comes from behind the check
    sys.exit(e.errno in (1, 92, 97))
