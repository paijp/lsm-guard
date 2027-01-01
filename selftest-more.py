# Try one operation. Exit 0 if the kernel takes it, 13 if it is refused, 77 if this
# machine cannot try it, 100 if something else went wrong. Nothing outside this process is
# changed.
import ctypes, fcntl, os, socket, struct, subprocess, sys, tempfile, time

libc = ctypes.CDLL(None, use_errno=True)
NEWUSER = 0x10000000

def option(level, opt, kind=socket.SOCK_STREAM, val=b"\1\0\0\0", family=socket.AF_INET, proto=0):
    socket.socket(family, kind, proto).setsockopt(level, opt, val)

def reuseport_filter():
    code = ctypes.create_string_buffer(struct.pack("HBBI", 6, 0, 0, 0))      # return 0
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(1, 51, struct.pack("HxxxxxxP", 1, ctypes.addressof(code)))

def netlink(proto, kind, body, flags=1):
    s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, proto)
    s.send(struct.pack("IHHII", 16 + len(body), kind, flags, 1, 0) + body)
    return s

def genl_id(name):
    b = struct.pack("BBHHH", 3, 1, 0, 4 + len(name) + 1, 2) + name + b"\0"
    d = netlink(16, 16, b + b"\0" * (-len(b) % 4)).recv(8192)[20:]
    while d:
        n, t = struct.unpack("HH", d[:4])
        if t == 1:
            return struct.unpack("H", d[4:6])[0]
        d = d[(n + 3) & ~3:]

def mptcp_endpoint():
    # the path manager opens a listener for an address with a port
    p = subprocess.run("ip link set lo up; ip mptcp endpoint add 127.0.0.1 port 18299 signal",
                       shell=True, capture_output=True, text=True)
    if "-92" in p.stderr or "Protocol not available" in p.stderr:
        raise OSError(92, "refused")
    if p.returncode:
        print(p.stderr)
        sys.exit(77)

def ethtool():
    ask = ctypes.create_string_buffer(struct.pack("I", 0x2b), 256)           # is GRO on?
    fcntl.ioctl(socket.socket(), 0x8946, struct.pack("16sP8x", b"lo", ctypes.addressof(ask)))

def tun(flags, request=None, value=0):
    try:
        f = os.open("/dev/net/tun", os.O_RDWR)
    except OSError:
        sys.exit(77)
    fcntl.ioctl(f, 0x400454CA, struct.pack("16sH22x", b"lsmg%d", 0x1001 | flags))
    if request:
        fcntl.ioctl(f, request, value)
    else:
        os.write(f, b"\x45" + bytes(19))

def rewrite(path):
    old = open(path).read()
    open(path, "w").write(old)

def ulp():
    a = socket.create_server(("127.0.0.1", 0))
    socket.create_connection(a.getsockname()).setsockopt(6, 31, b"lsm-guard-test")   # does not exist

def check(r):
    if r:
        raise OSError(ctypes.get_errno(), "")

def nobody():
    os.setgroups([])
    os.setgid(65534)
    os.setuid(65534)

def enter(jail):            # nobody enters a user namespace of its own, perhaps from a chroot
    p = os.fork()
    if p == 0:
        nobody()
        check(libc.unshare(NEWUSER))
        os.execvp("sleep", ["sleep", "5"])
    time.sleep(0.5)
    fd = os.open("/proc/%d/ns/user" % p, os.O_RDONLY)
    if jail:
        d = tempfile.mkdtemp()
        os.chroot(d)
        os.chdir("/")
    nobody()
    check(libc.setns(fd, NEWUSER))

def route_message(body):    # and its answer
    a = struct.unpack("i", netlink(0, 16, body, 5).recv(8192)[16:20])[0]
    if a:
        raise OSError(-a, os.strerror(-a))

LINK = struct.pack("BxHiII", 0, 0, 0, 0, 0)
NO_KIND = struct.pack("HHHH8s", 16, 18, 12, 1, b"lsmgnone")     # IFLA_LINKINFO, a kind that nobody has
R = struct.pack("BBBBBBBBI", 10, 64, 0, 0, 254, 3, 0, 1, 0)   # a route without a target
what = {
    "userns": lambda: check(libc.unshare(NEWUSER)),
    "ulp": ulp,
    # written back as it was
    "sysctl-frag": lambda: rewrite("/proc/sys/net/ipv4/ipfrag_high_thresh"),
    "sysctl-ehash": lambda: rewrite("/proc/sys/net/ipv4/tcp_child_ehash_entries"),
    "link": lambda: route_message(LINK + NO_KIND),
    "link-ioctl": lambda: fcntl.ioctl(socket.socket(), 0x89a2, struct.pack("16si20x", b"lsmgnone", 0)),
    "link-up": lambda: route_message(struct.pack("BxHiII", 0, 0, 1, 1, 1)),
    "sysctl-lwtunnel": lambda: open("/proc/sys/net/netfilter/nf_hooks_lwtunnel", "r+").close(),
    "sysctl-ipv6": lambda: rewrite("/proc/sys/net/ipv6/conf/lo/disable_ipv6"),
    "sysctl-other": lambda: rewrite("/proc/sys/net/ipv4/ping_group_range"),
    "raw4": lambda: socket.socket(socket.AF_INET, socket.SOCK_RAW, 1),
    "xdp": lambda: socket.socket(44, socket.SOCK_RAW, 0),
    "packet": lambda: socket.socket(17, socket.SOCK_RAW, 0),
    "zerocopy-receive": lambda: socket.socket().getsockopt(6, 35, 64),
    "zerocopy": lambda: option(1, 60),
    "cnx-advice": lambda: option(1, 53),
    "reuseport-udp": lambda: option(1, 15, socket.SOCK_DGRAM),
    "reuseport-tcp": lambda: option(1, 15),
    "reuseport-filter": reuseport_filter,
    "multicast": lambda: option(0, 200, socket.SOCK_RAW, proto=2),
    "multicast6": lambda: option(41, 200, socket.SOCK_RAW, family=socket.AF_INET6, proto=58),
    "mptcp": lambda: socket.socket(socket.AF_INET, socket.SOCK_STREAM, 262),
    "mptcp-endpoint": mptcp_endpoint,
    "ipsec": lambda: netlink(6, 0x1d, b"\0" * 4),              # how many states are there?
    "ipv6": lambda: socket.socket(socket.AF_INET6, socket.SOCK_DGRAM),
    "raw6": lambda: socket.socket(socket.AF_INET6, socket.SOCK_RAW, 58),
    "route6": lambda: netlink(0, 25, R),
    "route6-ioctl": lambda: fcntl.ioctl(socket.socket(socket.AF_INET6, socket.SOCK_DGRAM), 0x890C,
                                        b"\1" + bytes(51) + struct.pack("HHIQIi", 64, 0, 0, 0, 0, 0)),
    "anycast": lambda: option(41, 27, socket.SOCK_DGRAM, b"\1" + bytes(19), socket.AF_INET6),
    "route4": lambda: netlink(0, 25, b"\2" + R[1:]),
    "ethtool": ethtool,
    "ethtool-netlink": lambda: netlink(16, genl_id(b"ethtool"), struct.pack("BBH", 1, 1, 0)),
    "tun": lambda: tun(0),
    "tun-napi": lambda: tun(0x10),
    "tun-link": lambda: tun(0, 0x400454CD, 1),                 # the type of Ethernet
    "tun-header": lambda: tun(0x4000, 0x400454D8, struct.pack("i", 12)),
    "enter": lambda: enter(False),
    "enter-chroot": lambda: enter(True),
}[sys.argv[1]]
if sys.argv[1].startswith("mptcp"):
    try:
        open("/proc/sys/net/mptcp/enabled", "w").write("1")      # only in a network namespace of its own
    except OSError:
        pass
try:
    what()
except OSError as e:
    print("errno", e.errno, e.strerror, file=sys.stderr)
    if e.errno in (1, 92, 97):
        sys.exit(13)
    # these requests are not complete: the error that comes from behind the check
    behind = {"zerocopy-receive": 22, "reuseport-filter": 22, "ulp": 2, "route6-ioctl": 3,
              "anycast": 99, "link": 19, "link-ioctl": 19, "tun": 5, "tun-napi": 5}
    sys.exit(0 if behind.get(sys.argv[1]) == e.errno else 100)
