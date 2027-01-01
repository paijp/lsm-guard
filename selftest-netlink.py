# Exit 0 if the kernel takes the message, 13 if it is refused. Nothing is changed: the
# interface in the request does not exist.
import ctypes, socket, struct, sys

def msg(kind):              # nlmsghdr + tcmsg / ifinfomsg
    body = struct.pack("BxHiIII", 0, 0, 0x7ffffff0, 0, 0xffffffff, 0)
    return struct.pack("IHHII", 16 + len(body), kind, 1, 1, 0) + body

def effective(on):          # drop or take back the effective capabilities, keep the permitted ones
    c, h = ctypes.CDLL(None), (ctypes.c_uint32 * 2)(0x20080522, 0)
    d = (ctypes.c_uint32 * 6)()
    assert c.capget(h, d) == 0
    for i in (0, 3):
        d[i] = d[i + 1] if on else 0
    assert c.capset(h, d) == 0

RTM_GETLINK, RTM_DELQDISC = 18, 37
NFT_GETGEN = struct.pack("IHHIIBBH", 20, 10 << 8 | 16, 1, 1, 0, 0, 0, 0)     # only a question
what = sys.argv[1]
try:
    s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 12 if what.startswith("netfilter") else 0) if what != "netfilter-late" else None
    if what == "netfilter":
        s.send(NFT_GETGEN)
    elif what == "netfilter-late":          # opened without rights, used with them
        effective(False)
        s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 12)
        effective(True)
        s.sendto(NFT_GETGEN, (0, 0))
    elif what == "tc":
        s.send(msg(RTM_DELQDISC))
    elif what == "tc-second":               # hidden behind a harmless one
        s.send(msg(RTM_GETLINK) + msg(RTM_DELQDISC))
    elif what == "tc-many":                 # more than lsm-guard looks at
        s.send(msg(RTM_GETLINK) * 200)
    elif what == "route":
        s.send(msg(RTM_GETLINK))
except PermissionError:
    sys.exit(13)
