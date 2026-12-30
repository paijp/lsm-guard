# Exit 0 if the kernel takes the message, 1 if it is refused. Nothing is changed: the
# interface in the request does not exist.
import socket, struct, sys

def msg(kind):              # nlmsghdr + tcmsg / ifinfomsg
    body = struct.pack("BxHiIII", 0, 0, 0x7ffffff0, 0, 0xffffffff, 0)
    return struct.pack("IHHII", 16 + len(body), kind, 1, 1, 0) + body

RTM_GETLINK, RTM_DELQDISC = 18, 37
what = sys.argv[1]
try:
    s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 12 if what == "netfilter" else 0)
    if what == "tc":
        s.send(msg(RTM_DELQDISC))
    elif what == "tc-second":               # hidden behind a harmless one
        s.send(msg(RTM_GETLINK) + msg(RTM_DELQDISC))
    elif what == "tc-many":                 # more than lsm-guard looks at
        s.send(msg(RTM_GETLINK) * 200)
    elif what == "route":
        s.send(msg(RTM_GETLINK))
except PermissionError:
    sys.exit(1)
