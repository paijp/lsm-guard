# Ask for a protocol that does not exist, on a connection to this process itself. Exit 1
# if that is refused, 0 if the kernel looks for it (and does not find it).
import socket, sys
a = socket.socket()
a.bind(("127.0.0.1", 0))
a.listen(1)
c = socket.create_connection(a.getsockname())
try:
    c.setsockopt(6, 31, b"lsm-guard-test")
except PermissionError:
    sys.exit(1)
except OSError:
    pass
