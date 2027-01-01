# Open a software counter on this process. Exit 0 if allowed, 13 if refused.
import ctypes, platform, struct, sys
nr = {"x86_64": 298, "aarch64": 241}[platform.machine()]
attr = bytearray(112)
struct.pack_into("IIQ", attr, 0, 1, 112, 0)             # software, cpu-clock
struct.pack_into("Q", attr, 40, 1 | 1 << 5 | 1 << 6)    # disabled, no kernel, no hv
buf = (ctypes.c_char * 112).from_buffer(attr)
libc = ctypes.CDLL(None, use_errno=True)
if libc.syscall(nr, buf, 0, -1, -1, 0) < 0:
    sys.exit(13 if ctypes.get_errno() in (1, 13) else 1)
