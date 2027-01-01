# Pin one page 256 times with a single small direct read, which ends by itself. That is far
# from any harm, but more than a PINMAX below 256 allows. Exit 0 if it is done, 13 if the
# program doing it was killed, 77 if it cannot be tried here.
import mmap, os, sys, tempfile

child = os.fork()
if child == 0:
    try:
        f = tempfile.NamedTemporaryFile(dir="/var/tmp")
        f.write(bytes(4096 * 256))
        f.flush()
        os.fsync(f.fileno())
        fd = os.open(f.name, os.O_RDONLY | os.O_DIRECT)
        page = mmap.mmap(-1, 4096)
        # with "apart" each time another page, as databases do it
        buf = [mmap.mmap(-1, 4096) for _ in range(256)] if sys.argv[1] == "apart" else [page] * 256
        os._exit(0 if os.preadv(fd, buf, 0) == 4096 * 256 else 77)
    except OSError:
        os._exit(77)
status = os.waitpid(child, 0)[1]
sys.exit(13 if os.WIFSIGNALED(status) and os.WTERMSIG(status) == 9 else os.waitstatus_to_exitcode(status))
