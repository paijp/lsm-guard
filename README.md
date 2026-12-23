# lsm-guard

**Status: experimental, no long-term use yet.** On 2026-12-24 `make test`
passed in `watch` and in `block` mode on Rocky Linux 10.3
(6.12.0-264.27.1.el10_3) and Debian 13 (6.12.122+deb13-amd64). On Debian the
unprivileged `perf` check was skipped: the system refuses it by itself. The
tests try the operations; no exploit has been run against lsm-guard.

A small BPF LSM program that narrows the kernel surface reachable from
containers and unprivileged users. Each target can be `off`, `watch` (report
only) or `block` (refuse with `EPERM`), on running containers, without
recreating them.

| Target | What | Who is affected |
|---|---|---|
| `perf` | `perf_event_open()` | everyone except root on the host |
| `userns` | creating a user namespace | processes in a container |
| `module` | autoloading a kernel module | processes in a container |

"Container" means a process in a PID namespace of its own.

## Why

- **perf**: CVE-2026-157519 lets any local user test the contents of kernel
  memory, even with `kernel.perf_event_paranoid=2`. On Rocky Linux 10
  (6.12.0-264.27.1.el10_3) setting it to 3 or 4 changes nothing: that level is
  a Debian/Ubuntu patch. Upstream fixes are in 6.12.123, 6.18.69 and 7.3.10.
- **userns**: root in a container has few capabilities, but gets all of them
  back inside a user namespace it creates, and with them much kernel code that
  rarely sees hostile input.
- **module**: the same step makes the host load modules it never needed.

## Use (as root on the host)

```
make install              # build and start; every target on watch
make test                 # try each target harmlessly
make summary              # after a day or two: who used what, how often
make set PERF=block       # then decide, one target at a time
make set PERF=watch       # and back
make uninstall
```

Needs `bpf` in `/sys/kernel/security/lsm` and `/sys/kernel/btf/vmlinux`
(Rocky Linux 10 and Debian 13 have both).

`make install` installs clang and bpftool in order to build. To keep them off
a host, build elsewhere and copy the directory with the `lsm-guard` binary in
it; `make install` then skips the build. The binary tested on Debian 13 was
built on Rocky Linux 10.

## Limits

- It protects only while the service runs. If it stops, everything is allowed
  again; `make set MAILTO=...` sends a mail when it cannot start.
- It is not a fix. Bugs that need none of the three targets are not affected,
  and neither are modules that are already loaded or built in.
- A module that the kernel loads from a worker thread on behalf of a container
  is not attributed to the container.
- A container that shares the host's PID namespace counts as the host.
- `host=` and `comm=` in the log are chosen by the caller. Do not trust them.
- At most 50 hits a second are logged; the rest are counted.

Developed with the help of an AI assistant (Claude). Use it at your own risk.

## License

GPL-2.0
