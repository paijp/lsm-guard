# Open points before this goes to main

`dev` holds prototypes. They were tried on one test server (Rocky Linux 10.3) for a few
hours, and nobody but the author has reviewed them.

## Must be settled

1. **Does it work without changing any configuration**, such as `nginx.conf`? IPv6 in
   particular.
   - Meant to: `IPV6` only looks at processes in a user namespace of their own, so an
     nginx with `listen [::]:443`, on the host or in a container of rootful podman,
     should not notice it. **This has not been tried.**
   - To try, with every target on `block`: nginx and httpd with `listen [::]`, on the host,
     in a rootful and in a rootless container (there IPv6 sockets are refused, so nginx
     is expected to fail); PHP, MariaDB, postfix and named with their default settings.
   - Found so far: `named` did not start, because it shares UDP ports
     (`SO_REUSEPORT`). Services on the host with `CAP_NET_BIND_SERVICE` are exempt now.
     A name server or a QUIC server in a container is still refused.
2. **The names of the modes. What a name means must not change with an update.**
   - `MODULE=block` refused containers only in v0.2.0. On `dev` it refuses users on the
     host too. Whoever has it set would get the wider meaning by updating.
   - To consider: new modes such as `blockall`, `blockhost` and `blockcontainer`, with
     `block` and `watch` meaning what they meant in v0.2.0. What should `watch` report?
     Would the same modes make sense for the other targets?
   - The same question for other changes of old targets on `dev`:
     - root on the host, in a user namespace of its own, now counts as a user for
       `PERF`, `NETFILTER` and `TC`;
     - `systemctl stop lsm-guard` no longer allows everything again, `make off` does.

## To be checked

- A review by someone else. The part in the kernel has more than doubled.
- Debian 13, mail on a refusal, and some days of use on `watch`.
- `PIN` is not an exact limit, and kills whoever asks while too much is pinned, which can
  be a database.
- `GRO` and `TUN` do not apply to a rootful container that was given `CAP_NET_ADMIN`.
- Rootless podman needs `tun` loaded before lsm-guard starts.

## Known gaps, with user namespaces allowed

Unfixed in RHEL 10 on 2027-01-01 and not covered by any target, judged from the
descriptions only: CVE-2026-139219 without packet sockets, if that is possible.
CVE-2026-99805 (nested VLAN
tags) from `tun`, which takes frames of more than 64 KB: to be looked at again.
CVE-2026-146346 (keys) does not depend on a namespace, but it needs a process without a session keyring, and we found
none that a user can start. Many others have not been looked at.

"Unfixed" means: neither an advisory nor an entry in the changelog of the kernel. Red
Hat's CVE pages alone are not enough, they can lag behind by months.
