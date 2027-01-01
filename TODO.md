# Open points before this goes to main

`dev` holds prototypes. They were tried on one test server (Rocky Linux 10.3) for a few
hours, and nobody but the author has reviewed them.

## Must be settled

1. **Does it work without changing any configuration**, such as `nginx.conf`? IPv6 in
   particular.
   - Tried with every target on `block`: nginx with `listen [::]` on the host, in a rootful
     and in a rootless container. `IPV6` refused all IPv6 sockets at first, and nginx did
     not start in the rootless one; now it refuses only raw ones in a
     container, and all outside of one, where `pasta` runs: with some IPv6 but no right
     to set routes, `pasta` fails.
   - To try: images as they come from a registry, httpd, PHP and MariaDB in a rootless
     container, and `ping` there.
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

3. **One mistake in the configuration keeps everything from loading**: a bad value such as
   `PINMAX=abc`, or a hook that this kernel does not have. The old programs stay pinned and
   hide it until the next reboot; then the server runs without any. Turn off only what is
   affected, say so loudly, and check values in `make set`.
4. **Without `bpf` in `/sys/kernel/security/lsm` it says "started" and refuses nothing.** Look
   at that file at the start.

## To be checked

- From the review on 2027-01-01, not done yet: `make test` has no tests for `PIN` and `TUNMAX`,
  and reports failures where `user.max_user_namespaces` is 0; going back to v0.2.0 needs
  `make off` first; a mail can be lost when the service restarts within 2 seconds; the
  README still says in places that `MODULE` is for containers only.

- A review by someone else. The part in the kernel has more than doubled.
- Debian 13, mail on a refusal, and some days of use on `watch`.
- `PIN` is not an exact limit, and kills whoever asks while too much is pinned, which can
  be a database.
- `GRO` and `TUN` do not apply to a rootful container that was given `CAP_NET_ADMIN`.
- Rootless podman needs `tun` loaded before lsm-guard starts.

- `TUNMAX`: nested VLAN tags (CVE-2026-99805) cannot be counted from here. What is
  written is still in the memory of the program when the hook runs, and can be changed
  after a look at it. The size cannot, so the size is limited. pasta writes up to 65534
  bytes (TCP) and 65549 (UDP), which is where the trouble begins: hence 30000, and a
  smaller MTU for pasta.

## Known gaps, with user namespaces allowed

Unfixed in RHEL 10 on 2027-01-01. 280 CVEs were judged one by one from their
descriptions and the source. Left to look at, in this order:

- Looked at, no target needed, by reading the source:
  - CVE-2026-143347: with `kernel.panic_on_warn=0` a warning, and an error for whoever
    sends on that connection. It also needs TCP to be short of memory.
  - CVE-2026-157697: ext4, XFS, Btrfs and tmpfs have no `system.*` attributes besides
    ACLs, which are checked. What is left is that a file is copied within the container's
    own storage. With container storage on f2fs, FUSE or NTFS, judge again.
- Looked at, cut by targets that are there already:
  - CVE-2026-99636: this kernel has the faulty function. It needs a packet that lost an
    outer header without its offsets being set again, which tunnels do. Cut by `MODULE`
    as long as no tunnel module is loaded. Hosts that use tunnels are not covered.
  - CVE-2026-143234: needs an IP fragment in a buffer that only TCP uses for sending. TCP
    sends no fragments; rewriting packets by nftables or tc could make one. Cut by
    `NETFILTER` and `TC`, if the rules of the host do not rewrite the fragment field.
  - CVE-2026-100026: needs a `reject` rule in an inet chain at the hook `ingress`. Cut by
    `NETFILTER`, if the rules of the host have none.
  - CVE-2026-143382: needs an IPv6 route of the type seg6local, and `ah4` for the write out
    of bounds. Cut by `IPV6`, by `ipv6.disable_ipv6=1` and by leaving out `ah4`.
- Made harder, not closed:
  - CVE-2026-146167: while a network namespace ends, a connection request must be freed
    and its memory used again within a few instructions. With one CPU only an interrupt can
    do that. Nothing closes it; on several CPUs nothing makes it harder either.
  - CVE-2026-143240: `tcp_rmem` shortens the work for each packet, but does not limit how
    often it is done.
- Judged again, after targets were changed to look at the namespace of what is used. All
  14 are cut, and `make test` tries the operations from outside too:
  - `TUN`: CVE-2026-52940, 98954, 143731, and with `TUNMAX` 99805
  - `GRO`: CVE-2026-143136, 143138, 143201, 143579, 143711
  - `IPV6`: CVE-2026-80840, 143348, 157467 (with `SOCKOPT`, for anycast addresses)
  - `NETFILTER`: CVE-2026-146101 (if `ip_tables` is not loaded), 143149 (with `IPV6`
    and `SYSCTL`)

## Where two defences cover the same CVE

Looked at one by one on 2027-01-01, for the 280 CVEs.

- Removed: `nf_hooks_lwtunnel` from `SYSCTL` (`IPV6` and `NETFILTER` cut that already), the
  files for two settings that are the default, and the size hooks of `TUN` where `TUNMAX`
  is not set (they ran at every read and write).
- Kept, because each cuts something alone:
  - `IPV6` with `ipv6.disable_ipv6=1`: routes of the type unreachable can still be added and
    replaced with IPv6 off. Refusing routes but not sockets makes pasta fail.
  - `GRO` and the udev rule: one is for inside a namespace, the other for packets from
    outside.
  - `PIN` and kcore-refcount-guard: the latter looks once a second, which may be too late for
    pins; `PIN` does not see references that are not pins.
  - `MODULE` and the files in modprobe.d: `MODULE` covers names nobody thought of, the files
    hold when lsm-guard does not run, and for root.
- Only one of two is needed:
  - `DefaultLimitMEMLOCK=0`, or `SOCKOPT` and `PACKET` on `block`.
  - `IPSEC`, or the lines for `esp4` and so on in modprobe.d. `IPSEC` is for hosts that use
    IPsec themselves.
  - with `user.max_user_namespaces=0`: `USERNS`, `NETFILTER`, `TC`, `IPSEC`, `IPV6`, `GRO`, `TUN`,
    `PACKET`, `CHROOT`, `SYSCTL` cut nothing more from these CVEs. `PERF`, `MODULE`, `ULP`,
    `SOCKOPT` and `PIN` still do.
- Makes it harder only, and nothing else covers it: `tcp_rmem` (CVE-2026-143240).

## Other

CVE-2026-146346 (keys) does not depend on a namespace, but it needs a process without a
session keyring. Services with `KeyringMode=inherit` start without one; do not use it. Many others have not been looked at.

"Unfixed" means: neither an advisory nor an entry in the changelog of the kernel. Red
Hat's CVE pages alone are not enough, they can lag behind by months.
