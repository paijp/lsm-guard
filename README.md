# lsm-guard

A small BPF LSM program that narrows the kernel surface reachable from
containers and unprivileged users: perf, user namespaces, module loading, and
changes to the firewall (nftables) and to traffic control (tc). Each target can be
`off`, `watch` (report only) or refused, for containers, for users on the host or for both.
This works on running containers, without recreating them.

**Status: experimental, no long-term use yet.** The tests try the operations; no
exploit has been run against lsm-guard.

## Changes

- **v0.2.1** (not released yet): new target `ULP`, for CVE-2026-99056 and
  CVE-2026-80848. It is also on a branch of its own, without the prototypes below.
- **Not released** (prototype, tried on one test server with Rocky Linux 10.3)
  - New targets `PIN`, `SOCKOPT`, `MPTCP`, `IPSEC`, `IPV6`, `GRO`,
    `CHROOT`, `TUN`, `PACKET`,
    `SYSCTL` and `LINK`.
  - New modes `blockall`, `blockcontainer` and `blockhost` for every target. `block` means what
    it meant in v0.2.0, see [Modes](#modes).
  - `watch` reports users on the host for `MODULE` and `USERNS` too, no longer only containers.
  - One wrong word in the configuration, or something that the kernel does not have, no longer
    keeps everything from starting. `make status` and a mail tell what was left out.
  - Does not start where the kernel runs without the BPF LSM: it used to say "started".
  - The programs stay in the kernel when the service stops or restarts. To allow
    everything again: `make off`.
  - Root on the host counts as a user once it is in a user namespace of its own.
  - `NETFILTER` and `TC` refuse the owner of a user namespace from outside of it too.
    **v0.2.0 let that pass.**
  - The limit of log lines is per target.
- **v0.2.0** (2026-12-30)
  - New targets `NETFILTER` (nftables) and `TC` (traffic control), for
    CVE-2026-161715, CVE-2026-157833 and CVE-2026-157714. After an update they are
    on `watch`; the other settings are kept.
  - Starts before the network is up, and so before containers and logins.
  - README: modules to keep from being loaded for CVE-2026-157835, 157836 and
    157698; which systems were tested.
- **v0.1.0** (2026-12-24, README until 2026-12-25): first release, with the targets
  `PERF`, `USERNS` and `MODULE`, and mail on a refusal.

To see what is installed: the line `LSM-GUARD started` in `make log` lists the
targets. v0.1.0 does not have `netfilter=` and `tc=` there.

| `make test` passed in `watch` and `block` | v0.1.0 | v0.2.0 |
|---|---|---|
| Rocky Linux 10.3, 6.12.0-264.29.1.el10_3 | yes | yes |
| Rocky Linux 10.3, 6.12.0-264.27.1.el10_3 | yes | not tried |
| Debian 13, 6.12.122+deb13-amd64 | yes, except `perf` for users on the host, which the system refuses by itself | not tried |

## Modes

| Mode | Refused |
|---|---|
| `off` | nobody; the target is not loaded at all |
| `watch` | nobody, only reported |
| `blockall` | everyone the target is about, see below |
| `blockcontainer` | only who is in a container; others are reported |
| `blockhost` | only who is not in a container; others are reported |
| `block` | as in v0.2.0: `blockcontainer` for `USERNS` and `MODULE`, `blockall` for all others |

**`blockhost` is easy to avoid** where users may make user namespaces: with a PID namespace of
their own they count as a container. Use `blockall` there.

`block` stays, so that an update does not change what a setting means. For a new one we
recommend the longer names.

Most refusals are the error `EPERM`. `mptcp` and `ipv6` answer as a kernel without the protocol
does, `TUNMAX` as if the packet were lost, and `pin` kills the program.

## Targets

| Target | What | Who is affected |
|---|---|---|
| `perf` | `perf_event_open()` | everyone except root on the host |
| `userns` | creating a user namespace | everyone except root on the host |
| `module` | autoloading a kernel module | everyone except root on the host |
| `netfilter` | messages of `nft`, `iptables-nft` and `conntrack` to the kernel | everyone except root on the host |
| `tc` | changing traffic control (`tc`) | everyone except root on the host |
| `pin` (prototype) | pinning one page of memory too often; the program is killed | everyone, root on the host included |
| `ulp` | attaching another protocol to a TCP socket (`TCP_ULP`: espintcp, tls, smc) | everyone except root on the host |
| `sockopt` (prototype) | socket options: zero copy when sending and receiving, `SO_CNX_ADVICE`, filters for `SO_REUSEPORT`, `SO_REUSEPORT` for UDP, multicast routing | everyone except root on the host; services on the host with `CAP_NET_BIND_SERVICE`, such as `named`, may share UDP ports |
| `mptcp` (prototype) | opening an MPTCP socket, also by the path manager of the kernel | everyone except root on the host |
| `ipsec` (prototype) | IPsec (xfrm) settings | everyone except root on the host |
| `ipv6` (prototype) | IPv6 sockets (in a container only raw ones), and changing IPv6 routes | whoever is in a user namespace of its own |
| `packet` (prototype) | packet sockets (`AF_PACKET`, `AF_XDP`), as `tcpdump` and DHCP clients use them, and raw IPv4 sockets | whoever is in a user namespace of its own |
| `sysctl` (prototype) | writing `ipfrag_high_thresh`, `ip6frag_high_thresh`, `nf_conntrack_frag6_high_thresh`, `tcp_child_ehash_entries`, `tcp_migrate_req`, `nf_hooks_lwtunnel` and `disable_ipv6` in `/proc/sys/net` | everyone except root on the host |
| `link` (prototype) | making virtual network devices: bridge, veth, vlan, dummy and so on. Devices that are there can be changed, and `tun` is not affected | whoever is in a user namespace of its own |
| `gro` (prototype) | `ethtool`, and sending through `tun` in NAPI mode | whoever is in a user namespace of its own |
| `tun` (prototype) | changing the link type of a `tun` device (`TUNSETLINK`) or the size of its packet header (`TUNSETVNETHDRSZ`); with `TUNMAX`, writing packets larger than that | whoever is in a user namespace of its own |
| `chroot` (prototype) | entering a user namespace from a chroot | everyone without `CAP_SYS_CHROOT` |

"Container" means a process in a PID namespace of its own. Root on the host that enters
a user namespace of its own counts as a user.

### The target `pin` (prototype)

The kernel does not limit how often a page is pinned, and enough pins (about 2
million for a small page) overflow its reference count. `PIN=block` kills a program

- that pins a page which then has more than `PINMAX` pins (default 100000), or
- that asks for more than 1024 pages (4 MB) in one call inside the kernel. A large direct
  read is not one such call: the kernel splits it into calls of up to 256 pages.

What others do does not matter: a database that reads and writes its own pages is not
killed because somebody else pins too much.

- **It makes an overflow harder, it does not rule it out.** A killed program goes on with the
  system call it is in until that returns or looks for signals, and can pin more until then.
  Calls that run at the same moment do not see each other. Use it together with
  [kcore-refcount-guard](https://github.com/paijp/kcore-refcount-guard), which watches the
  counts themselves, once a second.
- Not for servers with programs that pin large areas at once: RDMA, devices passed to
  virtual machines, XDP sockets or `io_uring` with large buffers.
- When lsm-guard stops, it logs the most pages asked for in one call, `pin-call-peak`.
- `make test` tries it only with a `PINMAX` below 256: `make set PINMAX=100`, test, and back.

### The other prototype targets

Meant for hosts where user namespaces have to stay, because of rootless podman for
example. **Where nothing needs them, `user.max_user_namespaces=0` covers more, without
lsm-guard.** No exploit was run; that an operation is refused was tested.

| Target | CVEs |
|---|---|
| `sockopt` | CVE-2026-143152 (with `ulp`), 143210, 143203, 143219, 146253, 157841, 143272 |
| `ipv6` | CVE-2026-143272, 143348 |
| `ipsec` | CVE-2026-146151, 146153 |
| `gro`, `module` | CVE-2026-161656, 143201, 143136, 143137: only from inside a namespace. Against packets from outside, turn GRO off on the network card |
| `module` | CVE-2026-143217 (ipvlan), 143534 (sctp), if the module is not loaded yet |
| `module`, `ipsec`, `ipv6` | CVE-2026-143522 (many tunnels inside each other), if no tunnel module is loaded |
| `packet` | CVE-2026-99835 |
| `packet`, `link` | CVE-2026-139219, all three together: with `net.ipv4.udp_mem`, see below |
| `sysctl` | CVE-2026-99709, 143292; also 143203, which needs `tcp_migrate_req` or a filter |
| `mptcp` | CVE-2026-146163, 143148, 157799 |
| `chroot` | CVE-2026-146170 |
| `tun` | CVE-2026-143197, 143731, 157536, 157725 (link type), 52940 (header), 99805 (with `TUNMAX`) |
| `gro` | CVE-2026-143711 (tun) |

- **Rootless podman needs tun loaded before lsm-guard starts**, with `MODULE=block` or
  `GRO=block`: put `tun` in a file in `/etc/modules-load.d`. Otherwise its default
  network fails.
- No configuration had to be changed: nginx with `listen [::]` started on the host, in a
  rootful and in a rootless container with every target on `block`.
- If no virtual machines are used, also keep `vhost_net` from being loaded, with
  `install vhost_net /bin/false` (and the same for `vhost_vsock`) in a file in `/etc/modprobe.d`: CVE-2026-46321, 46322,
  139091, 143734 and 157716 need it together with tun.
- Rootless podman works with its default network, but not with networks made by
  `podman network create`: `NETFILTER` and `LINK` refuse what those need. Publish ports instead.
- `podman build` needs `--network=pasta`, `host` or `none` with `NETFILTER=block`. Do not
  use `--isolation=chroot`: lsm-guard does not see a container there.
- With `SYSCTL=block`, a container started with `--sysctl` for one of the settings in the
  table fails to start, also with rootful podman. `--sysctl net.ipv6.conf.all.disable_ipv6=1`
  is one of them: leave it out, `ipv6.disable_ipv6=1` does the same for all.
- `packet`, like `ipv6` and `gro`, does not apply to a rootful container that was given
  `CAP_NET_RAW`.
- A container that was given `CAP_NET_ADMIN` by rootful podman is not in a user namespace
  of its own, so `ipv6` and `gro` do not apply to it.
- `chroot` closes only this one way out. A chroot does not hold against programs of the
  same user outside of it: give what runs in a chroot a user of its own.

## Settings of the system that go with it

lsm-guard does not cover everything. These settings need no extra program and close more,
or close what cannot be refused from a program like this. Each is a file of its own, so
nothing that exists is changed, and removing the file undoes it (after a reboot). They
were tried on Rocky Linux 10.3 (6.12.0-264.29.1.el10_3) without running any exploit; that
they help follows from what the attacks need.

### On every server

| File | Contents | For |
|---|---|---|
| `/etc/sysctl.d/90-kernel-surface.conf` | `net.ipv4.tcp_rmem = 4096 131072 1048576` | CVE-2026-143240: makes it about 11 times harder, does not stop it. A single far away sender gets slower |
| | `net.ipv4.udp_mem = 8192 16384 32768` | CVE-2026-139219: one packet must not be held 65537 times at once; `PACKET` and `LINK` close other ways to do that. Each UDP socket with an unread packet counts as a page of 4 KB at least, so the last number, in pages, must stay well below 65536. **Leave it out where the default is lower already** (`sysctl net.ipv4.udp_mem`): it depends on the memory, and was 19620 with 512 MB and about 89000 with 2 GB |
| | `kernel.panic = 10` | with `kernel.panic_on_oops = 1`, the default there, the machine reboots after a crash instead of standing still |
| `/etc/systemd/system.conf.d/memlock.conf` and `user.conf.d/` | `[Manager]`<br>`DefaultLimitMEMLOCK=0` | CVE-2026-143210, and memory registered for `AF_XDP`. Not needed where `SOCKOPT` and `PACKET` are on `block` and `kernel.io_uring_disabled` is 2, the default there |
| `/etc/modprobe.d/kernel-surface.conf` | `install NAME /bin/false`, one line for each: `sctp`, `ipvlan`, `macvlan`, `macsec`, `br_netfilter`, `cls_flower`, `tls`, `vhost_net`, `vhost_vsock`, `rxrpc`, `tipc`, `ip_vs`, `openvswitch`; if there are no virtual machines `kvm_intel` and `kvm_amd`; and `tun`, if rootless podman, VPNs and virtual machines are not used | CVE-2026-143534, 143217, 157835, 157836, 157698, 157714, 143152, and those that need tun. **Leave out what you use** |
| `/etc/modprobe.d/tunnels-off.conf` | `install NAME /bin/false`, one line for each: `ip_gre`, `ip6_gre`, `ipip`, `sit`, `ip6_tunnel`, `ip_vti`, `ip6_vti`, `vxlan`, `geneve`, `bareudp`, `wireguard`, `fou`, `fou6`, `mpls_router`, `mpls_iptunnel`; for IPsec `esp4`, `esp6`, `ah4`, `ah6`, `ipcomp`, `ipcomp6` | CVE-2026-99636 and other faults in tunnels, also if `MODULE` is not on `block`. Stops root too, unless the module is loaded already: reboot, or `modprobe -r`. podman with its usual networks does not need them. **Leave out what you use** |
| `/etc/modprobe.d/iptables-legacy-off.conf` | written by `make legacy-off`; to undo, delete the file | `NETFILTER` does not see the old interface of iptables; this keeps its modules from loading. nftables, firewalld, podman and `iptables-nft` do not use them. `make legacy-off` ends with an error and writes nothing if `iptables -V` does not say `nf_tables`, or if the modules are loaded now: the firewall would be gone after a reboot. `make legacy-check` only looks |
| `/etc/udev/rules.d/90-gro-off.rules` | `ACTION=="add", SUBSYSTEM=="net", KERNEL!="lo", RUN+="/usr/sbin/ethtool -K $name gro off", RUN+="/usr/sbin/ethtool -K $name rx-gro-hw off"` | CVE-2026-161656, 143201, 143136, 143137, 143138, 143579 against packets from outside; `rx-gro-hw` for 98954, where the host of a virtual machine could pass on a malformed one. Where `ethtool -k` shows `[fixed]`, the host of the virtual machine does not let it be turned off. No difference in speed at 100 Mbit/s |
| kernel command line | `ipv6.disable_ipv6=1` | if IPv6 is not used: no network namespace starts with IPv6 addresses, and with `SYSCTL=block` nobody but root on the host can turn it on. CVE-2026-143202, 157840 and others need IPv6 traffic. **Not `ipv6.disable=1`**, which takes the sockets away too: nginx with `listen [::]` started with the former and fails with the latter. NetworkManager turns IPv6 on again for a connection with `ipv6.method=auto`, whatever this and `sysctl` say: `nmcli con mod NAME ipv6.method disabled`, then look at `ip -6 addr` |
| kernel command line | `nr_cpus=1` | CVE-2026-146366, 143219, 157637: they need a second CPU. Makes 146167 harder, does not stop it. Only where one CPU is enough. Set: `grubby --update-kernel=ALL --args=nr_cpus=1`; undo: `grubby --update-kernel=ALL --remove-args=nr_cpus`; then reboot, and look at `nproc`. A machine that has one CPU anyway does not need it |

Two defaults must stay as they are, without a file for them: `kernel.panic_on_warn = 0` (with 1,
CVE-2026-143347 stops the machine; with 0 it is a line in the log and a failed send on one
connection) and `net.mptcp.enabled = 0` (CVE-2026-146163, 143148; some other distributions
have 1).

Keep also: no `CAP_NET_RAW` or `CAP_NET_ADMIN` for containers, and no tunnels on the host
without need (CVE-2026-143522 can then be reached from outside).

### Where nothing needs user namespaces

| File | Contents | For |
|---|---|---|
| `/etc/sysctl.d/90-kernel-surface.conf` | `user.max_user_namespaces = 0` | most of the CVEs above, and many to come |

It stops rootless podman, `unshare`, and the sandbox of browsers. Services with
`PrivateUsers=yes` may fail. Rootful podman goes on working. User namespaces that exist
already stay until a reboot.

### Where rootless podman has to work

| File | Contents | For |
|---|---|---|
| `/etc/modules-load.d/tun.conf` | `tun` | loads tun before lsm-guard starts |
| `/etc/containers/containers.conf.d/90-pasta-mtu.conf` | `[network]`<br>`pasta_options = ["--mtu", "29984"]` | goes with `TUNMAX=30000`. Without it large downloads fail. With it they work at the same speed; only a single UDP packet of more than 30 KB is lost |

Then every target of lsm-guard, `USERNS` only for containers:

```
make set PERF=blockall USERNS=blockcontainer MODULE=blockall NETFILTER=blockall TC=blockall \
         PIN=blockall SOCKOPT=blockall MPTCP=blockall IPSEC=blockall IPV6=blockall GRO=blockall \
         CHROOT=blockall TUN=blockall TUNMAX=30000 ULP=blockall PACKET=blockall SYSCTL=blockall \
         LINK=blockall
```

Such a server stays weaker than one without user namespaces: a bug that is found tomorrow
may need an entrance that none of the targets covers. Keep nothing secret on it.

### What is left, and accepted

With user namespaces allowed, every target on `block` and all the settings above, these stay
open until the kernel is fixed. Judged from the descriptions and the source, for 280 CVEs (most of
them rated important) that were unfixed in RHEL 10 on 2027-01-01. We accept them for our own
servers; decide for yours. None of them gives an attacker more rights, as far as we can tell.

| CVE | What can happen | Why it is accepted |
|---|---|---|
| CVE-2026-146167 | the machine crashes when a network namespace ends at the wrong moment | with one CPU only an interrupt within a few instructions can cause it; `kernel.panic` reboots. **On several CPUs nothing makes it harder** |
| CVE-2026-143240 | a sender on the network keeps the CPU busy | `tcp_rmem` makes it about 11 times harder; it ends with the attack |
| CVE-2026-143347 | one line in the log, and a failed send on that connection | `kernel.panic_on_warn` is 0 |
| CVE-2026-157697 | a container makes copies of files of its image, in its own storage | uses disk only, with storage on ext4, XFS, Btrfs or tmpfs |

More stay open in these cases:

| If the server | CVE |
|---|---|
| has more than one CPU in use | CVE-2026-146366, 157637; perhaps 143114 |
| has about 16 GB of memory or more | CVE-2026-143558, 143559, 161618 |
| uses tunnels or a VPN | CVE-2026-99636, 143522 |
| uses IPv6 | CVE-2026-143202, 157840 |
| cannot turn `rx-gro-hw` off | CVE-2026-98954, if the host of the virtual machine passes on a malformed packet |
| runs services with `KeyringMode=inherit` | CVE-2026-146346 |
| has `/dev/kvm` | CVE-2026-99082, 99312, 139801, 146231, 146232, 146238; with more than one CPU also 99346 |

## CVEs it is meant for

No exploit was run for any of these. "What lsm-guard does" follows from what the
attack needs, and from tests that those operations are refused.

### CVE-2026-157519 (perf)

- **What perf is for**: measuring the performance of programs and of the kernel.
  Servers rarely need it in daily operation.
- **Who can attack**: unprivileged users on the host. Users in a container only
  if its seccomp profile allows `perf_event_open()`; podman's default does not.
- **How**: by giving a perf filter a kernel address and inferring from the event
  count what is stored there. No module has to be loaded.
- **Possible damage**: the contents of kernel memory can be tested at addresses
  of the attacker's choice, which may include keys and other secrets. Nothing can
  be written.
- **Severity**: no official score yet. We treat it as high.
- **Affected, as of 2026-12-24**: Linux 5.3 and later. Rocky Linux 10: not fixed.
  Debian 12 and 13: not fixed, but the default `kernel.perf_event_paranoid=3`
  refuses unprivileged users.
- **Official measure**: update to 6.12.123, 6.18.69, 7.3.10 or later. No
  workaround is given.
- **Other measures**:
  - On Debian, keep `kernel.perf_event_paranoid` at 3. On Rocky Linux 10 that does
    not help: 2 does not stop the attack, and 3 and 4 change nothing, because
    those levels are a Debian/Ubuntu patch.
  - If SELinux is in enforcing mode, and a login user needs none of `sudo`, `su`,
    listening on a TCP port and rootless podman, this keeps the user from perf. It
    takes effect at the next login:

    ```
    semanage login -a -s user_u alice     # package: policycoreutils-python-utils
    ```

    Those four stop working for the user. Do not use `staff_u` to keep `sudo`:
    users who can use rootless podman, `staff_u` included, still reach perf
    through `podman unshare` or `runcon -t container_runtime_t`. `PERF=block`
    refuses that too. Tried on Rocky Linux 10 (6.12.0-264.29.1.el10_3).
- **What lsm-guard does**: `make set PERF=block` refuses `perf_event_open()` to
  everyone except root on the host.
- **Side effects**: the `perf` command and profilers that use it stop working for
  unprivileged users and in containers. Root on the host can still use them.

### CVE-2026-146388 (tun)

- **What tun is for**: virtual network devices, used by VPNs (OpenVPN,
  Tailscale), virtual machines and the network of rootless containers.
- **Who can attack**: unprivileged users on the host, and root and other users in
  a container that was given `/dev/net/tun`. By default podman does not give it.
  Both must be able to create a user namespace.
- **How**: by getting network administrator rights inside a namespace, and using
  `tun` together with `nfnetlink_queue` so that freed memory is read.
- **Possible damage**: any kernel memory can be read, 8 bytes at a time, which may
  include keys and other secrets.
- **Severity**: SUSE and Amazon rate it important (CVSS 7.1).
- **Affected, as of 2026-12-25**: Linux 3.6 and later. Rocky Linux 10, Debian 12
  and Debian 13: not fixed.
- **Official measure**: update to 6.1.196, 6.6.166, 6.12.123, 6.18.69, 7.3.10 or
  later. Series before 7.1 need a further fix, or the kernel may crash on a NULL
  pointer instead. It is in 6.18.71, and not yet in 6.12, 6.6 and 6.1. No
  workaround is given.
- **Other measures**: if nothing needs tun, keep it from being loaded:
  `echo 'install tun /bin/false' > /etc/modprobe.d/tun-block.conf`. This covers
  users on the host as well. If tun is loaded already, unload it or reboot.
  **Recommended over lsm-guard here.** VPNs, virtual machines and rootless
  containers may stop working.
  Where tun has to stay, SELinux in enforcing mode refuses `/dev/net/tun` to
  `user_u` users, under the conditions given for perf above. It does not hold for
  users who can use rootless podman, `staff_u` included: after
  `runcon -t container_runtime_t` they could create a tun device in a namespace.
- **What lsm-guard does**: `make set USERNS=block` keeps containers from getting
  those rights through a new user namespace. `make set MODULE=block` keeps
  containers from causing `tun` to be loaded, and has no effect if it is loaded
  already. `blockall` instead of `block` does the same for users on the host; rootless podman
  then stops working. `USERNS=block` does not help
  with a container that was given `CAP_NET_ADMIN` (`--cap-add NET_ADMIN`,
  `--privileged`), as VPN containers often are: it has these rights already.
- **Side effects**: see [Side effects of USERNS and MODULE](#side-effects-of-userns-and-module).

### CVE-2026-157655 (ip6_gre), CVE-2026-157656 (ip_gre)

- **What GRE is for**: tunnels between networks, for example between sites. Most
  servers do not use it.
- **Who can attack**: unprivileged users on the host, and root and other users in
  a container. Both must be able to create a user namespace.
- **How**: by creating a GRE tunnel inside a namespace, which loads the module,
  and reading stale data left in the packets it sends.
- **Possible damage**: about a dozen bytes that happen to be left in kernel memory
  can be read. The attacker cannot choose which.
- **Severity**: no official score yet. We treat it as low.
- **Affected, as of 2026-12-24**: `ip6_gre` in Linux 3.7 and later, `ip_gre` in
  2.6.12 and later. Rocky Linux 10, Debian 12 and Debian 13: not fixed.
- **Official measure**: update to 6.1.196, 6.6.166, 6.12.123, 6.18.69, 7.3.10 or
  later. No workaround is given.
- **Other measures**: if nothing needs GRE, put `install ip_gre /bin/false` and
  `install ip6_gre /bin/false` in a file in `/etc/modprobe.d`. This covers users
  on the host as well, which was tested on Rocky Linux 10. GRE tunnels stop working.
- **What lsm-guard does**: the same two settings as for tun. With `MODULE=block`,
  creating a GRE device from a container was refused in a test, and with `MODULE=blockall`
  from a user on the host too. If the module was loaded already, it was not. As with
  tun, `USERNS=block` does not help with a container that has `CAP_NET_ADMIN`.
- **Side effects**: see below.

### CVE-2026-99056, CVE-2026-80848 (espintcp)

- **What espintcp is for**: carrying IPsec inside a TCP connection, where a firewall
  lets nothing else through. Most servers do not use it.
- **Who can attack**: any user on the host and in a container. Neither a user namespace
  nor any right is needed to attach espintcp to a TCP connection; this was tried.
- **How**: by closing such a connection while data arrives for it.
- **Possible damage**: use of freed memory, which may give the attacker more privileges.
  The text of CVE-2026-99056 says that a published reproducer turns it into an exploit.
- **Severity**: Red Hat rates both important.
- **Affected, as of 2027-01-01**: Rocky Linux 10 (6.12.0-264.29.1.el10_3): not fixed.
  Debian was not checked.
- **Official measure**: update to 6.12.113, 6.18.57, 7.2.11 or later.
- **Other measures**: none that we know of. espintcp is built into the kernel of Rocky
  Linux 10, so it cannot be kept from being loaded, and
  `user.max_user_namespaces=0` does not help.
- **What lsm-guard does**: `make set ULP=block`. In a test, attaching espintcp was
  refused to an unprivileged user and to root in a container.
- **Side effects**: kernel TLS (kTLS) is refused too, except to root on the host.
  Programs that ask for it are expected to go on without it. `openssl s_server -ktls`
  run by an unprivileged user did; nginx was not tried.

### CVE-2026-161715 (nftables)

- **What nftables is for**: the firewall. `nft`, `firewalld`, `iptables-nft` and
  podman's port forwarding use it.
- **Who can attack**: unprivileged users on the host, and root and other users in
  a container. Both must be able to create a user namespace, or have
  `CAP_NET_ADMIN` already.
- **How**: by getting network administrator rights inside a namespace and setting
  up a rule there that announces a related connection (`ct expectation`).
- **Possible damage**: the kernel writes to freed memory, which may give the
  attacker more privileges.
- **Severity**: Red Hat rates it important.
- **Affected, as of 2026-12-30**: Rocky Linux 10: not fixed. Debian 13: fixed in
  6.12.122.
- **Official measure**: update the kernel.
- **Other measures**: none that we know of, except refusing user namespaces. The
  code is part of the firewall and cannot be kept from being loaded where a
  firewall is used.
- **What lsm-guard does**: `make set NETFILTER=block`. In a test, creating a `ct
  expectation` was refused to an unprivileged user in a namespace.
- **Side effects**: see [Side effects of NETFILTER and TC](#side-effects-of-netfilter-and-tc).

### CVE-2026-157833, CVE-2026-157714 (traffic control)

- **What traffic control is for**: the order and the rate of outgoing packets.
  Most servers use the default and never change it.
- **Who can attack**: the same as for nftables.
- **How**: by getting network administrator rights inside a namespace and
  arranging schedulers (157833) or `flower` filters (157714) there.
- **Possible damage**: the kernel reads freed memory, and may crash.
- **Severity**: Red Hat rates both moderate.
- **Affected, as of 2026-12-30**: Rocky Linux 10: not fixed. Debian was not
  checked.
- **Official measure**: update the kernel.
- **Other measures**: for 157714, keep `cls_flower` from being loaded. For 157833
  there are too many schedulers to do that.
- **What lsm-guard does**: `make set TC=block`. In a test, adding a `prio`
  scheduler and a `flower` filter was refused to an unprivileged user in a
  namespace.
- **Side effects**: see [Side effects of NETFILTER and TC](#side-effects-of-netfilter-and-tc).

### CVE-2026-157835 (macvlan), CVE-2026-157836 (macsec), CVE-2026-157698 (br_netfilter)

- **What they are for**: extra addresses on a network card, encryption between
  hosts of a local network, and firewall rules for bridged packets. Most servers
  use none of them.
- **Who can attack**: the same as for nftables.
- **Possible damage**: 157835 and 157836 free memory twice; 157698 may crash the
  kernel.
- **Severity**: Red Hat rates all three moderate.
- **Affected, as of 2026-12-30**: Rocky Linux 10: not fixed. Debian was not
  checked.
- **Official measure**: update the kernel.
- **Other measures**: keep the modules from being loaded, see
  [Recommended settings](#recommended-settings). **Recommended over lsm-guard
  here.** In a test, an unprivileged user in a namespace could then no longer cause
  `macvlan` and `macsec` to be loaded; before, they could. Podman networks of the
  type `macvlan` stop working.
- **What lsm-guard does**: `MODULE=block` keeps containers from causing `macvlan`
  and `macsec` to be loaded, and `MODULE=blockall` users on the host too. `NETFILTER` and `TC`
  do not help.

"Not fixed" for Rocky Linux 10 means that the changelog of
6.12.0-264.29.1.el10_3 does not mention the CVE. Other distributions were not
checked.

### Side effects of USERNS and MODULE

- **`USERNS=block`**: in containers, browser sandboxes and container tools such as
  podman may stop working. In one Rocky Linux 10 container, postfix restarted and
  delivered local mail, and the container restarted without failed services.
  Whether services lose some of their isolation **was not checked**.
- **`MODULE=block`**: a feature may stop working if a container is the first to
  need its module, and with `MODULE=blockall` also if a user or a service on the host is that does
  not run as root. Load the module at boot to allow it (`/etc/modules-load.d`).
- **`USERNS=blockall`**: rootless podman and the sandbox of browsers stop working. Services that
  root starts are not affected, unless they make a user namespace after they changed to
  their own user.

### Side effects of NETFILTER and TC

- `nft`, `iptables` and `tc` stop working in containers, also in those with
  `CAP_NET_ADMIN`, such as VPN containers. Reading the rules is refused as well.
- Rootless podman works with its default network, but not with
  `--network bridge`.
- Not affected in our tests: containers run by root (starting, published ports,
  reaching out), firewalld, and postfix and systemd in a container.
- On the host, callers without `CAP_NET_ADMIN` are neither refused nor logged: the kernel
  refuses their changes itself. Who is in a user namespace of its own, or uses a socket from
  one, is refused.

## Recommended settings

1. **Update the kernel** when your distribution has the fixes. The rest is for the
   time until then, and for what is not known yet.
2. **Keep modules you do not need from being loaded**, with modprobe.d rather than
   lsm-guard: it covers users on the host as well, and works without a service
   running. If this prints nothing, none of them is loaded now:

   ```
   grep -E '^(tun|ip_gre|ip6_gre|macvlan|macsec|br_netfilter|cls_flower) ' /proc/modules
   ```

   Then, if you use none of VPNs, virtual machines, rootless containers, GRE tunnels,
   macvlan networks, macsec and Kubernetes (otherwise leave out what you need):

   ```
   printf 'install %s /bin/false\n' tun ip_gre ip6_gre macvlan macsec br_netfilter cls_flower > /etc/modprobe.d/unused-net.conf
   ```

3. **lsm-guard**: leave everything on `watch` for a day or two, look at
   `make summary`, then

   | Setting | Why |
   |---|---|
   | `PERF=block` | on Rocky Linux 10 the only other way we know to stop login users is to confine them with SELinux, which takes away more and leaves a way through podman |
   | `MODULE=blockall` | containers and users rarely need to load a module; buys time against bugs not known yet |
   | `NETFILTER=block`, `TC=block` | the only measure we know for 161715 and 157833 with few side effects. Needed most where a web application runs directly on the host |
   | `USERNS=watch` | side effects are not fully known. Consider `block` where a container that is not trusted was given `/dev/net/tun` |

## If you use podman

Are you at risk? On Rocky Linux 10 (podman 6.1.4), without lsm-guard and with no module kept from
being loaded:

| Who might attack | perf | tun | GRE | nftables, tc, macvlan, macsec |
|---|---|---|---|---|
| someone in a container, podman's defaults | no | no | **yes** (low severity) | **yes** |
| someone in a container with `--device /dev/net/tun` | no | **yes** | **yes** | **yes** |
| someone in a container with `--privileged` | **yes** | **yes** | **yes** | **yes** |
| a login user on the host, with or without podman | **yes** | **yes** | **yes** | **yes** |

"Someone in a container" includes the image itself, and whoever breaks into the
service it runs. This is the same for podman run by root and for rootless podman.

On Debian 13 (podman 5.4.2) with the `apparmor` package installed, none of them
can be attacked from inside a container with podman's defaults: it cannot
create a user namespace either. Containers created before the package was
installed are not covered. Other distributions were not checked. To check yours,
with an image you use:

```
podman run --rm IMAGE sh -c 'ls /dev/net/tun; grep Seccomp: /proc/self/status; unshare -U true'
```

- `ls` finds no `/dev/net/tun`: tun cannot be attacked from inside.
- `Seccomp:` is 2: seccomp is on, and podman's default profile refuses perf.
- `unshare` is refused: GRE, nftables, tc, macvlan and macsec cannot be attacked
  from inside, unless the container was given `CAP_NET_ADMIN`. "Not found" only means
  that the image does not have the command.

- **Podman's defaults**: a container cannot call `perf_event_open()` and does not
  have `/dev/net/tun`, so the perf and tun bugs cannot be attacked from inside it.
  For GRE, macvlan and macsec, set `MODULE=block` or keep the modules from being
  loaded. For nftables and tc, set `NETFILTER=block` and `TC=block`.
- **`--privileged`, `--device /dev/net/tun`, `--security-opt seccomp=unconfined`,
  `--cap-add SYS_ADMIN`, `--cap-add PERFMON`**: these take that protection away,
  or part of it. Do not use them for a container that is not
  trusted. If you have to, `PERF=block` keeps the container from attacking perf.
- **`--pid=host`**: lsm-guard takes the container for the host, so `USERNS=block`
  and `MODULE=block` do not protect against it.

### Podman run by root

- **tun**: the network does not need it. Keep tun from being loaded, and nobody can
  attack it, login users included.
- **perf**: `PERF=block` keeps containers and login users from attacking it. The
  exception is root in a container with `--pid=host`, who counts as root on the
  host.

### Rootless podman

The users who run it are login users on the host, so **they can attack perf and
tun themselves**, whatever their containers are allowed to do.

- **perf**: `PERF=block` keeps them from attacking it. SELinux does not, see above.
- **tun**: lsm-guard does not keep them from attacking it, and neither does SELinux.
  What to do depends on who is not trusted:

  | Not trusted | What to do |
  |---|---|
  | only the images | tun can stay: with podman's defaults they cannot attack it |
  | the users | keep tun from being loaded until the kernel is fixed |

- **Without tun**, the default network of rootless podman does not work. These do:
  - `--network=none`: the safer one.
  - `--network=host`: the container reaches services on 127.0.0.1 of the host, so
    an image that is not trusted can attack them. `-p` is ignored.

- **nftables, tc**: `NETFILTER=block` and `TC=block` keep them from attacking these.

With all five targets set to `block`, rootless podman still started a container
with its default network. `--network bridge` does not work with `NETFILTER=block`.

## Use (as root on the host)

```
make install              # build and start; every target on watch
make test                 # try each target harmlessly
make summary              # after a day or two: who used what, how often
make set PERF=block       # then decide, one target at a time
make set PERF=watch       # and back
make set MAILTO=you@example.com   # optional, see Mail
make mailtest             # send a test mail
make off                  # stop, and allow everything again
make uninstall
```

### Mail

With `MAILTO`, a mail is sent when something was refused, at most every 10
minutes, and when the guard cannot run, at most hourly. It needs a working
`/usr/sbin/sendmail`. Nothing is mailed for hits that were only seen, or when the
service is stopped by hand.

A refusal may be an attack, or a program that needs what is blocked. Look at the
log after the first mail: whatever follows within 10 minutes is not mailed.
`make test` causes a mail too if something is on `block`. The mail contains host,
container and process names.

### Reading the summary

- Lines are counted whole; only the pid is left out. `blocked` comes first and
  `seen userns` last.
- systemd in a container shows up under `userns` in normal use, as uid 0 with a
  name in parentheses such as `comm=(postfix)`: it makes a user namespace for some
  services when it starts them.
- **A name proves nothing.** Any program can call itself `(postfix)`, and root in a
  container can produce exactly the same line. Another uid, or a name without
  parentheses such as `unshare`, deserves a look.
- `make test` leaves lines too: `python3` and `unshare`, with the host's name.

Needs `bpf` in `/sys/kernel/security/lsm` and `/sys/kernel/btf/vmlinux`
(Rocky Linux 10 and Debian 13 have both).

To update, with the tag of the version you want:

```
git fetch --tags origin && git checkout v0.2.0 && make clean install
```

**To go back to v0.2.0 or older, run `make off` first**: they do not know of the programs that
newer versions leave in the kernel, and those would go on refusing until a reboot.

The settings are kept, and new targets start on `watch`. Coming from v0.2.0 or older,
nothing is refused for the few seconds of the restart. If the binary
was built elsewhere, leave out `clean`, which would delete it: copy the new
binary, then `make install`.

`make install` installs clang and bpftool in order to build. To keep them off
a host, build elsewhere and copy the directory with the `lsm-guard` binary in
it; `make install` then skips the build. The binary tested on Debian 13 was
built on Rocky Linux 10.

## Limits

- What it cannot do on this kernel it leaves out, and says so in `make status`, in the log
  and by mail. Look there after an update of the kernel.
- While the service is stopped, the programs go on refusing, but nothing is logged or
  mailed. With `MAILTO` set, a mail is sent when it cannot start. `make off` really
  turns it off, within about a second and until the next boot; `systemctl disable lsm-guard`
  as well keeps it off.
- After a reboot they are in place only once the service has started.
- It starts before the network is up, and so before containers and logins. If it
  cannot start, they are started without it.
- It is not a fix. Bugs that need none of these targets are not affected,
  and neither are modules that are already loaded or built in.
- A module that the kernel loads from a worker thread on behalf of a container
  is not attributed to the container.
- A container that shares the host's PID namespace counts as the host.
- `host=` and `comm=` in the log are chosen by the caller. Do not trust them.
- At most 20 hits a second are logged for each target, for the whole host; the rest are
  only counted. Who causes many can hide hits of others on the same target.

Developed with the help of an AI assistant (Claude). Use it at your own risk.

## License

GPL-2.0
