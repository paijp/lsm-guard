// SPDX-License-Identifier: GPL-2.0
// lsm-guard: narrow the kernel surface that containers and unprivileged
// users can reach. Each target is off, watch (report), or refused for all it is about,
// only for containers, or only for users on the host (EPERM, with a few exceptions):
//
//   perf    perf_event_open() by anyone but root on the host
//   userns  a new user namespace, by anyone but root on the host
//   module  autoloading a kernel module, by anyone but root on the host
//   netfilter  messages of nft, iptables-nft and conntrack to the kernel,
//              by anyone but root on the host
//   tc      changing traffic control (tc), by anyone but root on the host
//   ulp     attaching another protocol to a TCP socket, by anyone but root on the host
//   sockopt socket options that servers rarely need, by anyone but root on the host
//   mptcp   opening an MPTCP socket, by anyone but root on the host
//   ipsec   IPsec (xfrm) settings, by anyone but root on the host
//   ipv6    IPv6 sockets (in a container only raw ones) and IPv6 routes, inside a user namespace of one's own
//   sysctl  writing a few settings in /proc/sys, by anyone but root on the host
//   packet  packet sockets (AF_PACKET, AF_XDP) and raw IPv4 sockets, inside a user namespace of one's own
//   link    making virtual network devices (bridge, veth, vlan and so on), inside a user namespace of one's own
//   gro     what turns on receive offload (GRO), inside a user namespace of one's own
//   tun     two rare settings of tun, inside a user namespace of one's own
//   chroot  entering a user namespace while in a chroot
//   pin     pinning one page of memory too often (direct I/O and the like), by anyone;
//           kills the program
//
// "Container" means a process in a PID namespace of its own. "Root on the host" is uid 0
// outside of containers and of user namespaces. It is never refused, except by pin.

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "lsm-guard.h"

#define EPERM 1
#define CAP_NET_ADMIN 12
#define NETLINK_ROUTE 0
#define NETLINK_NETFILTER 12
#define MAX_MSGS 64		/* in one send(); more are refused, not skipped */
#define EVENTS_PER_SEC 20	/* of each target: nobody must be able to flood the journal */

const volatile int mode[T_MAX];	/* set by the loader before load */

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);
} events SEC(".maps");

__u64 window[T_MAX], in_window[T_MAX];
__u64 dropped;

static __always_inline int in_container(void)
{
	struct task_struct *t = bpf_get_current_task_btf();

	return BPF_CORE_READ(t, thread_pid, level) > 0;
}

static __always_inline int may_report(int target)
{
	__u64 sec = bpf_ktime_get_ns() / 1000000000ULL;

	if (window[target] != sec) {	/* racy, but only the rate depends on it */
		window[target] = sec;
		in_window[target] = 0;
	}
	if (__sync_fetch_and_add(&in_window[target], 1) < EVENTS_PER_SEC)
		return 1;
	__sync_fetch_and_add(&dropped, 1);
	return 0;
}

/* report, and decide: 0 = allow, -EPERM = refuse */
static __always_inline int hit(int target, int container, const char *arg, __u32 msg)
{
	int m = mode[target];
	int refuse = m == M_ALL || (m == M_CONTAINER && container) || (m == M_HOST && !container);
	struct task_struct *t;
	struct lg_event *e;

	if (may_report(target)) {
		e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
		if (e) {
			t = bpf_get_current_task_btf();
			e->target = target;
			e->refused = refuse;
			e->pid = bpf_get_current_pid_tgid() >> 32;
			e->uid = (__u32)bpf_get_current_uid_gid();
			e->container = container;
			e->msg = msg;
			bpf_get_current_comm(e->comm, sizeof(e->comm));
			e->host[0] = 0;
			BPF_CORE_READ_STR_INTO(&e->host, t, nsproxy, uts_ns, name.nodename);
			e->arg[0] = 0;
			if (arg)
				bpf_probe_read_kernel_str(e->arg, sizeof(e->arg), arg);
			bpf_ringbuf_submit(e, 0);
		} else {
			__sync_fetch_and_add(&dropped, 1);
		}
	}
	return refuse ? -EPERM : 0;
}

/* A user namespace that is not the first one: whoever made it has rights in it. */
static __always_inline int own_userns(void)
{
	struct task_struct *t = bpf_get_current_task_btf();

	return BPF_CORE_READ(t, cred, user_ns, level) > 0;
}

static __always_inline int host_root(int container)
{
	return !container && (__u32)bpf_get_current_uid_gid() == 0 && !own_userns();
}

/* The arguments of this hook differ between kernel versions; none are used. */
SEC("lsm/perf_event_open")
int on_perf(void *ctx)
{
	int c = in_container();

	return host_root(c) ? 0 : hit(T_PERF, c, 0, 0);
}

SEC("lsm/userns_create")
int on_userns(void *ctx)
{
	int c = in_container();

	return host_root(c) ? 0 : hit(T_USERNS, c, 0, 0);
}

SEC("lsm/kernel_module_request")
int BPF_PROG(on_module, char *name)
{
	int c = in_container();

	return host_root(c) ? 0 : hit(T_MODULE, c, name, 0);
}

/* A network namespace that belongs to a user namespace of somebody's own. The caller need
 * not be in it: its owner has every right in it from outside too, on a socket or a tun
 * file that was opened inside and passed out. So look at what is used, not only at who
 * uses it. */
static __always_inline int own_net(struct sock *sk)
{
	return BPF_CORE_READ(sk, __sk_common.skc_net.net, user_ns, level) > 0;
}

static __always_inline int own_ns(struct sock *sk)
{
	return !host_root(in_container()) && (own_userns() || own_net(sk));
}

/* Rights in a user namespace do not count here: only root on the host may. In the first
 * user namespace the kernel itself refuses who has no CAP_NET_ADMIN
 * (netlink_net_capable checks the sender), so there is nothing to report. */
static __always_inline int no_concern(int container, struct sock *sk)
{
	if (host_root(container))
		return 1;
	return !own_userns() && !own_net(sk) &&
	       !(BPF_CORE_READ(bpf_get_current_task_btf(), cred, cap_effective.val) & (1ULL << CAP_NET_ADMIN));
}

SEC("lsm/netlink_send")
int BPF_PROG(on_netfilter, struct sock *sk, struct sk_buff *skb)
{
	int c;

	if (sk->sk_protocol != NETLINK_NETFILTER)
		return 0;
	c = in_container();
	return no_concern(c, sk) ? 0 : hit(T_NETFILTER, c, 0, 0);
}

/* the rtnetlink messages that change qdiscs, classes, filters, actions, chains */
static __always_inline int is_tc(__u16 t)
{
	return t == 36 || t == 37 || t == 40 || t == 41 || t == 44 || t == 45 ||
	       t == 48 || t == 49 || t == 100 || t == 101;
}

SEC("lsm/netlink_send")
int BPF_PROG(on_tc, struct sock *sk, struct sk_buff *skb)
{
	unsigned char *data;
	struct nlmsghdr h;
	__u32 left, step;
	int c, i;

	if (sk->sk_protocol != NETLINK_ROUTE)
		return 0;
	c = in_container();
	if (no_concern(c, sk))
		return 0;
	data = skb->data;
	left = skb->len;
	/* walk the messages as netlink_rcv_skb() does */
	for (i = 0; i < MAX_MSGS; i++) {
		if (left < sizeof(h))
			return 0;
		if (bpf_probe_read_kernel(&h, sizeof(h), data))
			break;
		if (h.nlmsg_len < sizeof(h) || h.nlmsg_len > left)
			return 0;
		if (is_tc(h.nlmsg_type))
			return hit(T_TC, c, 0, h.nlmsg_type);
		step = (h.nlmsg_len + 3) & ~3U;
		if (step >= left)
			return 0;
		data += step;
		left -= step;
	}
	return hit(T_TC, c, 0, 0);	/* could not see all of it */
}

/* The kernel has no limit for how often a page is pinned. One pin adds 1024 to the
 * reference count of a small page, so 2 million of them overflow it.
 * These functions cannot be refused from here. The program that pins such a page is
 * killed instead, which also gives its pins back. Nobody else is: what counts is the page
 * that this call pinned, not what others do. Nothing is remembered between calls.
 * Not an exact limit: a system call that is under way goes on until it returns or looks
 * for signals, and may pin more until then. So may calls that run at the same moment. */
#define PIN_CALL_MAX 1024	/* pages in one call; direct I/O asks for up to 256 */
const volatile __u64 pin_max;	/* pins of one page */
__u64 pin_call_peak;		/* for choosing the limit; racy */

static __always_inline int pin_ask(__u64 want)
{
	if (want > pin_call_peak)
		pin_call_peak = want;
	if (want > PIN_CALL_MAX && hit(T_PIN, in_container(), 0, want > 0xffffffff ? 0xffffffff : want))
		bpf_send_signal(9);
	return 0;
}

static __always_inline int pin_got(struct page **pages, long got)
{
	struct page *p, *last = 0;
	unsigned long head;
	int i;

	for (i = 0; i < PIN_CALL_MAX && i < got; i++) {
		if (bpf_probe_read_kernel(&p, sizeof(p), pages + i) || !p)
			return 0;
		if (p == last)
			continue;
		last = p;
		head = BPF_CORE_READ(p, compound_head);
		if (head & 1)		/* part of a larger one, which has the count */
			p = (struct page *)(head - 1);
		if ((__u32)BPF_CORE_READ(p, _refcount.counter) <= pin_max * 1024)
			continue;
		if (hit(T_PIN, in_container(), 0, 0))
			bpf_send_signal(9);
		return 0;
	}
	return 0;
}

SEC("fentry/pin_user_pages_fast")
int BPF_PROG(on_pin_fast, unsigned long start, int nr) { return pin_ask((__u32)nr); }
SEC("fentry/pin_user_pages")
int BPF_PROG(on_pin, unsigned long start, unsigned long nr) { return pin_ask(nr); }
SEC("fentry/pin_user_pages_remote")
int BPF_PROG(on_pin_remote, struct mm_struct *mm, unsigned long start, unsigned long nr)
{
	return pin_ask(nr);
}
SEC("fentry/pin_user_pages_unlocked")
int BPF_PROG(on_pin_unlocked, unsigned long start, unsigned long nr) { return pin_ask(nr); }

/* The argument "pages" may not be read directly, it is a pointer to pointers. */
static __always_inline int pin_end(void *ctx, int pages_arg, int short_ret)
{
	__u64 pages = 0, got = 0;

	if (bpf_get_func_arg(ctx, pages_arg, &pages) || bpf_get_func_ret(ctx, &got))
		return 0;
	return pin_got((struct page **)pages, short_ret ? (int)got : (long)got);
}

SEC("fexit/pin_user_pages_fast")	/* start, nr, flags, pages */
int got_pin_fast(void *ctx) { return pin_end(ctx, 3, 1); }
SEC("fexit/pin_user_pages")		/* start, nr, flags, pages */
int got_pin(void *ctx) { return pin_end(ctx, 3, 0); }
SEC("fexit/pin_user_pages_remote")	/* mm, start, nr, flags, pages, locked */
int got_pin_remote(void *ctx) { return pin_end(ctx, 4, 0); }
SEC("fexit/pin_user_pages_unlocked")	/* start, nr, pages, flags */
int got_pin_unlocked(void *ctx) { return pin_end(ctx, 2, 0); }

static __always_inline int bad_option(int level, int opt, int protocol)
{
	if (level == 1)		/* SOL_SOCKET */
		return opt == 51 || opt == 52 ||	/* SO_ATTACH_REUSEPORT_CBPF, _EBPF */
		       opt == 53 ||			/* SO_CNX_ADVICE */
		       opt == 60 ||			/* SO_ZEROCOPY */
		       (opt == 15 && (protocol == 17 || protocol == 136));	/* SO_REUSEPORT, UDP and UDP-Lite */
	/* IP_IPSEC_POLICY, IP_XFRM_POLICY, and the same for IPv6 */
	if ((level == 0 && (opt == 16 || opt == 17)) || (level == 41 && (opt == 34 || opt == 35)))
		return 1;
	if (level == 41 && opt == 27)	/* IPV6_JOIN_ANYCAST adds a route */
		return 1;
	/* IPPROTO_IP, IPPROTO_IPV6: multicast routing, MRT_BASE and up */
	return (level == 0 || level == 41) && opt >= 200 && opt <= 212;
}

SEC("lsm/socket_setsockopt")
int BPF_PROG(on_sockopt, struct socket *sock, int level, int opt)
{
	int c;

	if (!bad_option(level, opt, BPF_CORE_READ(sock, sk, sk_protocol)))
		return 0;
	c = in_container();
	/* name servers use SO_REUSEPORT: allow services on the host that were given
	 * the right to use low ports */
	if (level == 1 && opt == 15 && !c && !own_userns() &&
	    BPF_CORE_READ(bpf_get_current_task_btf(), cred, cap_effective.val) & (1ULL << 10))
		return 0;
	return host_root(c) ? 0 : hit(T_SOCKOPT, c, 0, level << 16 | opt);
}

/* TCP_ZEROCOPY_RECEIVE maps received data instead of copying it, and is asked for with
 * getsockopt(). */
SEC("lsm/socket_getsockopt")
int BPF_PROG(on_getsockopt, struct socket *sock, int level, int opt)
{
	int c;

	if (level != 6 || opt != 35)	/* IPPROTO_TCP */
		return 0;
	c = in_container();
	return host_root(c) ? 0 : hit(T_SOCKOPT, c, 0, level << 16 | opt);
}

/* TCP_ULP hands a TCP connection to another part of the kernel: espintcp (IPsec over
 * TCP), tls (kTLS), smc. The name is in the memory of the program, which can change it
 * after a check, so all of them are refused. */
SEC("lsm/socket_setsockopt")
int BPF_PROG(on_ulp, struct socket *sock, int level, int opt)
{
	int c;

	if (level != 6 || opt != 31)	/* IPPROTO_TCP, TCP_ULP */
		return 0;
	c = in_container();
	return host_root(c) ? 0 : hit(T_ULP, c, 0, 0);
}

/* The errors are those of a kernel without the protocol: programs fall back to others.
 * Sockets that the kernel opens itself count too: its path manager opens a listener when
 * it is told to over netlink, and runs as whoever asked. */
SEC("lsm/socket_create")
int BPF_PROG(on_mptcp, int family, int type, int protocol, int kern)
{
	int c;

	if (protocol != 262)	/* IPPROTO_MPTCP */
		return 0;
	c = in_container();
	return host_root(c) || !hit(T_MPTCP, c, 0, 0) ? 0 : -92;	/* ENOPROTOOPT */
}

SEC("lsm/socket_create")
int BPF_PROG(on_ipv6, int family, int type, int protocol, int kern)
{
	int c;

	if (kern || family != 10 || !own_userns())	/* AF_INET6 */
		return 0;
	/* In a container only SOCK_RAW: servers there listen on [::] by default. Outside,
	 * pasta has to find no IPv6 at all, or it fails when it may not set the routes. */
	c = in_container();
	if (c && type != 3)
		return 0;
	return hit(T_IPV6, c, 0, 0) ? -97 : 0;	/* EAFNOSUPPORT */
}

/* Settings that root in a network namespace of its own may change, and that some bugs
 * need: the memory for fragments, a TCP table of its own, moving requests between
 * listeners, turning IPv6 on again. Opening the file for writing is refused, not the value. */
static __always_inline int bad_sysctl(const char *n)
{
	return !bpf_strncmp(n, 32, "ipfrag_high_thresh") ||
	       !bpf_strncmp(n, 32, "ip6frag_high_thresh") ||
	       !bpf_strncmp(n, 32, "nf_conntrack_frag6_high_thresh") ||
	       !bpf_strncmp(n, 32, "tcp_child_ehash_entries") ||
	       !bpf_strncmp(n, 32, "tcp_migrate_req") ||
	       !bpf_strncmp(n, 32, "nf_hooks_lwtunnel") ||	/* one switch for the whole kernel */
	       !bpf_strncmp(n, 32, "disable_ipv6");
}

SEC("lsm/file_open")
int BPF_PROG(on_sysctl, struct file *file)
{
	char name[32] = {};
	int c;

	/* FMODE_WRITE, PROC_SUPER_MAGIC */
	if (!(file->f_mode & 2) || BPF_CORE_READ(file, f_inode, i_sb, s_magic) != 0x9fa0)
		return 0;
	bpf_probe_read_kernel_str(name, sizeof(name), BPF_CORE_READ(file, f_path.dentry, d_name.name));
	if (!bad_sysctl(name))
		return 0;
	c = in_container();
	return host_root(c) ? 0 : hit(T_SYSCTL, c, name, 0);
}

/* Elsewhere the kernel asks for CAP_NET_RAW itself. */
SEC("lsm/socket_create")
int BPF_PROG(on_packet, int family, int type, int protocol, int kern)
{
	/* AF_PACKET, AF_XDP; AF_INET with SOCK_RAW (IPv6 is with the target ipv6) */
	if (kern || (family != 17 && family != 44 && !(family == 2 && type == 3)) || !own_userns())
		return 0;
	return hit(T_PACKET, in_container(), 0, 0);
}

SEC("lsm/netlink_send")
int BPF_PROG(on_ipsec, struct sock *sk, struct sk_buff *skb)
{
	int c;

	if (sk->sk_protocol != 6)	/* NETLINK_XFRM */
		return 0;
	c = in_container();
	return no_concern(c, sk) ? 0 : hit(T_IPSEC, c, 0, 0);
}

/* 1 if a message has one of two types (and this family, if one is given), or if there
 * are too many to look at. Walks them as netlink_rcv_skb() does. */
static __always_inline int has_message(struct sk_buff *skb, __u16 a, __u16 b, __u8 family)
{
	unsigned char *data = skb->data;
	__u32 left = skb->len, step;
	struct nlmsghdr h;
	__u8 f;
	int i;

	for (i = 0; i < MAX_MSGS; i++) {
		if (left < sizeof(h))
			return 0;
		if (bpf_probe_read_kernel(&h, sizeof(h), data))
			return 1;
		if (h.nlmsg_len < sizeof(h) || h.nlmsg_len > left)
			return 0;
		if (h.nlmsg_type == a || h.nlmsg_type == b) {
			f = 0;
			bpf_probe_read_kernel(&f, 1, data + sizeof(h));
			if (!family || f == family || f >= 128)
				return 1;
		}
		step = (h.nlmsg_len + 3) & ~3U;
		if (step >= left)
			return 0;
		data += step;
		left -= step;
	}
	return 1;
}

SEC("lsm/netlink_send")
int BPF_PROG(on_route6, struct sock *sk, struct sk_buff *skb)
{
	if (sk->sk_protocol != NETLINK_ROUTE || !own_ns(sk))
		return 0;
	/* RTM_NEWROUTE, RTM_DELROUTE; 128 and up is multicast routing */
	return has_message(skb, 24, 25, 10) ? hit(T_IPV6, in_container(), 0, 0) : 0;
}

/* Does a message make a device? RTM_NEWLINK also changes devices, which pasta and others
 * need. The one that makes one says which kind, in the attribute IFLA_LINKINFO. */
static __always_inline int makes_link(struct sk_buff *skb)
{
	unsigned char *data = skb->data, *attr;
	__u32 left = skb->len, step, room;
	struct nlmsghdr h;
	struct nlattr a;
	int i, k;

	for (i = 0; i < 8; i++) {
		if (left < sizeof(h))
			return 0;
		if (bpf_probe_read_kernel(&h, sizeof(h), data))
			return 1;
		if (h.nlmsg_len < sizeof(h) || h.nlmsg_len > left)
			return 0;
		if (h.nlmsg_type == 16) {	/* RTM_NEWLINK, struct ifinfomsg */
			attr = data + 32;
			room = h.nlmsg_len > 32 ? h.nlmsg_len - 32 : 0;
			for (k = 0; k < 64 && room >= sizeof(a); k++) {
				barrier_var(k);	/* so that the verifier sees the loop end */
				if (bpf_probe_read_kernel(&a, sizeof(a), attr))
					return 1;
				if (a.nla_len < sizeof(a) || a.nla_len > room)
					break;
				if ((a.nla_type & 0x3fff) == 18)	/* IFLA_LINKINFO */
					return 1;
				step = (a.nla_len + 3) & ~3U;
				if (step >= room)
					break;
				attr += step;
				room -= step;
			}
			if (k == 64)
				return 1;	/* could not see all of it */
		}
		step = (h.nlmsg_len + 3) & ~3U;
		if (step >= left)
			return 0;
		data += step;
		left -= step;
	}
	return 1;
}

SEC("lsm/netlink_send")
int BPF_PROG(on_link, struct sock *sk, struct sk_buff *skb)
{
	if (sk->sk_protocol != NETLINK_ROUTE || !own_ns(sk))
		return 0;
	return makes_link(skb) ? hit(T_LINK, in_container(), 0, 0) : 0;
}

/* Receive offload is turned on with ethtool, or by opening tun in NAPI mode.
 * ethtool has two ways in: an ioctl and a generic netlink family. What the ioctl asks
 * for is in the memory of the program, which can change it after a check, so all of it
 * is refused. */
const volatile __u64 ethtool_family;	/* address of ethtool_genl_family, set by the loader */

static __always_inline int file_type(struct file *file)
{
	return BPF_CORE_READ(file, f_inode, i_mode) & 0170000;
}

/* the socket of a file, if it is one */
static __always_inline struct sock *file_sock(struct file *file)
{
	return file_type(file) == 0140000 ? BPF_CORE_READ((struct socket *)file->private_data, sk) : 0;
}

static __always_inline int socket_ioctl(struct file *file, unsigned int cmd)
{
	/* the old ways to make a bridge or a vlan: SIOC[GS]IFBR, SIOCBRADDBR, SIOCBRADDIF, SIOCSIFVLAN */
	int link = cmd == 0x8940 || cmd == 0x8941 || cmd == 0x89a0 || cmd == 0x89a2 || cmd == 0x8983;
	struct sock *sk;

	/* SIOCETHTOOL, SIOCADDRT, SIOCDELRT */
	if (!link && cmd != 0x8946 && cmd != 0x890B && cmd != 0x890C)
		return 0;
	sk = file_sock(file);
	if (!sk || !own_ns(sk))
		return 0;
	if (link)
		return mode[T_LINK] ? hit(T_LINK, in_container(), 0, 0) : 0;
	if (cmd == 0x8946)
		return mode[T_GRO] ? hit(T_GRO, in_container(), 0, 0) : 0;
	/* not AF_INET: that one is for IPv4. Others may pass it on to an IPv6 socket (smc) */
	return mode[T_IPV6] && BPF_CORE_READ(sk, __sk_common.skc_family) != 2 ?
	       hit(T_IPV6, in_container(), 0, 0) : 0;
}

SEC("lsm/file_ioctl")
int BPF_PROG(on_ethtool, struct file *file, unsigned int cmd) { return socket_ioctl(file, cmd); }
SEC("lsm/file_ioctl_compat")
int BPF_PROG(on_ethtool32, struct file *file, unsigned int cmd) { return socket_ioctl(file, cmd); }

SEC("lsm/netlink_send")
int BPF_PROG(on_ethtool_nl, struct sock *sk, struct sk_buff *skb)
{
	int id;

	if (sk->sk_protocol != 16 || !own_ns(sk))	/* NETLINK_GENERIC */
		return 0;
	id = BPF_CORE_READ((struct genl_family *)ethtool_family, id);
	return has_message(skb, id, id, 0) ? hit(T_GRO, in_container(), 0, 0) : 0;
}

/* The mode of tun is asked for in the memory of the program as well. So let it have the
 * mode, and refuse to send anything through it: the kernel's own note of the mode
 * cannot be changed. If tun was not loaded when lsm-guard started, its structure is not
 * known, and sending is refused in any mode. */
struct tun_struct {
	unsigned int flags;
} __attribute__((preserve_access_index));
struct tun_file {
	struct sock sk;
	struct tun_struct *tun;
	bool napi_enabled;
} __attribute__((preserve_access_index));

/* /dev/net/tun, character device 10:200, in a namespace of one's own */
static __always_inline int own_tun(struct file *file)
{
	/* the socket is the first member of struct tun_file */
	return file_type(file) == 0020000 && BPF_CORE_READ(file, f_inode, i_rdev) == (10 << 20 | 200) &&
	       own_ns((struct sock *)file->private_data);
}

static __always_inline int writes_tun(struct file *file, int mask)
{
	return (mask & 2) && own_tun(file);
}

SEC("lsm/file_permission")
int BPF_PROG(on_tun, struct file *file, int mask)
{
	struct tun_file *tun;

	if (!writes_tun(file, mask))
		return 0;
	tun = file->private_data;
	/* not attached to a device yet: it may get the mode right after this */
	if (bpf_core_field_exists(tun->napi_enabled) && !BPF_CORE_READ(tun, napi_enabled) &&
	    BPF_CORE_READ(tun, tun))
		return 0;
	return hit(T_GRO, in_container(), 0, 0);
}

/* IFF_VNET_HDR: a header before each packet says how to cut it up, and which checksums are
 * missing. Made for virtual machines; pasta does without. */
SEC("lsm/file_permission")
int BPF_PROG(on_tun_header, struct file *file, int mask)
{
	struct tun_file *tun;

	if (!writes_tun(file, mask))
		return 0;
	tun = file->private_data;
	/* not attached yet: it may get the mode right after this */
	if (bpf_core_field_exists(tun->tun) && BPF_CORE_READ(tun, tun) &&
	    !(BPF_CORE_READ(tun, tun, flags) & 0x4000))
		return 0;
	return hit(T_TUN, in_container(), 0, 1);
}

/* tun takes packets of any size. The hook that can refuse a write is not told the size;
 * the function around it is: rw_verify_area() calls security_file_permission(). So note
 * the size there, and use it right after. By then the kernel has its own copy of the
 * size. What is written is still in the memory of the program, which can change it, so
 * there is no point in looking at that. */
const volatile __u64 tun_max;	/* 0: no limit */

struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, __u64);	/* size + 1, 0 if not known */
} tun_size SEC(".maps");

SEC("fentry/rw_verify_area")
int BPF_PROG(on_write_size, int rw, struct file *file, const loff_t *pos, size_t count)
{
	__u64 *size;

	if (rw != 1 || !writes_tun(file, 2))	/* WRITE */
		return 0;
	size = bpf_task_storage_get(&tun_size, bpf_get_current_task_btf(), 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (size)
		*size = count + 1;
	return 0;
}

SEC("lsm/file_permission")
int BPF_PROG(on_tun_size, struct file *file, int mask)
{
	__u64 *note, size = 0;

	if (!tun_max || !writes_tun(file, mask))
		return 0;
	note = bpf_task_storage_get(&tun_size, bpf_get_current_task_btf(), 0, 0);
	if (note) {
		size = *note;
		*note = 0;
	}
	if (size && size - 1 <= tun_max)
		return 0;
	/* ENOBUFS: pasta takes it for a lost packet, and ends at other errors */
	return hit(T_TUN, in_container(), 0, size > 0x7fffffff ? 0x7fffffff : size ? size - 1 : 0) ? -105 : 0;
}

/* Changing the link type of a tun device, and the size of the header before each packet.
 * The number of the request is enough, its argument is not looked at. */
static __always_inline int tun_setting(struct file *file, unsigned int cmd)
{
	if ((cmd != 0x400454cd && cmd != 0x400454d8) || !own_tun(file))
		return 0;	/* not TUNSETLINK, TUNSETVNETHDRSZ */
	return hit(T_TUN, in_container(), 0, cmd & 0xff);
}

SEC("lsm/file_ioctl")
int BPF_PROG(on_tunset, struct file *file, unsigned int cmd) { return tun_setting(file, cmd); }
SEC("lsm/file_ioctl_compat")
int BPF_PROG(on_tunset32, struct file *file, unsigned int cmd) { return tun_setting(file, cmd); }

/* Is the root directory of this task another one than that of its mount namespace?
 * Goes up from it as /proc/PID/root does (__prepend_path() in fs/d_path.c), from mount
 * to mount. That path is "/" only if every step starts at the top of a mount. Only who
 * may mount or chroot can change what is read here. */
static __always_inline int chrooted(void)
{
	struct task_struct *t = bpf_get_current_task_btf();
	struct dentry *dentry = BPF_CORE_READ(t, fs, root.dentry);
	struct vfsmount *root = BPF_CORE_READ(t, fs, root.mnt);
	struct mount *mnt = container_of(root, struct mount, mnt), *parent;
	int i;

	for (i = 0; i < 32; i++) {
		if (dentry != BPF_CORE_READ(mnt, mnt.mnt_root))
			return 1;
		parent = BPF_CORE_READ(mnt, mnt_parent);
		if (parent == mnt)	/* the top: of this namespace, or of something unmounted? */
			return mnt != BPF_CORE_READ(t, nsproxy, mnt_ns, root);
		dentry = BPF_CORE_READ(mnt, mnt_mountpoint);
		mnt = parent;
	}
	return 1;	/* too deep to tell */
}

/* setns() asks for CAP_SYS_ADMIN in the user namespace to enter. As in the fixed kernel,
 * who may chroot() anyway is not refused. */
SEC("lsm/capable")
int BPF_PROG(on_enter, const struct cred *cred, struct user_namespace *ns, int cap)
{
	if (cap != 21 || cred->user_ns == ns || cred->cap_effective.val & (1ULL << 18))
		return 0;
	if (!chrooted())
		return 0;
	return hit(T_CHROOT, in_container(), 0, 0);
}

char LICENSE[] SEC("license") = "GPL";
