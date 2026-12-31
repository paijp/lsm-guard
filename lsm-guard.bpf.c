// SPDX-License-Identifier: GPL-2.0
// lsm-guard: narrow the kernel surface that containers and unprivileged
// users can reach. Each target is off, watch (report) or block (EPERM):
//
//   perf    perf_event_open() by anyone but root on the host
//   userns  a new user namespace, from inside a container
//   module  autoloading a kernel module, on behalf of a container
//   netfilter  messages of nft, iptables-nft and conntrack to the kernel,
//              by anyone but root on the host
//   tc      changing traffic control (tc), by anyone but root on the host
//   pin     pinning pages of memory (direct I/O and the like) while too many are
//           pinned already; block kills the program
//
// "Container" means a process in a PID namespace of its own. Root in the
// initial PID namespace is never refused and never reported.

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
#define EVENTS_PER_SEC 50	/* a container must not be able to flood the journal */

const volatile int mode[T_MAX];	/* set by the loader before load */

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);
} events SEC(".maps");

__u64 window, in_window;
__u64 dropped;

static __always_inline int in_container(void)
{
	struct task_struct *t = bpf_get_current_task_btf();

	return BPF_CORE_READ(t, thread_pid, level) > 0;
}

static __always_inline int may_report(void)
{
	__u64 sec = bpf_ktime_get_ns() / 1000000000ULL;

	if (window != sec) {	/* racy, but only the rate depends on it */
		window = sec;
		in_window = 0;
	}
	if (__sync_fetch_and_add(&in_window, 1) < EVENTS_PER_SEC)
		return 1;
	__sync_fetch_and_add(&dropped, 1);
	return 0;
}

/* report, and decide: 0 = allow, -EPERM = refuse */
static __always_inline int hit(int target, int container, const char *arg, __u32 msg)
{
	int refuse = mode[target] == M_BLOCK;
	struct task_struct *t;
	struct lg_event *e;

	if (may_report()) {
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

/* The arguments of this hook differ between kernel versions; none are used. */
SEC("lsm/perf_event_open")
int on_perf(void *ctx)
{
	int c = in_container();

	if (!c && (__u32)bpf_get_current_uid_gid() == 0)
		return 0;
	return hit(T_PERF, c, 0, 0);
}

SEC("lsm/userns_create")
int on_userns(void *ctx)
{
	return in_container() ? hit(T_USERNS, 1, 0, 0) : 0;
}

SEC("lsm/kernel_module_request")
int BPF_PROG(on_module, char *name)
{
	return in_container() ? hit(T_MODULE, 1, name, 0) : 0;
}

/* Rights in a user namespace do not count here: only root on the host may.
 * Who has no CAP_NET_ADMIN in any namespace at this moment is refused by the
 * kernel itself (netlink_net_capable checks the sender), so there is nothing to
 * report. This holds when sending, not when opening the socket: that check is
 * skipped for messages with an explicit address. */
static __always_inline int no_concern(int container)
{
	struct task_struct *t = bpf_get_current_task_btf();

	if (!container && (__u32)bpf_get_current_uid_gid() == 0)
		return 1;
	return !(BPF_CORE_READ(t, cred, cap_effective.val) & (1ULL << CAP_NET_ADMIN));
}

SEC("lsm/netlink_send")
int BPF_PROG(on_netfilter, struct sock *sk, struct sk_buff *skb)
{
	int c;

	if (sk->sk_protocol != NETLINK_NETFILTER)
		return 0;
	c = in_container();
	return no_concern(c) ? 0 : hit(T_NETFILTER, c, 0, 0);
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
	if (no_concern(c))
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

/* Pages pinned now, in the whole machine: the kernel counts both sides. It has no
 * limit of its own. One pin adds 1024 to the reference count of a small page, so 2
 * million of them overflow it.
 * These functions cannot be refused from here. The program that wants to pin more is
 * killed instead, which also gives its pins back.
 * Not an exact limit: calls that start at the same moment do not see each other. That
 * is why one call is limited too: about 2000 of them would have to coincide. Nothing
 * is remembered between calls, so nothing can be left behind. */
#define PIN_CALL_MAX 1024	/* pages in one call; direct I/O asks for up to 256 */
const volatile __u64 node_stat;	/* address of vm_node_stat, set by the loader */
const volatile __u64 pin_max;
__u64 pin_peak, pin_call_peak;	/* for choosing the limits; racy */

static __always_inline int pinning(__u64 want)
{
	__s64 got = 0, back = 0, now;

	bpf_probe_read_kernel(&got, sizeof(got), (void *)(node_stat + 8 *
		bpf_core_enum_value(enum node_stat_item, NR_FOLL_PIN_ACQUIRED)));
	bpf_probe_read_kernel(&back, sizeof(back), (void *)(node_stat + 8 *
		bpf_core_enum_value(enum node_stat_item, NR_FOLL_PIN_RELEASED)));
	if (want > 0xffffffff)
		want = 0xffffffff;
	now = got - back + want;
	if (want > pin_call_peak)
		pin_call_peak = want;
	if (now > (__s64)pin_peak)
		pin_peak = now;
	if (want <= PIN_CALL_MAX && now <= (__s64)pin_max)
		return 0;
	if (hit(T_PIN, in_container(), 0, now > 0xffffffffLL ? 0xffffffff : now))
		bpf_send_signal(9);
	return 0;
}

SEC("fentry/pin_user_pages_fast")
int BPF_PROG(on_pin_fast, unsigned long start, int nr) { return pinning((__u32)nr); }
SEC("fentry/pin_user_pages")
int BPF_PROG(on_pin, unsigned long start, unsigned long nr) { return pinning(nr); }
SEC("fentry/pin_user_pages_remote")
int BPF_PROG(on_pin_remote, struct mm_struct *mm, unsigned long start, unsigned long nr)
{
	return pinning(nr);
}
SEC("fentry/pin_user_pages_unlocked")
int BPF_PROG(on_pin_unlocked, unsigned long start, unsigned long nr) { return pinning(nr); }

char LICENSE[] SEC("license") = "GPL";
