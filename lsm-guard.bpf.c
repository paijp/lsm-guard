// SPDX-License-Identifier: GPL-2.0
// lsm-guard: narrow the kernel surface that containers and unprivileged
// users can reach. Each target is off, watch (report) or block (EPERM):
//
//   perf    perf_event_open() by anyone but root on the host
//   userns  a new user namespace, from inside a container
//   module  autoloading a kernel module, on behalf of a container
//
// "Container" means a process in a PID namespace of its own. Root in the
// initial PID namespace is never refused and never reported.

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "lsm-guard.h"

#define EPERM 1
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
static __always_inline int hit(int target, int container, const char *arg)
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
	return hit(T_PERF, c, 0);
}

SEC("lsm/userns_create")
int on_userns(void *ctx)
{
	return in_container() ? hit(T_USERNS, 1, 0) : 0;
}

SEC("lsm/kernel_module_request")
int BPF_PROG(on_module, char *name)
{
	return in_container() ? hit(T_MODULE, 1, name) : 0;
}

char LICENSE[] SEC("license") = "GPL";
