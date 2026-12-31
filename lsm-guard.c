// SPDX-License-Identifier: GPL-2.0
// lsm-guard loader: attach the BPF LSM programs and log each hit to stdout
// (the journal, under systemd). Refusals also run the notify helper.
//
//   lsm-guard perf=MODE userns=MODE module=MODE netfilter=MODE tc=MODE
//             pin=MODE pinmax=N
//                                                   MODE: off | watch | block
//
// The programs stay attached only while this process runs.
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/types.h>
#include <bpf/libbpf.h>
#include "lsm-guard.h"
#include "lsm-guard.skel.h"

#define READY  "/run/lsm-guard.ready"
#define NOTIFY "/usr/local/lib/lsm-guard/notify"

static const char *const targets[T_MAX] = { "perf", "userns", "module", "netfilter", "tc", "pin" };
static const char *const modes[] = { "off", "watch", "block" };
static volatile sig_atomic_t stop;
static unsigned long long pinmax = 100000;

static void on_signal(int sig) { (void)sig; stop = 1; }

/* No arguments from the event: notify reads the journal. It limits the mail;
 * the limit here only keeps a flood of refusals from becoming one of forks. */
static void notify(void)
{
	static time_t last;
	time_t now = time(NULL);

	if (now == last || access(NOTIFY, X_OK))
		return;
	last = now;
	if (fork() == 0) {
		int fd = open("/dev/null", O_RDWR);

		if (fd >= 0) {
			dup2(fd, 0); dup2(fd, 1); dup2(fd, 2);
		}
		signal(SIGCHLD, SIG_DFL);	/* or sendmail cannot wait for its children */
		execl(NOTIFY, NOTIFY, "hit", (char *)NULL);
		_exit(127);
	}
}

/* the caller chooses these strings: keep one word of plain ASCII */
static const char *clean(char *s, size_t size)
{
	size_t i;

	s[size - 1] = 0;
	for (i = 0; s[i]; i++)
		if (s[i] <= ' ' || s[i] >= 127 || s[i] == '=')
			s[i] = '?';
	return s[0] ? s : "-";
}

static int on_event(void *ctx, void *data, size_t len)
{
	struct lg_event e;

	(void)ctx;
	if (len < sizeof(e))
		return 0;
	memcpy(&e, data, sizeof(e));
	if (e.target >= T_MAX)
		return 0;
	printf("LSM-GUARD %s %s from=%s host=%s uid=%u pid=%u comm=%s",
	       e.refused ? "blocked" : "seen", targets[e.target],
	       e.container ? "container" : "host", clean(e.host, sizeof(e.host)),
	       e.uid, e.pid, clean(e.comm, sizeof(e.comm)));
	if (e.target == T_MODULE)
		printf(" module=%s", clean(e.arg, sizeof(e.arg)));
	if (e.target == T_TC)
		printf(" msg=%u", e.msg);
	if (e.target == T_PIN)
		printf(" pinned+asked=%u", e.msg);
	putchar('\n');
	if (e.refused)
		notify();
	return 0;
}

/* the address of a kernel variable, 0 if it cannot be found */
static unsigned long long ksym(const char *want)
{
	char name[256];
	unsigned long long addr, found = 0;
	FILE *f = fopen("/proc/kallsyms", "r");

	while (f && fscanf(f, "%llx %*c %255s%*[^\n]", &addr, name) == 2)
		if (!strcmp(name, want)) {
			found = addr;
			break;
		}
	if (f)
		fclose(f);
	return found;
}

static int parse(int argc, char **argv, int *mode)
{
	int i, t, m;

	/* leave argv alone: ps and selftest.sh read the modes from it */
	for (i = 1; i < argc; i++) {
		const char *eq = strchr(argv[i], '=');
		size_t len;

		if (!eq)
			return -1;
		len = eq - argv[i];
		if (len == 6 && !strncmp(argv[i], "pinmax", 6)) {
			char *end;

			pinmax = strtoull(eq + 1, &end, 10);
			if (*end || pinmax < 1 || pinmax > 500000)
				return -1;
			continue;
		}
		for (t = 0; t < T_MAX; t++)
			if (strlen(targets[t]) == len && !strncmp(argv[i], targets[t], len))
				break;
		for (m = 0; m < 3 && strcmp(eq + 1, modes[m]); m++)
			;
		if (t == T_MAX || m == 3)
			return -1;
		mode[t] = m;
	}
	return argc > 1 ? 0 : -1;
}

int main(int argc, char **argv)
{
	struct lsm_guard_bpf *skel;
	struct ring_buffer *rb = NULL;
	int mode[T_MAX] = { M_OFF };
	unsigned long long told = 0;
	int err, i;

	if (parse(argc, argv, mode)) {
		fprintf(stderr, "usage: lsm-guard perf=MODE userns=MODE module=MODE netfilter=MODE tc=MODE pin=MODE pinmax=1-500000  (off|watch|block)\n");
		return 2;
	}
	setvbuf(stdout, NULL, _IOLBF, 0);
	signal(SIGCHLD, SIG_IGN);	/* reap notify children */
	signal(SIGINT, on_signal);
	signal(SIGTERM, on_signal);
	unlink(READY);

	skel = lsm_guard_bpf__open();
	if (!skel) {
		fprintf(stderr, "open failed: %s\n", strerror(errno));
		return 1;
	}
	for (i = 0; i < T_MAX; i++)
		skel->rodata->mode[i] = mode[i];
	bpf_program__set_autoload(skel->progs.on_perf, mode[T_PERF] != M_OFF);
	bpf_program__set_autoload(skel->progs.on_userns, mode[T_USERNS] != M_OFF);
	bpf_program__set_autoload(skel->progs.on_module, mode[T_MODULE] != M_OFF);
	bpf_program__set_autoload(skel->progs.on_netfilter, mode[T_NETFILTER] != M_OFF);
	bpf_program__set_autoload(skel->progs.on_tc, mode[T_TC] != M_OFF);
	if (mode[T_PIN] != M_OFF) {
		skel->rodata->pin_max = pinmax;
		skel->rodata->node_stat = ksym("vm_node_stat");
		if (!skel->rodata->node_stat) {
			fprintf(stderr, "pin: vm_node_stat not found, this target is off\n");
			mode[T_PIN] = M_OFF;
		}
	}
	bpf_program__set_autoload(skel->progs.on_pin, mode[T_PIN] != M_OFF);
	bpf_program__set_autoload(skel->progs.on_pin_fast, mode[T_PIN] != M_OFF);
	bpf_program__set_autoload(skel->progs.on_pin_remote, mode[T_PIN] != M_OFF);
	bpf_program__set_autoload(skel->progs.on_pin_unlocked, mode[T_PIN] != M_OFF);
	err = lsm_guard_bpf__load(skel);
	if (!err)
		err = lsm_guard_bpf__attach(skel);
	if (err) {
		fprintf(stderr, "load/attach failed: %d (is 'bpf' in /sys/kernel/security/lsm?)\n", err);
		goto out;
	}
	rb = ring_buffer__new(bpf_map__fd(skel->maps.events), on_event, NULL, NULL);
	if (!rb) {
		err = -errno;
		fprintf(stderr, "ring buffer failed: %s\n", strerror(errno));
		goto out;
	}
	printf("LSM-GUARD started");
	for (i = 0; i < T_MAX; i++)
		printf(" %s=%s", targets[i], modes[mode[i]]);
	putchar('\n');
	close(open(READY, O_WRONLY | O_CREAT | O_TRUNC, 0644));

	while (!stop) {
		err = ring_buffer__poll(rb, 1000);
		if (err < 0 && err != -EINTR) {
			fprintf(stderr, "poll failed: %d\n", err);
			break;
		}
		err = 0;
		if (skel->bss->dropped != told) {
			printf("LSM-GUARD unreported=%llu (too many hits)\n",
			       (unsigned long long)skel->bss->dropped - told);
			told = skel->bss->dropped;
		}
	}
	printf("LSM-GUARD stopped pin-peak=%llu pin-call-peak=%llu\n",
	       (unsigned long long)skel->bss->pin_peak,
	       (unsigned long long)skel->bss->pin_call_peak);
out:
	unlink(READY);
	ring_buffer__free(rb);
	lsm_guard_bpf__destroy(skel);
	return err ? 1 : 0;
}
