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
#include <dirent.h>
#include <sys/stat.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/types.h>
#include <bpf/libbpf.h>
#include "lsm-guard.h"
#include "lsm-guard.skel.h"

#define PINS   "/sys/fs/bpf/lsm-guard"
#define READY  "/run/lsm-guard.ready"
#define NOTIFY "/usr/local/lib/lsm-guard/notify"

static const char *const targets[T_MAX] = { "perf", "userns", "module", "netfilter", "tc", "pin",
	"sockopt", "mptcp", "ipsec", "ipv6", "gro", "chroot", "tun", "ulp", "packet", "sysctl" };
static const char *const modes[] = { "off", "watch", "block" };
static volatile sig_atomic_t stop;
static unsigned long long pinmax = 100000, tunmax;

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
	if (e.target == T_SYSCTL)
		printf(" setting=%s", clean(e.arg, sizeof(e.arg)));
	if (e.target == T_TUN)
		printf(e.msg > 255 ? " size=%u" : " request=%u", e.msg);
	if (e.target == T_TC)
		printf(" msg=%u", e.msg);
	if (e.target == T_SOCKOPT)
		printf(" level=%u option=%u", e.msg >> 16, e.msg & 0xffff);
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

/* the same, but without it the target is off */
static unsigned long long need(const char *what, int *mode)
{
	unsigned long long addr = ksym(what);

	if (!addr) {
		fprintf(stderr, "%s not found, its target is off\n", what);
		*mode = M_OFF;
	}
	return addr;
}

/* remove all pinned programs but those in the directory keep; they stop when unpinned */
static void release(const char *keep)
{
	char dir[300], path[600];
	struct dirent *d, *f;
	DIR *top = opendir(PINS), *sub;

	while (top && (d = readdir(top))) {
		if (d->d_name[0] == '.' || (keep && !strcmp(d->d_name, keep)))
			continue;
		snprintf(dir, sizeof(dir), PINS "/%s", d->d_name);
		sub = opendir(dir);
		while (sub && (f = readdir(sub))) {
			if (f->d_name[0] == '.')
				continue;
			snprintf(path, sizeof(path), "%s/%s", dir, f->d_name);
			unlink(path);
		}
		if (sub)
			closedir(sub);
		rmdir(dir);
	}
	if (top)
		closedir(top);
	if (!keep)
		rmdir(PINS);
}

/* Pin the programs: they go on refusing when this process ends. Those of the process
 * before are only removed once these are in place, so a restart leaves no gap. */
static int pin_all(struct lsm_guard_bpf *skel)
{
	struct bpf_object_skeleton *s = skel->skeleton;
	char me[32], path[300];
	int i, err;

	snprintf(me, sizeof(me), "%lld-%d", (long long)time(NULL), getpid());
	snprintf(path, sizeof(path), PINS "/%s", me);
	mkdir(PINS, 0700);
	if (mkdir(path, 0700))
		return -errno;
	for (i = 0; i < s->prog_cnt; i++) {
		if (!*s->progs[i].link)
			continue;
		snprintf(path, sizeof(path), PINS "/%s/%s", me, s->progs[i].name);
		err = bpf_link__pin(*s->progs[i].link, path);
		if (err)
			return err;
	}
	release(me);
	return 0;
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
		if (len == 6 && !strncmp(argv[i], "tunmax", 6)) {
			char *end;

			tunmax = strtoull(eq + 1, &end, 10);
			if (*end || (tunmax && tunmax < 1514))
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

	if (argc == 2 && !strcmp(argv[1], "release")) {
		release(NULL);
		return 0;
	}
	if (parse(argc, argv, mode)) {
		fprintf(stderr, "usage: lsm-guard TARGET=off|watch|block... [pinmax=1-500000] [tunmax=0|1514-] | release\n");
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
	if (mode[T_PIN] != M_OFF) {
		skel->rodata->pin_max = pinmax;
		skel->rodata->node_stat = need("vm_node_stat", &mode[T_PIN]);
	}
	if (mode[T_GRO] != M_OFF)
		skel->rodata->ethtool_family = need("ethtool_genl_family", &mode[T_GRO]);
#define USE(prog, target) bpf_program__set_autoload(skel->progs.prog, mode[target] != M_OFF)
	USE(on_perf, T_PERF);
	USE(on_userns, T_USERNS);
	USE(on_module, T_MODULE);
	USE(on_netfilter, T_NETFILTER);
	USE(on_tc, T_TC);
	USE(on_pin, T_PIN);
	USE(on_pin_fast, T_PIN);
	USE(on_pin_remote, T_PIN);
	USE(on_pin_unlocked, T_PIN);
	USE(on_sockopt, T_SOCKOPT);
	USE(on_getsockopt, T_SOCKOPT);
	USE(on_mptcp, T_MPTCP);
	USE(on_ipsec, T_IPSEC);
	USE(on_ipv6, T_IPV6);
	USE(on_route6, T_IPV6);
	/* these two serve both targets */
	bpf_program__set_autoload(skel->progs.on_ethtool, mode[T_GRO] || mode[T_IPV6]);
	bpf_program__set_autoload(skel->progs.on_ethtool32, mode[T_GRO] || mode[T_IPV6]);
	USE(on_ethtool_nl, T_GRO);
	USE(on_tun, T_GRO);
	USE(on_enter, T_CHROOT);
	USE(on_tunset, T_TUN);
	USE(on_tunset32, T_TUN);
	/* these run at every read and write of every program: only if there is a limit */
	bpf_program__set_autoload(skel->progs.on_write_size, mode[T_TUN] && tunmax);
	bpf_program__set_autoload(skel->progs.on_tun_size, mode[T_TUN] && tunmax);
	USE(on_tun_header, T_TUN);
	skel->rodata->tun_max = tunmax;
	USE(on_ulp, T_ULP);
	USE(on_packet, T_PACKET);
	USE(on_sysctl, T_SYSCTL);
	for (i = 0; i < T_MAX; i++)
		skel->rodata->mode[i] = mode[i];
	err = lsm_guard_bpf__load(skel);
	if (!err)
		err = lsm_guard_bpf__attach(skel);
	if (err) {
		fprintf(stderr, "load/attach failed: %d (is 'bpf' in /sys/kernel/security/lsm?)\n", err);
		goto out;
	}
	err = pin_all(skel);
	if (err)	/* they still work, but only as long as this process */
		fprintf(stderr, "cannot pin to " PINS ": %d\n", err);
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
