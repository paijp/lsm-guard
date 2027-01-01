// SPDX-License-Identifier: GPL-2.0
// lsm-guard loader: attach the BPF LSM programs and log each hit to stdout
// (the journal, under systemd). Refusals also run the notify helper.
//
//   lsm-guard TARGET=MODE... [pinmax=N] [tunmax=N]
//     MODE: off | watch | block | blockall | blockcontainer | blockhost
//   lsm-guard release
//
// The programs are pinned, and go on refusing when this process ends; release removes
// them. What cannot be used (a mode that does not exist, a hook that this kernel does not
// have) is left out and reported as a problem. Everything else still works.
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
#include <stdarg.h>
#include <bpf/btf.h>
#include <bpf/libbpf.h>
#include "lsm-guard.h"
#include "lsm-guard.skel.h"

#define PINS   "/sys/fs/bpf/lsm-guard"
#define READY  "/run/lsm-guard.ready"
#define PROBLEMS "/run/lsm-guard.problems"
#define NOTIFY "/usr/local/lib/lsm-guard/notify"

static const char *const targets[T_MAX] = { "perf", "userns", "module", "netfilter", "tc", "pin",
	"sockopt", "mptcp", "ipsec", "ipv6", "gro", "chroot", "tun", "ulp", "packet", "sysctl" };
static const char *const modes[M_MAX] = { "off", "watch", "blockall", "blockcontainer", "blockhost" };
static volatile sig_atomic_t stop;
static unsigned long long pinmax = 100000, tunmax;

static void on_signal(int sig) { (void)sig; stop = 1; }

/* No arguments from the event: notify reads the journal. It limits the mail;
 * the limit here only keeps a flood of refusals from becoming one of forks. */
static void notify(const char *what)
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
		execl(NOTIFY, NOTIFY, what, (char *)NULL);
		_exit(127);
	}
}

/* something does not work as it was set: into the log, make status, and a mail */
static int problem_count;
static void __attribute__((format(printf, 1, 2))) problem(const char *fmt, ...)
{
	char text[300];
	va_list ap;
	FILE *f;

	va_start(ap, fmt);
	vsnprintf(text, sizeof(text), fmt, ap);
	va_end(ap);
	printf("LSM-GUARD problem: %s\n", text);
	f = fopen(PROBLEMS, problem_count++ ? "a" : "w");
	if (f) {
		fprintf(f, "%s\n", text);
		fclose(f);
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
		printf(e.msg ? " asked=%u" : " pins-of-one-page=too-many", e.msg);
	putchar('\n');
	if (e.refused)
		notify("hit");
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
static unsigned long long need(const char *what, const char *target, int *mode)
{
	unsigned long long addr = ksym(what);

	if (!addr) {
		problem("%s=off: this kernel has no %s", target, what);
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

/* "block" means what it meant in v0.2.0: containers only for userns and module. */
static int mode_of(int target, const char *name)
{
	int m;

	if (!strcmp(name, "block"))
		return target == T_USERNS || target == T_MODULE ? M_CONTAINER : M_ALL;
	for (m = 0; m < M_MAX; m++)
		if (!strcmp(name, modes[m]))
			return m;
	return -1;
}

static int number(const char *s, unsigned long long low, unsigned long long high, unsigned long long *to)
{
	unsigned long long n;
	char *end;

	errno = 0;
	n = strtoull(s, &end, 10);
	if (*s < '0' || *s > '9' || *end || errno || n < low || n > high)
		return -1;
	*to = n;
	return 0;
}

/* One wrong word must not turn everything off: use watch or the default instead. */
static void parse(int argc, char **argv, int *mode)
{
	int i, t;

	/* leave argv alone: selftest.sh reads the modes from it */
	for (i = 1; i < argc; i++) {
		const char *eq = strchr(argv[i], '=');
		size_t len = eq ? (size_t)(eq - argv[i]) : 0;

		if (len == 6 && !strncmp(argv[i], "pinmax", 6)) {
			if (number(eq + 1, 1, 500000, &pinmax))
				problem("PINMAX must be 1 to 500000, using %llu", pinmax);
			continue;
		}
		if (len == 6 && !strncmp(argv[i], "tunmax", 6)) {
			if (strcmp(eq + 1, "0") && number(eq + 1, 1514, 1000000, &tunmax))
				problem("TUNMAX must be 0 or 1514 to 1000000, using 0: no limit");
			continue;
		}
		for (t = 0; t < T_MAX; t++)
			if (len && strlen(targets[t]) == len && !strncmp(argv[i], targets[t], len))
				break;
		if (t == T_MAX) {
			problem("not understood: %.40s", argv[i]);
			continue;
		}
		mode[t] = mode_of(t, eq + 1);
		if (mode[t] < 0) {
			problem("%s has no mode \"%.20s\", using watch", targets[t], eq + 1);
			mode[t] = M_WATCH;
		}
	}
}

/* which targets a program serves */
static const struct { const char *prog; int a, b; } uses[] = {
	{ "on_perf", T_PERF, -1 }, { "on_userns", T_USERNS, -1 }, { "on_module", T_MODULE, -1 },
	{ "on_netfilter", T_NETFILTER, -1 }, { "on_tc", T_TC, -1 },
	{ "on_pin", T_PIN, -1 }, { "on_pin_fast", T_PIN, -1 }, { "on_pin_remote", T_PIN, -1 },
	{ "on_pin_unlocked", T_PIN, -1 }, { "got_pin", T_PIN, -1 }, { "got_pin_fast", T_PIN, -1 },
	{ "got_pin_remote", T_PIN, -1 }, { "got_pin_unlocked", T_PIN, -1 },
	{ "on_sockopt", T_SOCKOPT, -1 }, { "on_getsockopt", T_SOCKOPT, -1 },
	{ "on_mptcp", T_MPTCP, -1 }, { "on_ipsec", T_IPSEC, -1 },
	{ "on_ipv6", T_IPV6, -1 }, { "on_route6", T_IPV6, -1 },
	{ "on_ethtool", T_GRO, T_IPV6 }, { "on_ethtool32", T_GRO, T_IPV6 },
	{ "on_ethtool_nl", T_GRO, -1 }, { "on_tun", T_GRO, -1 }, { "on_enter", T_CHROOT, -1 },
	{ "on_tunset", T_TUN, -1 }, { "on_tunset32", T_TUN, -1 }, { "on_tun_header", T_TUN, -1 },
	{ "on_write_size", T_TUN, -1 }, { "on_tun_size", T_TUN, -1 },
	{ "on_ulp", T_ULP, -1 }, { "on_packet", T_PACKET, -1 }, { "on_sysctl", T_SYSCTL, -1 },
};

static int wanted(const char *prog, const int *mode)
{
	size_t i;

	/* these run at every read and write of every program: only if there is a limit */
	if (!tunmax && (!strcmp(prog, "on_write_size") || !strcmp(prog, "on_tun_size")))
		return 0;
	for (i = 0; i < sizeof(uses) / sizeof(uses[0]); i++)
		if (!strcmp(prog, uses[i].prog))
			return mode[uses[i].a] || (uses[i].b >= 0 && mode[uses[i].b]);
	return 0;
}

/* does this kernel have what the program hangs on? */
static int has_hook(const struct bpf_program *p)
{
	static struct btf *kernel;
	const char *sec = bpf_program__section_name(p), *hook = strchr(sec, '/');
	char name[128];

	if (!kernel)
		kernel = btf__load_vmlinux_btf();
	if (!kernel || !hook)
		return 1;	/* loading will tell */
	snprintf(name, sizeof(name), "%s%s", strncmp(sec, "lsm/", 4) ? "" : "bpf_lsm_", hook + 1);
	return btf__find_by_name_kind(kernel, name, BTF_KIND_FUNC) > 0;
}

static unsigned long long node_stat, ethtool_family;

/* open and load the programs for these modes; NULL if the kernel does not take them */
static struct lsm_guard_bpf *load(const int *mode, int tell)
{
	struct lsm_guard_bpf *skel = lsm_guard_bpf__open();
	struct bpf_program *p;
	int i, err;

	if (!skel)
		return NULL;
	skel->rodata->pin_max = pinmax;
	skel->rodata->node_stat = node_stat;
	skel->rodata->ethtool_family = ethtool_family;
	skel->rodata->tun_max = tunmax;
	for (i = 0; i < T_MAX; i++)
		skel->rodata->mode[i] = mode[i];
	bpf_object__for_each_program(p, skel->obj) {
		const char *name = bpf_program__name(p);
		int want = wanted(name, mode);

		if (want && !has_hook(p)) {
			if (tell)
				problem("%s left out: this kernel has no %s", name, bpf_program__section_name(p));
			want = 0;
		}
		bpf_program__set_autoload(p, want);
	}
	err = lsm_guard_bpf__load(skel);
	if (err) {
		lsm_guard_bpf__destroy(skel);
		errno = -err;
		return NULL;
	}
	return skel;
}

/* The kernel takes all programs or none. If it takes none, find the targets that it
 * does not like, and go on without those. */
static struct lsm_guard_bpf *load_what_works(int *mode)
{
	struct lsm_guard_bpf *skel = load(mode, 1);
	int one[T_MAX], t;

	if (skel)
		return skel;
	for (t = 0; t < T_MAX; t++) {
		if (!mode[t])
			continue;
		memset(one, 0, sizeof(one));
		one[t] = mode[t];
		skel = load(one, 0);
		if (!skel) {
			problem("%s=off: the kernel does not take its programs (%s)", targets[t], strerror(errno));
			mode[t] = M_OFF;
		}
		lsm_guard_bpf__destroy(skel);
	}
	return load(mode, 0);
}

static int attach(struct lsm_guard_bpf *skel)
{
	struct bpf_object_skeleton *s = skel->skeleton;
	int i, n = 0;

	for (i = 0; i < s->prog_cnt; i++) {
		struct bpf_program *p = *s->progs[i].prog;

		if (!bpf_program__autoload(p))
			continue;
		*s->progs[i].link = bpf_program__attach(p);
		if (*s->progs[i].link)
			n++;
		else
			problem("%s left out: cannot attach (%s)", s->progs[i].name, strerror(errno));
	}
	return n;
}

/* Without bpf in this list the programs load and attach, but are never called. */
static int bpf_lsm_on(void)
{
	char list[512] = ",", *nl;
	FILE *f = fopen("/sys/kernel/security/lsm", "r");

	if (!f) {
		problem("cannot read /sys/kernel/security/lsm: not sure that anything is refused");
		return 1;
	}
	if (!fgets(list + 1, sizeof(list) - 2, f))
		list[1] = 0;
	fclose(f);
	nl = strchr(list, '\n');
	if (nl)
		*nl = 0;
	strcat(list, ",");
	return strstr(list, ",bpf,") != NULL;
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
	if (argc < 2) {
		fprintf(stderr, "usage: lsm-guard TARGET=off|watch|block|blockall|blockcontainer|blockhost... "
			"[pinmax=1-500000] [tunmax=0|1514-] | release\n");
		return 2;
	}
	setvbuf(stdout, NULL, _IOLBF, 0);
	signal(SIGCHLD, SIG_IGN);	/* reap notify children */
	signal(SIGINT, on_signal);
	signal(SIGTERM, on_signal);
	unlink(READY);
	unlink(PROBLEMS);

	parse(argc, argv, mode);
	if (!bpf_lsm_on()) {
		problem("nothing can be refused: no bpf in /sys/kernel/security/lsm (kernel parameter lsm=)");
		return 1;
	}
	if (mode[T_PIN])
		node_stat = need("vm_node_stat", "pin", &mode[T_PIN]);
	if (mode[T_GRO])
		ethtool_family = need("ethtool_genl_family", "gro", &mode[T_GRO]);
	skel = load_what_works(mode);
	if (!skel) {
		problem("nothing is refused: cannot load (%s)", strerror(errno));
		return 1;
	}
	if (!attach(skel)) {
		problem("nothing is refused: no program is attached");
		err = 1;
		goto out;
	}
	err = pin_all(skel);
	if (err)	/* they still work, but only as long as this process */
		problem("cannot pin to " PINS " (%s): a restart leaves a gap, and the programs of before go on",
			strerror(-err));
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
	if (problem_count)
		notify("problem");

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
