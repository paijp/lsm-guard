#!/bin/sh
# Try each target harmlessly and compare with what the running mode should do.
# No module is really loaded: the name asked for does not exist.
set -u
cd "$(dirname "$0")" || exit 1
[ -e /run/lsm-guard.ready ] || { echo "lsm-guard is not running"; exit 1; }
m() { tr '\0' '\n' <"/proc/$(systemctl show -p MainPID --value lsm-guard)/cmdline" | sed -n "s/^$1=//p"; }
for t in perf userns module netfilter tc ulp; do
	case $(m $t) in off|watch|block) ;; *) echo "cannot read the mode of $t"; exit 1 ;; esac
done
bad=0
# check <what> <want: allowed|refused> <command...>
check() {
	what=$1 want=$2; shift 2
	if "$@" >/dev/null 2>&1; then got=allowed; else got=refused; fi
	[ "$got" = "$want" ] && r=OK || { r=FAIL; bad=1; }
	printf '%-4s %-34s %s (want %s)\n' "$r" "$what" "$got" "$want"
}
want() { [ "$(m "$1")" = block ] && echo refused || echo allowed; }
ct() { unshare --pid --fork --mount-proc "$@"; }	# stands in for a container
# nobody must be able to read it, wherever this directory is
install -m 644 selftest-perf.py /run/lsm-guard-perf.py || exit 1
PERF="python3 /run/lsm-guard-perf.py"
install -m 644 selftest-netlink.py /run/lsm-guard-netlink.py || exit 1
NL="python3 /run/lsm-guard-netlink.py"
check "perf, host root" allowed $PERF
# Debian refuses this by itself when perf_event_paranoid is 3 or more; then
# only "block" says anything about lsm-guard, and not even that for sure.
if [ "$(cat /proc/sys/kernel/perf_event_paranoid)" -ge 3 ] && ! runuser -u nobody -- $PERF 2>/dev/null; then
	echo "skip perf, host user: refused, perhaps by perf_event_paranoid itself"
else
	check "perf, host user" "$(want perf)" runuser -u nobody -- $PERF
fi
check "perf, container root" "$(want perf)" ct $PERF
check "userns, host root" allowed unshare -U true
check "userns, host user" allowed runuser -u nobody -- unshare -U true
check "userns, container root" "$(want userns)" ct unshare -U true
rm -f /run/lsm-guard-perf.py
for t in netfilter tc; do
	check "$t, host root" allowed $NL $t
	check "$t, host user without rights" allowed runuser -u nobody -- $NL $t
	check "$t, host user in a namespace" "$(want $t)" runuser -u nobody -- unshare -Urn $NL $t
	check "$t, container root" "$(want $t)" ct $NL $t
done
check "netfilter-late, container root" "$(want netfilter)" ct $NL netfilter-late
check "netfilter-late, user in a namespace" "$(want netfilter)" runuser -u nobody -- unshare -Urn $NL netfilter-late
for t in tc-second tc-many; do check "$t, container root" "$(want tc)" ct $NL $t; done
install -m 644 selftest-outside.py /run/lsm-guard-outside.py || exit 1
for t in netfilter tc; do check "$t, owner from outside" "$(want $t)" runuser -u nobody -- python3 /run/lsm-guard-outside.py $t; done
unlink /run/lsm-guard-outside.py
check "other route messages, container" allowed ct $NL route
unlink /run/lsm-guard-netlink.py
install -m 644 selftest-ulp.py /run/lsm-guard-ulp.py || exit 1
ULP="python3 /run/lsm-guard-ulp.py"
check "ulp, host root" allowed $ULP
check "ulp, host user" "$(want ulp)" runuser -u nobody -- $ULP
check "ulp, container root" "$(want ulp)" ct sh -c "ip link set lo up 2>/dev/null; $ULP"
unlink /run/lsm-guard-ulp.py
# An address family nobody has: socket() asks for net-pf-27 and fails either
# way, so look at the log instead of the result.
if [ "$(m module)" != off ]; then
	since=$(date '+%F %T')
	ct python3 -c 'import socket
try: socket.socket(27, 3, 0)
except OSError: pass'
	sleep 2
	[ "$(m module)" = block ] && w=blocked || w=seen
	if journalctl -u lsm-guard -o cat --since "$since" | grep -q "$w module .*module=net-pf-27"; then r=OK; else r=FAIL; bad=1; fi
	printf '%-4s %-34s (want %s in the log)\n' "$r" "module, container root" "$w"
fi
exit $bad
