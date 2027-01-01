#!/bin/sh
# Try each target harmlessly and compare with what the running mode should do.
# No module is really loaded: the name asked for does not exist.
set -u
cd "$(dirname "$0")" || exit 1
[ -e /run/lsm-guard.ready ] || { echo "lsm-guard is not running"; exit 1; }
m() { tr '\0' '\n' <"/proc/$(systemctl show -p MainPID --value lsm-guard)/cmdline" | sed -n "s/^$1=//p"; }
for t in perf userns module netfilter tc sockopt mptcp ipsec ipv6 gro chroot tun ulp packet sysctl; do
	case $(m $t) in off|watch|block) ;; *) echo "cannot read the mode of $t"; exit 1 ;; esac
done
bad=0
# check <what> <want: allowed|refused> <command...>
check() {
	what=$1 want=$2; shift 2
	"$@" >/dev/null 2>&1
	rc=$?
	case $rc in
	0) got=allowed ;;
	13) got=refused ;;
	77) printf 'skip %-36s cannot be tried here\n' "$what"; return ;;
	*) got="test failed, $rc" ;;
	esac
	[ "$got" = "$want" ] && r=OK || { r=FAIL; bad=1; }
	printf '%-4s %-36s %s (want %s)\n' "$r" "$what" "$got" "$want"
}
want() { [ "$(m "$1")" = block ] && echo refused || echo allowed; }
ct() { unshare --pid --fork --mount-proc "$@"; }	# stands in for a container
# nobody must be able to read it, wherever this directory is
install -m 644 selftest-perf.py /run/lsm-guard-perf.py || exit 1
PERF="python3 /run/lsm-guard-perf.py"
install -m 644 selftest-netlink.py /run/lsm-guard-netlink.py || exit 1
NL="python3 /run/lsm-guard-netlink.py"
install -m 644 selftest-more.py /run/lsm-guard-more.py || exit 1
MORE="python3 /run/lsm-guard-more.py"
user() { runuser -u nobody -- "$@"; }
own() { runuser -u nobody -- unshare -Urn "$@"; }	# in namespaces of its own
pown() { runuser -u nobody -- unshare -Urnpf "$@"; }	# and in a PID namespace
check "perf, host root" allowed $PERF
# Debian refuses this by itself when perf_event_paranoid is 3 or more; then
# only "block" says anything about lsm-guard, and not even that for sure.
if [ "$(cat /proc/sys/kernel/perf_event_paranoid)" -ge 3 ] && ! runuser -u nobody -- $PERF 2>/dev/null; then
	echo "skip perf, host user: refused, perhaps by perf_event_paranoid itself"
else
	check "perf, host user" "$(want perf)" runuser -u nobody -- $PERF
fi
check "perf, container root" "$(want perf)" ct $PERF
check "userns, host root" allowed $MORE userns
check "userns, host user" allowed runuser -u nobody -- $MORE userns
check "userns, container root" "$(want userns)" ct $MORE userns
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
check "other route messages, container" allowed ct $NL route
check "netfilter, host root in a namespace" "$(want netfilter)" unshare -Urn $NL netfilter
unlink /run/lsm-guard-netlink.py
for t in zerocopy zerocopy-receive cnx-advice reuseport-udp reuseport-filter; do
	check "$t, host root" allowed $MORE $t
	check "$t, host user" "$(want sockopt)" user $MORE $t
	check "$t, container root" "$(want sockopt)" ct $MORE $t
done
check "ulp, host root" allowed $MORE ulp
check "ulp, host user" "$(want ulp)" user $MORE ulp
check "ulp, container root" "$(want ulp)" ct $MORE ulp
check "packet, host root" allowed $MORE packet
check "packet, user in a namespace" "$(want packet)" own $MORE packet
check "raw4, host root" allowed $MORE raw4
check "raw4, user in a namespace" "$(want packet)" own $MORE raw4
check "xdp, host root" allowed $MORE xdp
check "xdp, user in a namespace" "$(want packet)" own $MORE xdp
for t in sysctl-frag sysctl-ehash sysctl-ipv6; do
	check "$t, host root" allowed $MORE $t
	check "$t, user in a namespace" "$(want sysctl)" own $MORE $t
done
check "sysctl-other, user in a namespace" allowed own $MORE sysctl-other
check "reuseport-tcp, host user" allowed user $MORE reuseport-tcp
check "multicast, host root" allowed unshare -n $MORE multicast
check "multicast, user in a namespace" "$(want sockopt)" own $MORE multicast
check "route6-ioctl, host root" allowed unshare -n $MORE route6-ioctl
check "route6-ioctl, user in namespaces" "$(want ipv6)" pown $MORE route6-ioctl
check "anycast, host root" allowed unshare -n $MORE anycast
check "anycast, user in namespaces" "$(want sockopt)" pown $MORE anycast
check "mptcp, host root" allowed unshare -n $MORE mptcp
check "mptcp, user in a namespace" "$(want mptcp)" own $MORE mptcp
check "mptcp-endpoint, host root" allowed unshare -n $MORE mptcp-endpoint
check "mptcp-endpoint, user in a namespace" "$(want mptcp)" own $MORE mptcp-endpoint
check "ipsec, host root" allowed $MORE ipsec
check "ipsec, user in a namespace" "$(want ipsec)" own $MORE ipsec
check "ipsec, container root" "$(want ipsec)" ct $MORE ipsec
if $MORE ipv6; then
	check "multicast6, user in a namespace" "$([ "$(m ipv6)" = block ] && echo refused || want sockopt)" own $MORE multicast6
	check "ipv6, host user" allowed user $MORE ipv6
	check "ipv6, rootless container" allowed own unshare --pid --fork $MORE ipv6
	check "raw6, rootless container" "$(want ipv6)" own unshare --pid --fork $MORE raw6
	for t in ipv6 raw6 route6; do check "$t, user in a namespace" "$(want ipv6)" own $MORE $t; done
	check "route4, user in a namespace" allowed own $MORE route4
else
	echo "skip ipv6: this kernel runs without it"
fi
check "ethtool, host user" allowed user $MORE ethtool
for t in ethtool ethtool-netlink; do check "$t, user in a namespace" "$(want gro)" own $MORE $t; done
if [ -d /sys/module/tun ]; then
	check "tun, user in a namespace" allowed own $MORE tun
	check "tun-napi, user in a namespace" "$(want gro)" own $MORE tun-napi
	for t in tun-link tun-header; do
		check "$t, host root" allowed $MORE $t
		check "$t, user in a namespace" "$(want tun)" own $MORE $t
	done
else
	echo "skip tun: not loaded"
fi
install -m 644 selftest-outside.py /run/lsm-guard-outside.py || exit 1
OUT="python3 /run/lsm-guard-outside.py"
for t in netfilter:netfilter tc:tc ipsec:ipsec route6:ipv6 ethtool:gro ethtool-netlink:gro; do
	check "${t%:*}, owner from outside" "$(want ${t#*:})" user $OUT ${t%:*}
done
if [ -d /sys/module/tun ]; then
	check "tun-write, owner from outside" allowed user $OUT tun-write
	check "tun-napi, owner from outside" "$(want gro)" user $OUT tun-napi
	for t in tun-vnet tun-link tun-header; do check "$t, owner from outside" "$(want tun)" user $OUT $t; done
fi
unlink /run/lsm-guard-outside.py
check "enter a user namespace" allowed $MORE enter
check "enter one from a chroot" "$(want chroot)" $MORE enter-chroot
unlink /run/lsm-guard-more.py
# An address family nobody has: socket() asks for net-pf-27 and fails either
# way, so look at the log instead of the result.
if [ "$(m module)" != off ]; then
	[ "$(m module)" = block ] && w=blocked || w=seen
	for who in container host; do
		since=$(date '+%F %T')
		[ $who = container ] && run=ct || run=user
		$run python3 -c 'import socket
try: socket.socket(27, 3, 0)
except OSError: pass'
		sleep 2
		if journalctl -u lsm-guard -o cat --since "$since" | grep -q "$w module from=$who .*module=net-pf-27"; then r=OK; else r=FAIL; bad=1; fi
		printf '%-4s %-36s (want %s in the log)\n' "$r" "module, $who" "$w"
	done
fi
exit $bad
