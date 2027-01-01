#!/bin/sh
# Try each target harmlessly and compare with what the running mode should do.
# No module is really loaded: the name asked for does not exist.
set -u
cd "$(dirname "$0")" || exit 1
[ -e /run/lsm-guard.ready ] || { echo "lsm-guard is not running"; exit 1; }
sleep 1	# after a restart the programs of before refuse a little longer
m() { tr '\0' '\n' <"/proc/$(systemctl show -p MainPID --value lsm-guard)/cmdline" | sed -n "s/^$1=//p"; }
for t in perf userns module netfilter tc pin sockopt mptcp ipsec ipv6 gro chroot tun ulp packet sysctl link; do
	case $(m $t) in off|watch|block|blockall|blockcontainer|blockhost) ;; *) echo "cannot read the mode of $t"; exit 1 ;; esac
done
bad=0
# check <what> <want: allowed|refused> <command...>
check() {
	what=$1 want=$2; shift 2
	note=$("$@" 2>&1 >/dev/null)
	rc=$?
	[ -z "${VERBOSE:-}" ] || [ -z "$note" ] || echo "     $(echo "$note" | tail -1)"
	case $rc in
	0) got=allowed ;;
	13) got=refused ;;
	77) printf 'skip %-36s cannot be tried here\n' "$what"; return ;;
	*) got="test failed, $rc" ;;
	esac
	[ "$got" = "$want" ] && r=OK || { r=FAIL; bad=1; }
	printf '%-4s %-36s %s (want %s)\n' "$r" "$what" "$got" "$want"
}
# want <target> <container|host>: what the mode says about somebody there
want() {
	case $(m "$1") in
	blockall) echo refused ;;
	blockcontainer) [ "$2" = container ] && echo refused || echo allowed ;;
	blockhost) [ "$2" = host ] && echo refused || echo allowed ;;
	block)	# as in v0.2.0
		case $1-$2 in userns-host|module-host) echo allowed ;; *) echo refused ;; esac ;;
	*) echo allowed ;;
	esac
}
ct() { unshare --pid --fork --mount-proc "$@"; }	# stands in for a container
# nobody must be able to read it, wherever this directory is
install -m 644 selftest-perf.py /run/lsm-guard-perf.py || exit 1
PERF="python3 /run/lsm-guard-perf.py"
install -m 644 selftest-netlink.py /run/lsm-guard-netlink.py || exit 1
NL="python3 /run/lsm-guard-netlink.py"
install -m 644 selftest-more.py /run/lsm-guard-more.py || exit 1
MORE="python3 /run/lsm-guard-more.py"
user() { runuser -u nobody -- "$@"; }
# Without user namespaces there is nothing to try for who would be in one.
user unshare -Ur true 2>/dev/null && NS=1 || { NS=; echo "no user namespaces for users here: those checks are skipped"; }
own() { [ "$NS" ] || return 77; runuser -u nobody -- unshare -Urn "$@"; }	# in namespaces of its own
pown() { [ "$NS" ] || return 77; runuser -u nobody -- unshare -Urnpf "$@"; }	# and in a PID namespace
outside() { [ "$NS" ] || return 77; user python3 /run/lsm-guard-outside.py "$@"; }
users() { [ "$NS" ] || return 77; "$@"; }		# as root, who needs the namespace of a user
unshare -U true 2>/dev/null && RNS=1 || RNS=
rns() { [ "$RNS" ] || return 77; "$@"; }
check "perf, host root" allowed $PERF
# Debian refuses this by itself when perf_event_paranoid is 3 or more; then
# only "block" says anything about lsm-guard, and not even that for sure.
if [ "$(cat /proc/sys/kernel/perf_event_paranoid)" -ge 3 ] && ! runuser -u nobody -- $PERF 2>/dev/null; then
	echo "skip perf, host user: refused, perhaps by perf_event_paranoid itself"
else
	check "perf, host user" "$(want perf host)" runuser -u nobody -- $PERF
fi
check "perf, container root" "$(want perf container)" ct $PERF
check "userns, host root" allowed rns $MORE userns
if [ "$RNS" ]; then
	check "userns, host user" "$(want userns host)" user $MORE userns
	check "userns, container root" "$(want userns container)" ct $MORE userns
fi
rm -f /run/lsm-guard-perf.py
for t in netfilter tc; do
	check "$t, host root" allowed $NL $t
	check "$t, host user without rights" allowed runuser -u nobody -- $NL $t
	check "$t, host user in a namespace" "$(want $t host)" own $NL $t
	check "$t, container root" "$(want $t container)" ct $NL $t
done
check "netfilter-late, container root" "$(want netfilter container)" ct $NL netfilter-late
check "netfilter-late, user in a namespace" "$(want netfilter host)" own $NL netfilter-late
for t in tc-second tc-many; do check "$t, container root" "$(want tc container)" ct $NL $t; done
check "other route messages, container" allowed ct $NL route
check "netfilter, host root in a namespace" "$(want netfilter host)" rns unshare -Urn $NL netfilter
unlink /run/lsm-guard-netlink.py
for t in zerocopy zerocopy-receive cnx-advice reuseport-udp reuseport-filter; do
	check "$t, host root" allowed $MORE $t
	check "$t, host user" "$(want sockopt host)" user $MORE $t
	check "$t, container root" "$(want sockopt container)" ct $MORE $t
done
check "ulp, host root" allowed $MORE ulp
check "ulp, host user" "$(want ulp host)" user $MORE ulp
check "ulp, container root" "$(want ulp container)" ct $MORE ulp
check "packet, host root" allowed $MORE packet
check "packet, user in a namespace" "$(want packet host)" own $MORE packet
check "raw4, host root" allowed $MORE raw4
check "raw4, user in a namespace" "$(want packet host)" own $MORE raw4
check "xdp, host root" allowed $MORE xdp
check "xdp, user in a namespace" "$(want packet host)" own $MORE xdp
for t in sysctl-frag sysctl-ehash sysctl-ipv6 sysctl-lwtunnel; do
	check "$t, host root" allowed $MORE $t
	check "$t, user in a namespace" "$(want sysctl host)" own $MORE $t
done
check "sysctl-other, user in a namespace" allowed own $MORE sysctl-other
check "reuseport-tcp, host user" allowed user $MORE reuseport-tcp
check "multicast, host root" allowed unshare -n $MORE multicast
if [ "$(want packet host)" = refused ]; then
	echo "skip multicast, user in a namespace: the raw socket for it is refused already"
else
	check "multicast, user in a namespace" "$(want sockopt host)" own $MORE multicast
fi
for t in link link-ioctl; do
	check "$t, host root" allowed unshare -n $MORE $t
	check "$t, user in a namespace" "$(want link host)" own $MORE $t
done
check "link-up, user in a namespace" allowed own $MORE link-up
check "route6-ioctl, host root" allowed unshare -n $MORE route6-ioctl
check "route6-ioctl, user in namespaces" "$(want ipv6 container)" pown $MORE route6-ioctl
check "multicast, container root" "$(want sockopt container)" ct unshare -n $MORE multicast
check "anycast, host root" allowed unshare -n $MORE anycast
check "anycast, user in namespaces" "$(want sockopt container)" pown $MORE anycast
check "mptcp, host root" allowed unshare -n $MORE mptcp
check "mptcp, user in a namespace" "$(want mptcp host)" own $MORE mptcp
check "mptcp-endpoint, host root" allowed unshare -n $MORE mptcp-endpoint
check "mptcp-endpoint, user in a namespace" "$(want mptcp host)" own $MORE mptcp-endpoint
check "ipsec, host root" allowed $MORE ipsec
check "ipsec, user in a namespace" "$(want ipsec host)" own $MORE ipsec
check "ipsec, container root" "$(want ipsec container)" ct $MORE ipsec
if $MORE ipv6; then
	[ "$(want ipv6 host)" = refused ] || check "multicast6, user in a namespace" "$(want sockopt host)" own $MORE multicast6
	check "ipv6, host user" allowed user $MORE ipv6
	check "ipv6, rootless container" allowed own unshare --pid --fork $MORE ipv6
	check "raw6, rootless container" "$(want ipv6 container)" own unshare --pid --fork $MORE raw6
	for t in ipv6 raw6 route6; do check "$t, user in a namespace" "$(want ipv6 host)" own $MORE $t; done
	check "route4, user in a namespace" allowed own $MORE route4
else
	echo "skip ipv6: this kernel runs without it"
fi
check "ethtool, host user" allowed user $MORE ethtool
for t in ethtool ethtool-netlink; do check "$t, user in a namespace" "$(want gro host)" own $MORE $t; done
if [ -d /sys/module/tun ]; then
	check "tun, user in a namespace" allowed own $MORE tun
	check "tun-napi, user in a namespace" "$(want gro host)" own $MORE tun-napi
	for t in tun-link tun-header; do
		check "$t, host root" allowed $MORE $t
		check "$t, user in a namespace" "$(want tun host)" own $MORE $t
	done
else
	echo "skip tun: not loaded"
fi
install -m 644 selftest-outside.py /run/lsm-guard-outside.py || exit 1
for t in netfilter:netfilter tc:tc ipsec:ipsec route6:ipv6 ethtool:gro ethtool-netlink:gro link:link; do
	check "${t%:*}, owner from outside" "$(want ${t#*:} host)" outside ${t%:*}
done
if [ -d /sys/module/tun ]; then
	check "tun-write, owner from outside" allowed outside tun-write
	check "tun-napi, owner from outside" "$(want gro host)" outside tun-napi
	for t in tun-vnet tun-link tun-header; do check "$t, owner from outside" "$(want tun host)" outside $t; done
	max=$(m tunmax)
	if [ "${max:-0}" -gt 0 ]; then
		check "tun, TUNMAX bytes" allowed outside tun-size $max
		check "tun, one byte more" "$(want tun host)" outside tun-size $((max + 1))
	else
		echo "skip TUNMAX: not set"
	fi
fi
unlink /run/lsm-guard-outside.py
check "enter a user namespace" allowed users $MORE enter
check "enter one from a chroot" "$(want chroot host)" users $MORE enter-chroot
unlink /run/lsm-guard-more.py
# An address family nobody has: socket() asks for net-pf-27 and fails either
# way, so look at the log instead of the result.
if [ "$(m module)" != off ]; then
	for who in container host; do
		[ "$(want module $who)" = refused ] && w=blocked || w=seen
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
install -m 644 selftest-pin.py /run/lsm-guard-pin.py || exit 1
if [ "$(m pinmax)" -lt 256 ]; then
	check "pin, one page too often, host root" "$(want pin host)" python3 /run/lsm-guard-pin.py one
	check "pin, one page too often, container" "$(want pin container)" ct python3 /run/lsm-guard-pin.py one
else
	echo "skip pin: needs a PINMAX below 256 for a moment (make set PINMAX=100)"
fi
check "pin, 256 pages once each" allowed user python3 /run/lsm-guard-pin.py apart
unlink /run/lsm-guard-pin.py
exit $bad
