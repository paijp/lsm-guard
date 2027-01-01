/* SPDX-License-Identifier: GPL-2.0 */
/* shared by lsm-guard.bpf.c and lsm-guard.c */
#ifndef LSM_GUARD_H
#define LSM_GUARD_H

enum { T_PERF, T_USERNS, T_MODULE, T_NETFILTER, T_TC, T_PIN, T_SOCKOPT, T_MPTCP,
       T_IPSEC, T_IPV6, T_GRO, T_CHROOT, T_TUN, T_ULP, T_PACKET, T_SYSCTL, T_LINK, T_MAX };
/* who is refused: everybody the target is about, only those in a container, only those
 * who are not in one */
enum { M_OFF, M_WATCH, M_ALL, M_CONTAINER, M_HOST, M_MAX };

struct lg_event {
	__u32 target;
	__u32 refused;
	__u32 pid;		/* in the host's PID namespace */
	__u32 uid;		/* in the host's user namespace */
	__u32 container;	/* 1: in a PID namespace of its own */
	__u32 msg;		/* T_TC: the rtnetlink message type; T_PIN: pages asked for, or 0: too many pins of one;
				 * T_SOCKOPT: level << 16 | option;
				 * T_TUN: the request, or the size if over 255 */
	char comm[16];
	char host[32];		/* UTS host name of the caller */
	char arg[56];		/* T_MODULE: the module asked for */
};

#endif
