# lsm-guard. Run as root on the host.
LIB  := /usr/local/lib/lsm-guard
UNIT := /etc/systemd/system
CONF := /etc/lsm-guard.conf
CLANG   ?= clang
BPFTOOL ?= bpftool
CFLAGS  ?= -O2 -Wall
ARCH := $(shell uname -m | sed 's/x86_64/x86/; s/aarch64/arm64/')

.DEFAULT_GOAL := help
.PHONY: off help deps build install set status log summary mailtest test uninstall clean

help:
	@printf "  make install                 build, and start with every target on watch\n"
	@printf "  make set PERF=block          change a mode, off|watch|block, of\n"
	@printf "                               PERF USERNS MODULE NETFILTER TC PIN\n"
	@printf "                               SOCKOPT MPTCP IPSEC IPV6 GRO CHROOT TUN ULP PACKET SYSCTL\n"
	@printf "  make set MAILTO=you@example  mail on a refusal (at most every 10 min)\n"
	@printf "                               and when the guard cannot run\n"
	@printf "  make status | log | summary  summary counts hits\n"
	@printf "  make test                    try each target harmlessly\n"
	@printf "  make mailtest                send a test mail to MAILTO\n"
	@printf "  make off                     stop, and allow everything again\n"
	@printf "  make uninstall\n"

deps:
	@missing=; \
	command -v $(CLANG) >/dev/null || missing="$$missing clang"; \
	command -v $(BPFTOOL) >/dev/null || missing="$$missing bpftool"; \
	command -v cc >/dev/null || missing="$$missing gcc"; \
	[ -f /usr/include/bpf/libbpf.h ] || missing="$$missing libbpf"; \
	[ -z "$$missing" ] || { \
	  if command -v dnf >/dev/null; then dnf -y --enablerepo=crb install clang bpftool gcc libbpf-devel; \
	  elif command -v apt-get >/dev/null; then apt-get install -y clang bpftool gcc libbpf-dev; \
	  else echo "install:$$missing"; exit 1; fi; }

build: lsm-guard

vmlinux.h:
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > $@
lsm-guard.bpf.o: lsm-guard.bpf.c lsm-guard.h vmlinux.h
	$(CLANG) -O2 -g -Wall -target bpf -D__TARGET_ARCH_$(ARCH) -I. -c $< -o $@
lsm-guard.skel.h: lsm-guard.bpf.o
	$(BPFTOOL) gen skeleton $< > $@
lsm-guard: lsm-guard.c lsm-guard.h lsm-guard.skel.h
	$(CC) $(CFLAGS) -I. $< -o $@ -lbpf

install:
	@[ -x lsm-guard ] || $(MAKE) --no-print-directory deps build
	install -D -m 755 lsm-guard $(LIB)/lsm-guard
	install -m 755 notify $(LIB)/notify
	install -m 644 lsm-guard.service lsm-guard-down.service $(UNIT)/
	[ -e $(CONF) ] || printf 'PERF=watch\nUSERNS=watch\nMODULE=watch\nNETFILTER=watch\nTC=watch\nPIN=watch\n' > $(CONF)
	systemctl daemon-reload
	systemctl enable lsm-guard.service
	systemctl restart lsm-guard.service
	@$(MAKE) --no-print-directory status

set:
	@for kv in $(foreach k,PERF USERNS MODULE NETFILTER TC PIN SOCKOPT MPTCP IPSEC IPV6 GRO CHROOT TUN ULP PACKET SYSCTL,$(if $($(k)),$(k)=$($(k)))); do \
	  case $$kv in *=off|*=watch|*=block) ;; *) echo "bad mode: $$kv"; exit 1 ;; esac; \
	  sed -i "/^$${kv%%=*}=/d" $(CONF); echo "$$kv" >> $(CONF); done
	@$(if $(PINMAX),sed -i '/^PINMAX=/d' $(CONF); echo 'PINMAX=$(PINMAX)' >> $(CONF))
	@$(if $(TUNMAX),sed -i '/^TUNMAX=/d' $(CONF); echo 'TUNMAX=$(TUNMAX)' >> $(CONF))
	@$(if $(MAILTO),sed -i '/^MAILTO=/d' $(CONF); echo 'MAILTO=$(MAILTO)' >> $(CONF))
	systemctl reset-failed lsm-guard.service 2>/dev/null || true
	systemctl restart lsm-guard.service
	@$(MAKE) --no-print-directory status

status:
	@grep -E '^(PERF|USERNS|MODULE|NETFILTER|TC|PIN|PINMAX|TUNMAX|SOCKOPT|MPTCP|IPSEC|IPV6|GRO|CHROOT|TUN|ULP|PACKET|SYSCTL|MAILTO)=' $(CONF)
	@echo "service: $$(systemctl is-active lsm-guard) $$([ -e /run/lsm-guard.ready ] && echo attached || echo 'NOT attached')"
	@echo "programs pinned in the kernel: $$(find /sys/fs/bpf/lsm-guard -type f 2>/dev/null | wc -l)"

log:
	@journalctl -u lsm-guard -o short-iso --no-pager | grep LSM-GUARD || true
# Sorted by text, so that blocked comes first and seen userns last: that is where
# systemd starting a service ends up, as comm=(name). Any program can call itself
# that, so nothing is merged or left out but the pid.
summary:
	@journalctl -u lsm-guard -o cat --no-pager | grep -E '^LSM-GUARD (seen|blocked) ' | \
		sed -E 's/ pid=[0-9]+//' | sort | uniq -c | grep . || echo "no hits"

mailtest:
	@$(LIB)/notify test && echo "handed to sendmail for $$(sed -n 's/^MAILTO=//p' $(CONF))"

test:
	@sh selftest.sh

# Stopping the service alone only ends the log and the mail.
off:
	systemctl stop lsm-guard.service
	$(LIB)/lsm-guard release
	@sleep 1	# the kernel lets go of them a little later

uninstall:
	-systemctl disable --now lsm-guard.service
	-$(LIB)/lsm-guard release
	rm -rf $(LIB) $(UNIT)/lsm-guard.service $(UNIT)/lsm-guard-down.service $(CONF) /run/lsm-guard.ready /run/lsm-guard.lastmail /run/lsm-guard.lastmail.down
	systemctl daemon-reload
clean:
	rm -f vmlinux.h lsm-guard.bpf.o lsm-guard.skel.h lsm-guard
