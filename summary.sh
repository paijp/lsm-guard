#!/bin/sh
# Count the hits on stdin.
awk '
	{ sub(/ pid=[0-9]+/, "") }
	/ comm=\([^ ]*\)?( |$)/ {
		key = $2 " " $3; name = $0; sub(/.* comm=/, "", name); sub(/ .*/, "", name)
		host = $5; sub(/^host=/, "", host)
		n[key, name]++; if (!((key, name, host) in seen)) { seen[key, name, host]; hosts[key, name]++ }
		next
	}
	{ other[$0]++ }
	END {
		for (l in other) printf "1 %7d %s\n", other[l], l
		for (k in n) { split(k, p, SUBSEP); printf "2 %7d %s systemd starting %s on %d host(s)\n", n[k], p[1], p[2], hosts[k] }
	}' | sort -k1,1 -k2,2nr | sed 's/^[12] //' | grep . || echo "no hits"
