#!/bin/sh
# Packet captures of the router's speaker link (eth1) and destination link
# (eth3), written to /captures. Runs in the router's network namespace.
# Exits non-zero if either interface never appears or either tcpdump exits,
# so the runner can tell a dead capture from a quiet link.
set -eu
mkdir -p /captures
for _ in $(seq 1 300); do
    if ip link show eth1 >/dev/null 2>&1 && ip link show eth3 >/dev/null 2>&1; then
        break
    fi
    sleep 0.1
done
ip link show eth1 >/dev/null
ip link show eth3 >/dev/null
tcpdump -n -U -i eth1 -w /captures/speaker-link.pcap &
a=$!
tcpdump -n -U -i eth3 -w /captures/destination-link.pcap &
b=$!
# Either tcpdump exiting ends the container with a failure.
while kill -0 "$a" 2>/dev/null && kill -0 "$b" 2>/dev/null; do
    sleep 1
done
echo "capture: a tcpdump exited" >&2
exit 1
