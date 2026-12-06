#!/bin/sh
# The probe source: waits for containerlab to attach eth1, addresses it as the
# ceos-block lab's source, then sends probes to the target and the control in
# each family for as long as the lab runs. Its log (every datagram sent: dst,
# seq, send time) goes to /log/sent.log, a bind mount the probe exporter reads
# on the host: the sender's timeline reaches it out of band, never through
# the probed path.
set -eu
for _ in $(seq 1 300); do
    ip link show eth1 >/dev/null 2>&1 && break
    sleep 0.1
done
ip addr replace 192.0.2.130/25 dev eth1
ip -6 addr replace 2001:db8:300::2/64 dev eth1 nodad
ip link set eth1 up
ip route replace 203.0.113.0/24 via 192.0.2.129
ip -6 route replace 2001:db8:200::/64 via 2001:db8:300::1
# Each target is sent just before its control in every tick.
exec python3 /lab/probe.py send --rate "${PV_OBS_PROBE_RATE:-500}" \
    203.0.113.10 203.0.113.11 2001:db8:200::10 2001:db8:200::11 >/log/sent.log
