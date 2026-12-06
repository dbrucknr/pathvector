#!/bin/sh
# Keeps a run's data after the lab is destroyed: a Prometheus TSDB snapshot
# (every series, as Prometheus stores it), the gnmic event log, the speaker's
# log, and the probe logs (run/: sent.log, recv.log, marks.log, which
# `pathvector-lab probe-judge --dir DIR/probe` judges offline), copied into
# DIR. Run it before `containerlab destroy`.
#
#     lab/observe/export.sh DIR
#
# Read the snapshot back with any Prometheus:
#     docker run --rm -p 127.0.0.1:9091:9090 -v "$DIR/prometheus:/prometheus" \
#         prom/prometheus --storage.tsdb.path=/prometheus --config.file=/dev/null
# or dump it as text (OpenMetrics, one sample per line) with promtool:
#     docker run --rm -u "$(id -u)" -v "$DIR/prometheus:/p" --entrypoint promtool \
#         prom/prometheus tsdb dump-openmetrics /p > "$DIR/series.om"
set -eu
dir=${1:?usage: export.sh DIR}
prom=${PV_OBS_PROMETHEUS_URL:-http://127.0.0.1:9090}
mkdir -p "$dir"
# Bounded: curl has no timeout of its own.
name=$(curl -fsS --connect-timeout 5 --max-time 120 -X POST "$prom/api/v1/admin/tsdb/snapshot" |
    sed -n 's/.*"name":"\([^"]*\)".*/\1/p')
[ -n "$name" ] || { echo "export.sh: no snapshot name from $prom" >&2; exit 1; }
docker cp "clab-pv-observe-prometheus:/prometheus/snapshots/$name" "$dir/prometheus"
# promtool's dump wants a WAL directory, which a snapshot does not have.
mkdir -p "$dir/prometheus/wal"
docker logs clab-pv-observe-gnmic > "$dir/gnmic-events.json" 2>&1
docker logs clab-pv-observe-speaker > "$dir/speaker.log" 2>&1
mkdir -p "$dir/probe"
# The logs may still grow: a copy is a snapshot, which probe-judge judges as
# far as it is final (as the exporter would then). The sink's log is copied
# first, so the sender's copy covers every receipt copied.
run="$(dirname "$0")/run"
for f in recv.log sent.log marks.log; do
    [ -e "$run/$f" ] && cp "$run/$f" "$dir/probe/"
done
echo "snapshot $name -> $dir/prometheus"
