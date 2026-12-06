## 2026-12-06 (lab: live observability stack — `lab/observe`)

A containerlab topology that runs the cEOS block lab with Prometheus,
Grafana and gnmic beside it, so a scenario can be watched on one timeline and
kept afterwards. The lab collects:

- pathvectord's own metrics, scraped every second (no daemon change).
- Its per-thread CPU, RSS and BGP socket queues, from a small sidecar that
  reads `/proc` and `ss`, and the same for the router's EOS agents.
- Block and unblock latency, from `pathvector-lab probe-exporter`.
- The router's BGP session state and prefix counts, pushed over gNMI
  ON_CHANGE (agents' CPU and memory as 1 s SAMPLE) into Prometheus by remote
  write, with the router's timestamps.

It also ships a provisioned dashboard, `burst.py` to load routes and run
block/unblock bursts, and `export.sh` to snapshot a run. All images are
pinned by digest, UIs listen on 127.0.0.1 only, and credentials are lab-only.

`pathvector-lab probe-exporter` is new. It reads the probe sender's and
sink's logs as they grow, from a bind mount, so the sender's timeline never
travels the probed path. It reports `probe::block_window` and
`unblock_window` live, once each window is final. `pathvector-lab
probe-judge` judges the exported logs offline, by the same rule functions, so
the two agree on any logs. That includes a copy taken while the logs grow:
probes not final yet are counted as such, never as lost. `probe::Join` is
`probe::parse`'s join, a line at a time. What the exporter holds is bounded
by its retention horizon and the probes not final yet, not by how long a
window stays open: each window folds its final probes into a summary. A
rejected sink record is skipped and counted, never left to hold the
receipts behind it.
A mark is accepted only once `marks.log` holds it, and it belongs to the run
whose sender start line it was made under. A redeploy into the same
directory therefore never judges an earlier run's marks. An I/O error, an
unreadable `marks.log` or a malformed line is reported, not defaulted to
empty. Such a run is not judged (`pv_lab_probe_ready` 0, HTTP 503 with the
reason) until the file reads cleanly, which needs no restart.
