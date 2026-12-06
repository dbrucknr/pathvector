#!/usr/bin/env python3
"""Processes, threads and BGP sockets of one lab node, and the host, for Prometheus.

    procmon.py --port 9101 --comm pathvectord --bgp-port 179
    procmon.py --port 50001 --comm Bgp-main --comm IpRib ... --bgp-port 179

Runs in a node's network namespace (containerlab `network-mode:
container:<node>`) with the host's /proc bound at /host/proc. On each scrape
it reads, and keeps nothing between scrapes:

  - every process named by --comm whose network namespace is this one (so
    that two labs on one host do not mix): CPU, RSS, context switches, open
    files, and CPU per thread, from /host/proc/<pid>/{stat,status,task/*/stat};
  - every TCP socket to or from --bgp-port in this namespace, from
    `ss -tmniH`: send and receive queues, socket memory, RTT, cwnd,
    retransmissions, bytes;
  - the host's CPU, load and memory, from /proc/stat, /proc/loadavg and
    /proc/meminfo, which a container shares with the host.

Why not node-exporter or process-exporter: neither reads a socket's queues,
and per-thread CPU of one process in another container needs the host's /proc
either way. One script in the image the lab already uses covers all three.
Lab only: no authentication.
"""

import argparse
import os
import re
import socket
import subprocess
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Server(ThreadingHTTPServer):
    """IPv6 and IPv4 on one socket."""

    address_family = socket.AF_INET6

    def server_bind(self):
        self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        super().server_bind()

HOST_PROC = "/host/proc"
TICK = os.sysconf("SC_CLK_TCK")
PAGE = os.sysconf("SC_PAGE_SIZE")


def esc(v):
    return str(v).replace("\\", "\\\\").replace('"', '\\"')


def find_pids(comms):
    """{pid: comm} of the processes named in `comms` in this network namespace."""
    mine = os.stat("/proc/self/ns/net").st_ino
    found = {}
    for name in os.listdir(HOST_PROC):
        if not name.isdigit():
            continue
        try:
            with open(f"{HOST_PROC}/{name}/comm") as f:
                comm = f.read().strip()
            if comm in comms and os.stat(f"{HOST_PROC}/{name}/ns/net").st_ino == mine:
                found[int(name)] = comm
        except OSError:
            continue
    return found


def stat_fields(path):
    with open(path) as f:
        s = f.read()
    # comm may hold spaces and parentheses: split after the last ')'.
    head, rest = s.rsplit(")", 1)
    comm = head.split("(", 1)[1]
    return comm, rest.split()


def process(pid, comm, out):
    p = f'comm="{esc(comm)}",pid="{pid}"'
    _, f = stat_fields(f"{HOST_PROC}/{pid}/stat")
    # Fields after ')': state=0 ... utime=11 stime=12 num_threads=17 rss=21.
    out.append(f'pv_lab_process_cpu_seconds_total{{{p},mode="user"}} {int(f[11]) / TICK}')
    out.append(f'pv_lab_process_cpu_seconds_total{{{p},mode="system"}} {int(f[12]) / TICK}')
    out.append(f"pv_lab_process_threads{{{p}}} {f[17]}")
    out.append(f"pv_lab_process_resident_bytes{{{p}}} {int(f[21]) * PAGE}")
    with open(f"{HOST_PROC}/{pid}/status") as fh:
        for line in fh:
            k, _, v = line.partition(":")
            v = v.split()
            if k == "VmHWM":
                out.append(f"pv_lab_process_resident_peak_bytes{{{p}}} {int(v[0]) * 1024}")
            elif k == "VmSize":
                out.append(f"pv_lab_process_virtual_bytes{{{p}}} {int(v[0]) * 1024}")
            elif k == "voluntary_ctxt_switches":
                out.append(f'pv_lab_process_context_switches_total{{{p},kind="voluntary"}} {v[0]}')
            elif k == "nonvoluntary_ctxt_switches":
                out.append(f'pv_lab_process_context_switches_total{{{p},kind="nonvoluntary"}} {v[0]}')
    try:
        fds = len(os.listdir(f"{HOST_PROC}/{pid}/fd"))
        out.append(f"pv_lab_process_open_fds{{{p}}} {fds}")
    except OSError:
        pass
    for tid in sorted(os.listdir(f"{HOST_PROC}/{pid}/task"), key=int):
        try:
            name, tf = stat_fields(f"{HOST_PROC}/{pid}/task/{tid}/stat")
        except OSError:
            continue  # the thread exited
        lab = f'{p},tid="{tid}",thread="{esc(name)}"'
        out.append(f'pv_lab_thread_cpu_seconds_total{{{lab},mode="user"}} {int(tf[11]) / TICK}')
        out.append(f'pv_lab_thread_cpu_seconds_total{{{lab},mode="system"}} {int(tf[12]) / TICK}')


SKMEM = {"r": "rmem_alloc", "rb": "rcvbuf", "t": "wmem_alloc", "tb": "sndbuf",
         "f": "fwd_alloc", "w": "wmem_queued", "o": "optmem", "bl": "backlog", "d": "drops"}
TCPINFO = {
    "rtt": None, "cwnd": "pv_lab_tcp_cwnd_segments", "unacked": "pv_lab_tcp_unacked_segments",
    "retrans": None, "bytes_sent": "pv_lab_tcp_bytes_sent_total",
    "bytes_acked": "pv_lab_tcp_bytes_acked_total", "bytes_received": "pv_lab_tcp_bytes_received_total",
    "notsent": "pv_lab_tcp_notsent_bytes", "segs_out": "pv_lab_tcp_segments_out_total",
    "segs_in": "pv_lab_tcp_segments_in_total", "busy": None, "rwnd_limited": None,
    "sndbuf_limited": None,
}


def sockets(port, out):
    try:
        text = subprocess.run(
            ["ss", "-tmniH", "state", "established",
             f"( sport = :{port} or dport = :{port} )"],
            capture_output=True, text=True, timeout=2).stdout
    except (OSError, subprocess.TimeoutExpired):
        return 0
    # One socket per line, possibly with its details on continuation lines.
    socks, cur = [], None
    for line in text.splitlines():
        if line and not line[0].isspace():
            cur = line.split()
            socks.append(cur)
        elif cur is not None:
            cur.extend(line.split())
    for s in socks:
        # Recv-Q Send-Q Local:Port Peer:Port ...
        lab = f'local="{esc(s[2])}",peer="{esc(s[3])}"'
        out.append(f"pv_lab_tcp_recv_queue_bytes{{{lab}}} {s[0]}")
        out.append(f"pv_lab_tcp_send_queue_bytes{{{lab}}} {s[1]}")
        # ss prints notsent only when it is not 0.
        if not any(tok.startswith("notsent:") for tok in s[4:]):
            out.append(f"pv_lab_tcp_notsent_bytes{{{lab}}} 0")
        for tok in s[4:]:
            m = re.match(r"skmem:\((.*)\)", tok)
            if m:
                for kv in m.group(1).split(","):
                    k = re.match(r"([a-z]+)(\d+)", kv)
                    if k and k.group(1) in SKMEM:
                        out.append(f'pv_lab_tcp_skmem_bytes{{{lab},field="{SKMEM[k.group(1)]}"}} {k.group(2)}')
                continue
            k, sep, v = tok.partition(":")
            if not sep or k not in TCPINFO:
                continue
            if k == "rtt":
                rtt, _, var = v.partition("/")
                out.append(f"pv_lab_tcp_rtt_seconds{{{lab}}} {float(rtt) / 1000}")
                out.append(f"pv_lab_tcp_rttvar_seconds{{{lab}}} {float(var or 0) / 1000}")
            elif k == "retrans":
                cur_r, _, total = v.partition("/")
                out.append(f"pv_lab_tcp_retrans_segments_total{{{lab}}} {total or cur_r}")
            elif k in ("busy", "rwnd_limited", "sndbuf_limited"):
                ms = re.match(r"(\d+)ms", v)
                if ms:
                    out.append(f'pv_lab_tcp_limited_seconds_total{{{lab},by="{k}"}} {int(ms.group(1)) / 1000}')
            elif re.fullmatch(r"\d+", v):
                out.append(f"{TCPINFO[k]}{{{lab}}} {v}")
    return len(socks)


def host(out):
    with open("/proc/stat") as f:
        cpu = f.readline().split()
    modes = ["user", "nice", "system", "idle", "iowait", "irq", "softirq", "steal"]
    for mode, v in zip(modes, cpu[1:]):
        out.append(f'pv_lab_host_cpu_seconds_total{{mode="{mode}"}} {int(v) / TICK}')
    out.append(f"pv_lab_host_cpus {os.cpu_count()}")
    with open("/proc/loadavg") as f:
        l1, l5, l15 = f.read().split()[:3]
    out.append(f'pv_lab_host_load{{window="1m"}} {l1}')
    out.append(f'pv_lab_host_load{{window="5m"}} {l5}')
    out.append(f'pv_lab_host_load{{window="15m"}} {l15}')
    with open("/proc/meminfo") as f:
        for line in f:
            k, _, v = line.partition(":")
            if k in ("MemTotal", "MemAvailable"):
                out.append(f'pv_lab_host_memory_bytes{{kind="{k}"}} {int(v.split()[0]) * 1024}')


def scrape(args):
    out = []
    pids = find_pids(set(args.comm))
    for comm in args.comm:
        n = sum(1 for c in pids.values() if c == comm)
        out.append(f'pv_lab_process_found{{comm="{esc(comm)}"}} {n}')
    for pid, comm in sorted(pids.items()):
        try:
            process(pid, comm, out)
        except OSError:
            pass  # exited mid-scrape
    out.append(f"pv_lab_tcp_sockets {sockets(args.bgp_port, out)}")
    host(out)
    # Each metric's series together, as the exposition format wants.
    out.sort(key=lambda line: re.split(r"[{ ]", line, maxsplit=1)[0])
    return "\n".join(out) + "\n"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=9101)
    ap.add_argument("--comm", action="append", required=True,
                    help="a process name, as in /proc/<pid>/comm; repeatable")
    ap.add_argument("--bgp-port", type=int, default=179)
    args = ap.parse_args()

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path != "/metrics":
                self.send_response(404)
                self.end_headers()
                return
            body = scrape(args).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; version=0.0.4")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_):
            pass

    Server(("::", args.port), Handler).serve_forever()


if __name__ == "__main__":
    main()
