#!/usr/bin/env python3
"""Sequence-numbered UDP probe stream for the pathvector lab.

    probe.py send --rate 50 --port 9000 DST [DST ...]
    probe.py sink --port 9000 --tcp-port 9001

`send` sends one datagram to each destination per tick and prints one JSON
line per datagram: {"event": "sent", "dst", "seq", "t"}. A send that fails is
printed as {"event": "send_error", ...} and the stream goes on.

`sink` receives on every address of the host (IPv4 and IPv6) and prints one
JSON line per datagram: {"event": "recv", "dst", "seq", "t_sent", "t"}. It
also accepts and closes TCP connections on --tcp-port, for connect checks.

Times are seconds since the Unix epoch from the host clock, which every
container of the lab shares, so they compare with the runner's own times.
Both modes run until SIGTERM or SIGINT and then exit 0; any other exit is a
failure the runner reports. Output is flushed per line.
"""

import argparse
import json
import select
import signal
import socket
import sys
import time

stopping = False


def stop(_signum, _frame):
    global stopping
    stopping = True


def emit(record):
    sys.stdout.write(json.dumps(record, separators=(",", ":")) + "\n")
    sys.stdout.flush()


def send(args):
    socks = {}
    for dst in args.dst:
        family = socket.AF_INET6 if ":" in dst else socket.AF_INET
        if family not in socks:
            socks[family] = socket.socket(family, socket.SOCK_DGRAM)
    interval = 1.0 / args.rate
    seq = 0
    start = time.monotonic()
    emit({"event": "start", "rate": args.rate, "dsts": args.dst, "t": time.time()})
    while not stopping:
        for dst in args.dst:
            family = socket.AF_INET6 if ":" in dst else socket.AF_INET
            t = time.time()
            payload = json.dumps({"dst": dst, "seq": seq, "t": t}).encode()
            try:
                socks[family].sendto(payload, (dst, args.port))
                emit({"event": "sent", "dst": dst, "seq": seq, "t": t})
            except OSError as e:
                emit({"event": "send_error", "dst": dst, "seq": seq, "t": t, "error": str(e)})
        seq += 1
        # Fixed schedule, so a slow tick does not shift every later one.
        delay = start + seq * interval - time.monotonic()
        if delay > 0:
            time.sleep(delay)
    emit({"event": "stop", "t": time.time()})


def sink(args):
    udp = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    udp.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    udp.bind(("::", args.port))
    tcp = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    tcp.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    tcp.bind(("::", args.tcp_port))
    tcp.listen(16)
    emit({"event": "start", "port": args.port, "tcp_port": args.tcp_port, "t": time.time()})
    while not stopping:
        try:
            ready, _, _ = select.select([udp, tcp], [], [], 0.2)
        except InterruptedError:
            continue
        for s in ready:
            if s is udp:
                data, _addr = udp.recvfrom(2048)
                t = time.time()
                try:
                    p = json.loads(data)
                    emit({"event": "recv", "dst": p["dst"], "seq": p["seq"], "t_sent": p["t"], "t": t})
                except (ValueError, KeyError) as e:
                    emit({"event": "recv_garbage", "t": t, "error": str(e)})
            else:
                conn, addr = tcp.accept()
                emit({"event": "tcp_accept", "from": addr[0], "t": time.time()})
                conn.close()
    emit({"event": "stop", "t": time.time()})


def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="mode", required=True)
    s = sub.add_parser("send")
    s.add_argument("--rate", type=float, default=50.0)
    s.add_argument("--port", type=int, default=9000)
    s.add_argument("dst", nargs="+")
    k = sub.add_parser("sink")
    k.add_argument("--port", type=int, default=9000)
    k.add_argument("--tcp-port", type=int, default=9001)
    args = parser.parse_args()
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    if args.mode == "send":
        send(args)
    else:
        sink(args)


if __name__ == "__main__":
    main()
