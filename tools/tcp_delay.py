#!/usr/bin/env python3
"""TCP proxy that adds a fixed one-way delay in each direction.

Default is 50 ms each way (100 ms RTT): listen on 127.0.0.1:9453 and
connect to 127.0.0.1:9443. Bytes are queued with a deadline so the delay
is latency, not a per-chunk rate cap.

    python3 tools/tcp_delay.py [--listen HOST:PORT] [--upstream HOST:PORT] [--delay-ms 50]
"""

import argparse
import socket
import threading
import time


def parse_addr(s):
    host, port = s.rsplit(":", 1)
    return host, int(port)


def reader(src, queue, delay):
    try:
        while True:
            data = src.recv(16384)
            if not data:
                break
            queue.append((time.monotonic() + delay, data))
    except OSError:
        pass
    queue.append(None)


def writer(dst, queue):
    try:
        while True:
            if not queue:
                time.sleep(0.002)
                continue
            item = queue[0]
            if item is None:
                return
            when, data = item
            now = time.monotonic()
            if now < when:
                time.sleep(min(0.01, when - now))
                continue
            queue.pop(0)
            dst.sendall(data)
    except OSError:
        pass


def handle(client, upstream, delay):
    try:
        remote = socket.create_connection(upstream)
    except OSError:
        client.close()
        return
    queues = ([], [])
    threads = [
        threading.Thread(target=reader, args=(client, queues[0], delay), daemon=True),
        threading.Thread(target=writer, args=(remote, queues[0]), daemon=True),
        threading.Thread(target=reader, args=(remote, queues[1], delay), daemon=True),
        threading.Thread(target=writer, args=(client, queues[1]), daemon=True),
    ]
    for t in threads:
        t.start()
    threads[0].join()
    threads[2].join()
    client.close()
    remote.close()


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--listen", default="127.0.0.1:9453")
    p.add_argument("--upstream", default="127.0.0.1:9443")
    p.add_argument("--delay-ms", type=float, default=50.0)
    args = p.parse_args()
    listen = parse_addr(args.listen)
    upstream = parse_addr(args.upstream)
    delay = args.delay_ms / 1000.0
    sock = socket.socket()
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(listen)
    sock.listen(512)
    print(
        f"tcp delay {args.delay_ms:.0f}ms {args.listen} -> {args.upstream}",
        flush=True,
    )
    while True:
        client, _ = sock.accept()
        threading.Thread(
            target=handle, args=(client, upstream, delay), daemon=True
        ).start()


if __name__ == "__main__":
    main()
