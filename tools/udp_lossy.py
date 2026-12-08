#!/usr/bin/env python3
"""UDP forwarder with one-way delay and random loss in each direction.

Default: 50 ms each way (100 ms RTT) and 5% loss each way. Listen on
127.0.0.1:9443 and forward to 127.0.0.1:443. One upstream socket per client
address, so a QUIC connection keeps a stable 4-tuple.

    python3 tools/udp_lossy.py [--listen HOST:PORT] [--upstream HOST:PORT]
                               [--delay-ms 50] [--loss 0.05]
"""

import argparse
import asyncio
import random


def parse_addr(s):
    host, port = s.rsplit(":", 1)
    return host, int(port)


class Stats:
    fwd = 0
    dropped = 0


class Upstream(asyncio.DatagramProtocol):
    def __init__(self, front, client, args, loop):
        self.front, self.client, self.args, self.loop = front, client, args, loop
        self.transport = None

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        relay(self.loop, self.args, lambda d=data: self.front.sendto(d, self.client))


class Front(asyncio.DatagramProtocol):
    def __init__(self, args, loop):
        self.args, self.loop = args, loop
        self.ups = {}
        self.transport = None

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        up = self.ups.get(addr)
        if up is None:
            up = Upstream(self.transport, addr, self.args, self.loop)
            self.ups[addr] = up
            self.loop.create_task(self.open(up))
            up.pending = [data]
            return
        if up.transport is None:
            up.pending.append(data)
            return
        relay(self.loop, self.args, lambda d=data: up.transport.sendto(d))

    async def open(self, up):
        await self.loop.create_datagram_endpoint(
            lambda: up, remote_addr=parse_addr(self.args.upstream)
        )
        for d in up.pending:
            relay(self.loop, self.args, lambda d=d: up.transport.sendto(d))
        up.pending = []


def relay(loop, args, send):
    if random.random() < args.loss:
        Stats.dropped += 1
        return
    Stats.fwd += 1
    loop.call_later(args.delay_ms / 1000.0, send)


async def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--listen", default="127.0.0.1:9443")
    ap.add_argument("--upstream", default="127.0.0.1:443")
    ap.add_argument("--delay-ms", type=float, default=50.0)
    ap.add_argument("--loss", type=float, default=0.05)
    args = ap.parse_args()
    loop = asyncio.get_running_loop()
    await loop.create_datagram_endpoint(
        lambda: Front(args, loop), local_addr=parse_addr(args.listen)
    )
    while True:
        await asyncio.sleep(10)
        print(f"forwarded {Stats.fwd} dropped {Stats.dropped}", flush=True)


if __name__ == "__main__":
    asyncio.run(main())
