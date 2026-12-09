#!/usr/bin/env python3
"""UDP forwarder that applies netem-style impairments in both directions.

The test box kernel has no sch_netem, so this reproduces the netem model in
user space, per direction, as `tc qdisc add dev lo root netem ...` would
(on lo every packet passes the qdisc once, so both directions see it):

  --delay MS --jitter MS      per-packet delay, uniform in delay +/- jitter
                              (jitter reorders packets, as in netem)
  --reorder P --reorder-corr C
                              with probability P (correlated, netem's
                              get_crandom) a packet skips the delay and is
                              sent at once, overtaking the delayed ones
  --duplicate P               send a second copy
  --loss P                    random loss
  --gemodel p r 1-h 1-k       Gilbert-Elliott burst loss (netem "loss
                              gemodel"): good->bad p, bad->good r, loss
                              1-h in bad, 1-k in good

Counts are printed every 10 s: forwarded, dropped, duplicated, reordered.
"""

import argparse
import asyncio
import random


def parse_addr(s):
    host, port = s.rsplit(":", 1)
    return host, int(port)


class Stats:
    fwd = dropped = dup = reordered = 0


class Corr:
    """netem get_crandom: next = rand*(1-rho) + last*rho."""

    def __init__(self, rho):
        self.rho, self.last = rho, random.random()

    def __call__(self):
        v = random.random()
        if self.rho:
            v = v * (1 - self.rho) + self.last * self.rho
        self.last = v
        return v


class Dir:
    """One direction's impairment state."""

    def __init__(self, a):
        self.a = a
        self.reorder_rand = Corr(a.reorder_corr)
        self.bad = False

    def lost(self):
        a = self.a
        if a.gemodel:
            p, r, h1, k1 = a.gemodel
            if self.bad:
                if random.random() < r:
                    self.bad = False
            elif random.random() < p:
                self.bad = True
            return random.random() < (h1 if self.bad else k1)
        return random.random() < a.loss

    def relay(self, loop, send):
        a = self.a
        if self.lost():
            Stats.dropped += 1
            return
        copies = 1
        if a.duplicate and random.random() < a.duplicate:
            copies = 2
            Stats.dup += 1
        for _ in range(copies):
            Stats.fwd += 1
            if a.reorder and self.reorder_rand() < a.reorder:
                Stats.reordered += 1
                send()
                continue
            d = a.delay + (random.uniform(-a.jitter, a.jitter) if a.jitter else 0)
            loop.call_later(max(d, 0) / 1000.0, send)


class Upstream(asyncio.DatagramProtocol):
    def __init__(self, front, client, down, loop):
        self.front, self.client, self.down, self.loop = front, client, down, loop
        self.transport = None
        self.pending = []

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        self.down.relay(self.loop, lambda d=data: self.front.sendto(d, self.client))


class Front(asyncio.DatagramProtocol):
    def __init__(self, args, loop):
        self.args, self.loop = args, loop
        self.up_dir, self.down_dir = Dir(args), Dir(args)
        self.ups = {}

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        up = self.ups.get(addr)
        if up is None:
            up = Upstream(self.transport, addr, self.down_dir, self.loop)
            self.ups[addr] = up
            up.pending.append(data)
            self.loop.create_task(self.open(up))
            return
        if up.transport is None:
            up.pending.append(data)
            return
        self.up_dir.relay(self.loop, lambda d=data: up.transport.sendto(d))

    async def open(self, up):
        await self.loop.create_datagram_endpoint(
            lambda: up, remote_addr=parse_addr(self.args.upstream)
        )
        for d in up.pending:
            self.up_dir.relay(self.loop, lambda d=d: up.transport.sendto(d))
        up.pending = []


async def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--listen", default="127.0.0.1:9443")
    ap.add_argument("--upstream", default="127.0.0.1:443")
    ap.add_argument("--delay", type=float, default=0.0)
    ap.add_argument("--jitter", type=float, default=0.0)
    ap.add_argument("--reorder", type=float, default=0.0)
    ap.add_argument("--reorder-corr", type=float, default=0.0)
    ap.add_argument("--duplicate", type=float, default=0.0)
    ap.add_argument("--loss", type=float, default=0.0)
    ap.add_argument("--gemodel", type=float, nargs=4, default=None)
    args = ap.parse_args()
    loop = asyncio.get_running_loop()
    await loop.create_datagram_endpoint(
        lambda: Front(args, loop), local_addr=parse_addr(args.listen)
    )
    while True:
        await asyncio.sleep(10)
        print(
            f"forwarded {Stats.fwd} dropped {Stats.dropped} "
            f"duplicated {Stats.dup} reordered {Stats.reordered}",
            flush=True,
        )


if __name__ == "__main__":
    asyncio.run(main())
