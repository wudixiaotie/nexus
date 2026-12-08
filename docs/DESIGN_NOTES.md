# Design notes

Comparison against quic-go (MIT), apernet/hysteria (MIT), sing-box (GPLv3, design only), and Xray-core (MPL-2.0). The question for each area is what pitfall the reference avoids, whether our difference is a bug or a better fit, and what we skip because we only speak VLESS+Reality+Vision on TCP and Hysteria2.

## QUIC send loop, pacer, ACKs

quic-go's connection loop has a few send modes (`SendAny`, `SendAck`, `SendPacingLimited`, PTO). Congestion or pacing blocks application data, but one ACK-only packet is still sent. The pacer's clock moves only when a packet is actually sent (`SentPacket`); `TimeUntilSend` is a deadline the loop arms, so a refused send neither burns the budget nor busy-spins. Bytes in flight count only ack-eliciting packets. A separate send queue is non-blocking because the same goroutine must keep reading, and because they batch with GSO.

We hit the bytes-in-flight pitfall. Pure ACKs were added to `in_flight` and never removed: the peer does not ACK an ACK, and PTO ignores non-eliciting packets. Once that sum passed the congestion window, data frames sat on the send queue (`peer_sent` stuck at the auth response, no error logged). A one-byte PING also failed header protection (the sample needs 16 bytes) and was put back forever.

Adopted, because those are bugs on any QUIC stack:

- Only ack-eliciting packets count as in flight.
- When the window or the pacer refuses data, emit one ACK-only packet and leave the STREAM frames queued.
- Pacer budget is "left at last real send, plus rate times time since then". A check does not move the clock. `time_until_send` arms the connection loop.
- Pad a packet to 4 bytes of payload so a lone PING can be sealed.

Skipped as overhead for two protocols and one UDP socket: GSO, ECN, and a cap on tracked packets in the tens of thousands. The connection task awaits a channel to the UDP writer. That blocks the connection only when the socket is behind, which is the backpressure we want. The writer is its own task. Putting `send_to` in the receive loop stopped the socket from being read whenever the send buffer filled, the kernel then dropped datagrams, and a lost Hysteria TCP response left that flow waiting forever. quic-go keeps the send path off the receive loop for the same reason. The socket buffers are raised to 4 MiB, which is also what Hysteria asks for; the kernel still caps them at `net.core.rmem_max` and `net.core.wmem_max`.

The fair-share pacer is ours, not quic-go's. Their pacer follows a bandwidth estimate (and inflates it by 5/4 so ACK jitter does not underfill the window). Our rate is configured. Estimating it again would fight the cap.

## Recovery and congestion control

quic-go puts loss time, PTO, idle, and pacing on one timer. The timer is the only thing that runs if the peer goes silent, which is how a lost tail gets a probe. Packet threshold is 3, time threshold is 9/8 RTT, PTO backs off, and persistent congestion collapses the window. The default controller is Cubic (or Reno) plus that pacer.

We already follow the RFC 9002 tests: packet threshold, time threshold, PTO with backoff, persistent congestion collapsing BBR to two segments, probes allowed past the window. The scan runs on a 25 ms tick that is always armed, plus the pacer deadline. A single precise timer would fire a few milliseconds sooner and needs a wheel. At our packet sizes that does not change correctness, so the tick stays.

BBR instead of Cubic is deliberate. Cubic treats loss as the signal to slow down. On this path the loss was a small UDP buffer, and cutting the window left flows stuck. BBR's rate and min-RTT model matched the measured path. We do not run Cubic beside it.

Skipped: ECN, path MTU probes, and per-path connection migration. One UDP socket, one path.

## Flow control

quic-go auto-tunes stream and connection windows up to a configured maximum and sends `MAX_DATA` / `MAX_STREAM_DATA` as data is read. Auto-tune exists because a general stack does not know the path bandwidth or the process memory budget, so it grows until the RTT says the window is large enough.

We size the window once from `bandwidth × assumed RTT`, capped by what the shared pool can reserve, and we only advertise a window after `reserve` succeeds. Windows slide forward and never shrink. New connections get a smaller initial window when the pool is tight; an existing connection is not raised above the window it already holds. Auto-tune would allocate past the 200 MiB ceiling, which is the failure mode the budget exists to prevent.

Client-initiated bidirectional streams (Hysteria's TCP streams, id divisible by 4) are limited by the peer's `initial_max_stream_data_bidi_remote` (transport parameter 0x06). Using bidi-local there advertises a limit the peer did not grant, or zero if the peer omitted it, and the response frame never leaves the queue. That match to RFC 9000 is adopted. quic-go's per-stream send queue and frame queue are not: one connection-level send queue is enough when each connection has a handful of streams.

## Brutal

Hysteria's Brutal is a token bucket at a declared rate. It does not cut the rate on loss, because the user already named the rate; loss is the path, not a request to go slower. The client sends `Hysteria-CC-RX` as its receive cap. The server's auth response sends the server's receive rate, which caps the client. In-flight data is still bounded by about a bandwidth-delay product so the first RTT cannot dump a megabyte into a small socket.

Adopted: Brutal when the client declares a positive rate; BBR otherwise; the auth response carries our ingress share as `Hysteria-CC-RX`; in-flight capped until an RTT sample exists, then about two delay products, clamped.

Different on purpose: the rate is `min(this connection's share of the configured down cap, the client's CC-RX)`. Hysteria assumes the process owns the link. The share's denominator is flows that currently have bytes to send, not every open session. It is read on each send, and a pacing sleep is at most 5 ms, so an idle or finished connection does not keep a slice and a straggler does not keep a deadline computed for a crowded pipe. The token bucket is the total. Freezing the share at auth time is how one early connection keeps the whole pipe.

Skipped: the client's bandwidth config as a second source of truth, and Brutal's optional congestion-control negotiation beyond the one header we already parse.

## Relay buffers and backpressure

sing-box (GPLv3; behavior only, no code copied) copies through a buffer pool and stops reading when the pool or the opposite writer cannot take more. The machinery is generic because the same copy loop serves many protocols. Xray's Vision path pads, then splices to a raw copy once the inner connection is known, because further padding is pure CPU.

Our old 3:1 QUIC:VLESS split was the wrong model. VLESS holds a few blocks per connection for the whole copy. QUIC holds credit for in-flight bytes. On loopback the QUIC credit is almost unused (the soak peaked at 5.9 MiB of a 46.9 MiB QUIC pool) while VLESS sat at 14.7 of 15.6 MiB. A fixed split starves the side with more connections.

Adopted shape, not their code: one shared block pool for the derived budget. Each side has a 15% floor so the other cannot take the last block. Either side may use the rest. `alloc_wait` registers the waiter (`Notify::enable`) before the allocation attempt. Without that, a block freed in the gap between "allocation failed" and "start waiting" is a lost wakeup, and the relay waits forever if nothing else is freed. QUIC windows are reservations against the same pool.

Skipped: a generic link abstraction, per-protocol buffer pools, and allocating a fresh buffer when the pool is empty. Refusal plus wait is the backpressure. The hard ceiling and the startup budget are unchanged.

## Reality and Vision

Xray pads the Reality handshake flight so the record sizes match a normal certificate chain, then runs Vision's padding state machine and switches the record layer to a raw copy (`CommandPaddingDirect`). The splice is the point: after the inner handshake, the bytes are opaque and padding only costs CPU and memory.

Adopted, under the MPL header already on `vision.rs`: the same padding commands, the direct-copy switch, and record sizes matched to the fallback flight (or a fixed target before a certificate exists). The relay writes Vision output into a pool block instead of allocating a `Vec` per chunk.

Skipped: uTLS fingerprint menus, XUDP, mux, and reverse proxy. The copy loop has two modes, Vision and raw. Extra branches there would be cost on every byte for protocols we do not speak.
