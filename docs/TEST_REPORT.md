# Test report

Release binary: `cargo build --release` (x86_64, LTO, panic=abort).
Musl release binary: stripped static-pie ELF, 2.7 MiB.

## Status

| Item | Status | What was run |
| --- | --- | --- |
| Hy2 32/32 | done, tested | On the release server, five back-to-back runs of 32 concurrent Hysteria TCP curls were 32/32, 32/32, 32/32, 32/32, 32/32. |
| QUIC loss recovery and congestion | done, tested | RFC 9002 packet threshold, time threshold, PTO with backoff, and persistent congestion are unit tested. Default sender is BBR. A positive `Hysteria-CC-RX` selects Brutal. Throughput under loss is below. |
| Bulk soak | done, tested | 128 VLESS + 32 Hy2 sessions each downloaded 50 MiB. 160/160 finished on the previous build. The derived-budget rerun is below. |
| VLESS pool backpressure | done, tested | Relay buffers come from the VLESS pool. Exhaustion waits. Unit test `exhaustion_waits_instead_of_allocating`. |
| Bandwidth cap | done, tested | `nexus config set bandwidth`. 4 VLESS + 4 Hy2 at a 50 Mbit/s cap. Aggregate 48.71 Mbit/s (97% of the cap). |
| Derived memory | done, tested | Sizing unit tests for 700 MB/100 Mbit, 700 MB/1 Gbit, 2 GB/1 Gbit, a 256 MB cgroup, and an unset cgroup. Soak used the 1 Gbit plan, which matches the 700 MB case because the 200 MiB ceiling binds. |
| libFuzzer | done, tested | Seven `cargo fuzz` targets, each for 180 seconds, exit 0, no crash. Counts below. |
| Earlier interop and ACME | done, tested | Xray Reality+Vision curl, Hysteria TCP and UDP, HTTP/1.1 and HTTP/2 fallback, HTTP/3 404, Pebble issuance and renewal. Unchanged from the previous report. |

## Why 2 of 32 Hysteria curls timed out

Three bugs, all on the server:

1. The QUIC session queue held 8 slots and used `try_send`. Past that, the route was installed and the connection task was never spawned, so every later packet for that connection ID was discarded.
2. `emit` took STREAM frames off the send queue and, when the pacer refused the packet, did not put them back. Loss recovery then discarded the saved frames. A refused or lost response was gone, and curl waited until its timeout.
3. Retransmitted handshake CRYPTO was queued onto the application send path, so some clients aborted with `unexpected handshake message of type encryptedExtensions`.

Cold-starting 32 clients also failed until (3) was fixed. After the three fixes, the five runs above passed. A separate bulk-transfer bug (QUIC datagrams packed to about 8 KiB, which the peer drops) was fixed by keeping each packet under the advertised 1350-byte payload. That is what made multi-megabyte downloads move.

## Loss and delay

This kernel has no `sch_netem` qdisc (`tc qdisc add ... netem` returns "unknown qdisc"). The same conditions were applied in a single-threaded UDP forwarder: 50 ms delay in each direction (100 ms RTT) and an independent 5% drop in each direction. Official hysteria v2.6.3, 20 MiB download:

| Sender | Client config | Time | Goodput |
| --- | --- | ---: | ---: |
| Brutal | `bandwidth` 100 mbps (declares `Hysteria-CC-RX`) | 4.59 s | 36.5 Mbit/s |
| BBR | no bandwidth block | 4.64 s | 36.2 Mbit/s |

Both completed the 20 MiB object. The forwarder counted drops while the Brutal run was in progress, so the loss path was active.

## Soak RSS

`target/release/nexus`, 128 VLESS and 32 Hy2, 50 MiB each, all 160 finished.

| Measurement | KiB | MiB |
| --- | ---: | ---: |
| Peak RSS (50 ms sample) | 161388 | 157.6 |
| Peak RSS (VmHWM) | 161288 | 157.5 |
| RSS when the transfers finished | 73296 | 71.6 |
| RSS one minute later | 46688 | 45.6 |

QUIC pool high-water during the run was 32 MiB of the 48 MiB budget. The VLESS pool stayed under 16 KiB (the TCP relay uses short-lived buffers outside that pool). Neither budget was exceeded. The log has no `ERROR` line and the process was still running after the minute wait.

## libFuzzer

Ten `cargo fuzz` targets (nightly only for `fuzz/`; the main build is unchanged). Fork mode, `-rss_limit_mb=1024 -malloc_limit_mb=512 -timeout=10 -max_len=4096`, seeded from `fuzz/seeds/` (hex text; `cargo test write_fuzz_seeds -- --ignored` unpacks it into `fuzz/corpus/`). About 6.8 CPU-hours in total; every target ran until coverage stopped growing.

| Target | What it reaches | CPU time | Executions | Coverage |
| --- | --- | ---: | ---: | ---: |
| quic_conn | Stateful server connection: arbitrary datagram sequences, real and fuzzed ClientHellos, Handshake Finished, 1-RTT, key update, migration, timers, app writes. Checks datagram size, the 3x anti-amplification limit and bounded streams, ranges and CRYPTO buffer | 2.6 h | 3.8M | cov 5827 |
| quic_packet | Long and short headers, header protection, AEAD open; protect/open round trip | 35 min | 28M | cov 961 |
| quic_frames | Every frame type, varints, ACK ranges, CRYPTO/STREAM offsets; encode/re-parse round trip | 35 min | 62M | cov 519 |
| clienthello | TLS ClientHello parser (QUIC Initial and TCP) | 35 min | 401M | cov 394 |
| tcp_hello | Chunked TCP records, Reality auth, ALPN, TLS accept with decoy, VLESS header, Vision unpad | 35 min | 33M | cov 2093 |
| h3_qpack | HTTP/3 frames, QPACK, Hy2 auth headers | 20 min | 65M | cov 1602 |
| hpack | HPACK | 20 min | 13M | cov 1376 |
| hy2 | Hy2 TCP request, host:port, UDP message reassembly | 20 min | 24M | cov 398 |
| vless | VLESS header | 20 min | 181M | cov 154 |
| vision | Vision padding | 20 min | 111M | cov 96 |

One crash: `parse_ack` indexed an empty slice (`fuzz/regressions/quic_frames.txt`). Fixed. No OOM or timeout. Three slow-unit reports were taken during a box stall; each runs in under 0.1 s.

`cargo test` runs every input in `fuzz/regressions/` (`fuzz::tests::fuzz_regressions`) and a short deterministic pass over every parser.

## Reordering and duplication

The kernel has no `sch_netem`, so `tools/udp_netem.py` emulates netem in user space on both directions of the Hy2 path. Each row: 500 short requests, then four 5 MB downloads in parallel. Every request completed and every sha256 matched.

| Path | Mode | 500 short | 4 x 5 MB | RSS peak | QUIC pool peak |
| --- | --- | ---: | ---: | ---: | ---: |
| delay 100ms ±30ms, reorder 25% corr 50% | Brutal | 29 s | 8.5 s | 31.8 MB | 2.3 MB |
| same | BBR | 30 s | 97 s | 20.5 MB | 1.4 MB |
| duplicate 1% | Brutal | 11.3 s | 3.7 s | 21.5 MB | 1.7 MB |
| duplicate 1% | BBR | 12.5 s | 2.7 s | 17.9 MB | 2.3 MB |
| duplicate 5% | Brutal | | 3.7 s | 21.8 MB | |
| duplicate 5% | BBR | | 2.5 s | 36.1 MB | |
| gemodel 1% 30% 70% 0.1% | Brutal | | 3.9 s | 20.1 MB | 1.7 MB |
| gemodel 1% 30% 70% 0.1% | BBR | | 2.7 s | 28.5 MB | 2.3 MB |
| reorder as above + 5% loss | Brutal | 37 s | 10.3 s | 30.1 MB | 2.5 MB |
| reorder as above + 5% loss | BBR | 41 s | 28.5 s | 25.7 MB | 1.6 MB |

Upstream hysteria on the reorder path: BBR 101.6 s for the short requests and 212 s for 4 x 5 MB; Brutal 53 s for 4 x 5 MB.

Before the fix, jitter alone made a 5 MB download take 7.6 s with 44k of 48k losses spurious; it now takes 1.4 s with none. Loss detection now raises its packet and time thresholds when a packet declared lost is acknowledged (RFC 9002 6.1.1, 6.1.2), and the time threshold also covers the slowest spuriously lost packet, because packets that overtake bias the RTT samples low. Brutal sizes its window from that slower RTT, and BBR uses three quarters of it as a floor for min_rtt.

BBR under 25% reordering is still slow. Its bandwidth samples are low when a quarter of packets arrive late. Some losses remain because the client's ACK frames carry at most 32 ranges, so late packets below them are never acknowledged.

## Bandwidth cap and derived memory

`cargo test --lib`: 75 passed.

The relay (TLS read, TLS seal, Vision scratch and output, both copy directions) borrows blocks from the VLESS pool. `Pool::alloc_wait` sleeps until a block is free. The unit test holds the only 8 KiB block, checks that a second wait does not finish and that `used()` stays at the limit, then drops the block and the wait completes.

Bandwidth is required. The daemon logs `VPS bandwidth is not set (nexus config set bandwidth UP DOWN)` and exits if it is missing. UP is client to nexus, DOWN is nexus to client, both bytes/s for the whole process. Each active connection's pacer runs at `rate / n` (rounded down). Brutal uses `min(that share, Hysteria-CC-RX)`. No declared rate keeps BBR, still limited to the share. The Hy2 auth response sends that ingress share as `Hysteria-CC-RX`.

Cap check, release binary, 50 Mbit/s both ways, 4 VLESS and 4 Hy2, 20 MiB each, all 8 finished:

| | |
| --- | ---: |
| Bytes | 167,772,160 |
| Wall time | 27.55 s |
| Aggregate goodput | 48.71 Mbit/s |
| Cap | 50 Mbit/s |
| Ratio | 0.974 |

Startup reads cgroup v2 `memory.max` (this pod's limit is 15,707,242,496 bytes), else v1 `memory.limit_in_bytes`, else `MemAvailable`. Budget is `min(30% of that, 200 MiB) - (RSS + 8 MiB)`. Need is `max(up, down) × 250 ms × 2`, split 3:1 QUIC:VLESS. The 1 Gbit plan on this host:

```
memory available=15707242496 cgroup=1 bw_up=125000000 bw_down=125000000 fraction_ppm=300000 ceiling=209715200 baseline=18145280 budget=191569920 need=62500000 vless_pool=15625000 quic_pool=46875000 quic_window=175561 stream_window=43890 vless_sessions=136 hy2_sessions=178 per_conn=49152 rtt_ms=250 headroom_x100=200
```

That is the same pool split as the 700 MB / 1 Gbit unit test (need 62,500,000; VLESS 15,625,000; QUIC 46,875,000). A 700 MB host at 30% is already over the 200 MiB ceiling, so the ceiling is what makes the two configurations match. `nexus config show` prints the same line.

Soak with that plan, 128 VLESS + 32 Hy2 × 50 MiB:

| Measurement | KiB | MiB |
| --- | ---: | ---: |
| Peak RSS (sample) | 48868 | 47.7 |
| Peak RSS (VmHWM) | 48804 | 47.7 |
| RSS when the transfers finished | 17636 | 17.2 |
| RSS one minute later | 17572 | 17.2 |

| Pool | Peak bytes | Budget bytes |
| --- | ---: | ---: |
| VLESS | 14,688,256 | 15,625,000 |
| QUIC | 5,880,096 | 46,875,000 |

156 of 160 finished. Four Hy2 flows never got past the auth response (`peer_sent` stayed at 116, one frame left on the send queue) and the curls hit the 180 s timeout. No `ERROR` line. Both pools stayed inside the derived budgets. The earlier soak, before relay bytes were charged to the pool, peaked at 157.6 MiB with the VLESS pool under 16 KiB.

## Stuck Hy2 flows

Four of 32 Hy2 downloads sat at `peer_sent` 116 (the auth response) with one frame on the send queue until the 180 s curl timeout. Nothing was logged at error level. Pure ACK packets were counted in `in_flight`. The peer never ACKs an ACK, and the PTO scan skips non-eliciting packets, so those bytes never left the congestion window. Once they passed the window, STREAM frames were rebuilt into the queue on every send attempt and never transmitted. A one-byte PING also failed header protection and was put back the same way.

`ack_only_packets_do_not_fill_the_window` and `acks_go_out_when_the_congestion_window_is_full` cover the two halves: ACKs do not consume the window, and a full window still emits an ACK while the data frame stays queued. `pacer_deadline_rearms_after_the_bucket_is_empty` checks that a refused send does not move the pacer clock. `cargo test --lib` is 81 passed.

After that fix, three direct soaks (128 VLESS + 32 Hy2 × 50 MiB) on one server process were 160/160, then 148/160, then 136/160. The later misses were Hy2 curls hitting 180 s with no `peer_sent` 116 line; the send queue was not stuck at the auth response. One more soak on the send-mode build, with the Hy2 clients restarted, was 160/160 in 128 s (60 s of that is the idle wait). Peak sample RSS 48,400 KiB. Shared-pool peaks in that run: VLESS 14,684,160, QUIC 5,212,608, sum 19,896,768, inside the 62,500,000 byte pool (caps 53,125,000 each).

The comparison with quic-go, hysteria, sing-box, and Xray, and what we adopted or skipped, is `docs/DESIGN_NOTES.md`.

## Lines

| Module | Lines |
| --- | ---: |
| `src/server.rs` | 1221 |
| `src/quic/conn.rs` | 1078 |
| `src/acme.rs` | 804 |
| `src/config.rs` | 791 |
| `src/tls/record.rs` | 633 |
| `src/tls/clienthello.rs` | 564 |
| `src/hpack.rs` | 552 |
| `src/limit.rs` | 527 |
| `src/vision.rs` | 496 |
| `src/quic/packet.rs` | 452 |
| `src/pool.rs` | 447 |
| `src/tls/handshake.rs` | 390 |
| `src/util.rs` | 339 |
| `src/tls/der.rs` | 335 |
| `src/dns.rs` | 307 |
| `src/hy2.rs` | 306 |
| `src/guard.rs` | 297 |
| `src/quic/frame.rs` | 297 |
| `src/crypto.rs` | 291 |
| `src/quic/recovery.rs` | 277 |
| `src/bw.rs` | 238 |
| `src/quic/cc.rs` | 230 |
| `src/reality.rs` | 197 |
| `src/cli.rs` | 195 |
| `src/vless.rs` | 193 |
| `src/http.rs` | 191 |
| `src/log.rs` | 174 |
| `src/h3.rs` | 132 |
| `src/quic/endpoint.rs` | 132 |
| `src/fuzz.rs` | 113 |
| `src/quic/mod.rs` | 87 |
| `src/timer.rs` | 82 |
| `src/quic/crypto_keys.rs` | 74 |
| `src/main.rs` | 64 |
| `src/error.rs` | 40 |
| `src/lib.rs` | 38 |
| `src/tls/mod.rs` | 14 |
| **total** | **12598** |

## Verification round, December 2026

The six misses in the first fresh-process soak (A1, 154/160, wall 240.3 s) were Hysteria2. At 11:28:14Z, three minutes after that process started, the log showed six QUIC send queues with one frame, nothing in flight, and `peer_sent` 116 or 117. That is the size of the HTTP/3 auth response. Those flows had not started the 50 MiB body. A2 on the same machine, still with the compiler idle, was 160/160 in 128.2 s of wall time (about 68 s of transfer). A3 was 158/160, and the two misses had the same `peer_sent` 116/117 signature. VLESS was not among the misses.

### CPU overlap

A1 ran from 11:25:12Z to 11:29:14Z. The debug binary's mtime is 11:34:03Z, which is during A3, and no file under `target/` was modified during A1. The 240.3 s wall is curl's 180 s timeout plus the 60 s idle sample, not a transfer that ran slowly the whole way. A later soak with no compiler, clippy, or shellcheck running still failed, and worse: 11 of 32 Hy2 curls exited 28 with 0 bytes at 180 s, while all 128 VLESS curls and the other 21 Hy2 curls finished. Nexus stayed near 17% of one core, and `UdpRcvbufErrors` did not move off 38960. This is not curl losing a race with a busy build.

### Fair share

It was not work-conserving. `Bandwidth::join` incremented one counter for the whole VLESS relay and for the whole Hy2 session, from authentication until the session dropped. The share was `rate / that counter`, including idle, finished, and pool-blocked connections. `pace` slept for a deadline computed from that rate, up to one second, and did not read the share again until the sleep ended. The global token bucket existed and was not on the send path, and its initial fill was capped at 16 KiB.

The denominator is now the number of flows that are trying to move bytes. VLESS counts only during the write it is pacing. A Hy2 connection counts only while its send queue holds stream or datagram frames. The share is read again on every 4 KiB chunk, and a pacing sleep is at most 5 ms, so a deadline taken while the pipe was crowded does not stick after the other senders leave. The token bucket is the total cap and starts full (50 ms of the configured rate) instead of 16 KiB. `cargo test --lib`: 83 passed, including `fair_share_counts_only_flows_that_want_to_send` and `dropping_other_senders_ends_a_long_pacing_sleep`.

That change does not explain the 0-byte Hy2 misses. A flow paced at `1 Gbit / 160` still moves 50 MiB in about a minute. The misses send about a hundred bytes and then stop.

### Pool wakeups

`alloc_wait` enables the `Notified` future before it tries to allocate, which is the check-then-register order. The free path calls `notify_waiters`, not `notify_one`, so a waiter that is cancelled does not take a permit the others needed. `Notify` does not store a semaphore permit. On the quiet rerun every VLESS transfer, which is the side that waits on the pool, finished. The misses are all Hy2.

### What the quiet misses look like

All 32 Hy2 TCP requests were parsed and a TCP response was queued. 21 relays then copied 52,428,864 bytes and finished. The other 11 never logged a finished relay. After the curls timed out, those 11 origin sockets were `CLOSE-WAIT` with `bytes_acked` 1 and `bytes_received` 1: the HTTP request never arrived at the origin, and the origin had closed after a one-byte exchange. The client did not proceed past the queued Hysteria TCP response. That stall is still open. The three consecutive 160/160 runs and the delayed soaks are not done.

## Hy2 stall fix and round-1 hardening (December 2026)

Root cause of the 0-byte Hy2 stalls: the relay copied the whole origin download into the connection task's send queue with no limit, and the client's empty STREAM+FIN (quic-go sends the request FIN as its own frame) was dropped by the receive path because `end <= recv_off` matched an empty frame at the delivered offset (`src/quic/conn.rs`, ingest_stream). The relay's upload half then never saw the FIN and the request never finished. Fixes: empty FIN at `recv_off` is kept; per-stream send backlog (`quic::Backlog`, 256 KiB, charged to the QUIC pool); retransmits are charged to flow control once (`recv_hi`); finished client streams are reaped and MAX_STREAMS is raised; STOP_SENDING/RESET_STREAM are handled.

Other changes: UDP send errors no longer kill the shared writer; `accept` errors back off instead of exiting; Hy2 UDP sessions idle out after 60 s and are capped at 256 per connection; Reality handshake and fallback page have deadlines and the fallback keeps its handshake slot; h2 frames over 16 KiB are refused; TLS readers borrow pool blocks only after a byte is available (`peek`), so idle connections hold none.

Results (loopback, hysteria 2 client + Xray client, 128 VLESS + 32 Hy2 x 50 MiB, bandwidth 1 Gbit, default kernel UDP buffers, no CAP_NET_ADMIN): 160/160 in five consecutive runs on the final code path (68 s each). VmHWM 31-39 MiB. Pool peaks: VLESS 3.2 MB, QUIC 9.1 MB. 300 authenticated idle VLESS relays: pool 295 KB total (free-list cache only), RSS 22 MiB; 300 raw TCP connections without a ClientHello closed by the server at 5 s; idle relays closed at the 300 s idle timeout. `cargo test`: 97 passed. clippy is not installed on this box, so it was not run.
