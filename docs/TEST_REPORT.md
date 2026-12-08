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

`cargo +nightly fuzz run <target> -- -max_total_time=180`. All exited 0.

| Target | Executions | Coverage features |
| --- | ---: | ---: |
| clienthello | 75,153,456 | cov 258 |
| quic_packet | 7,609,218 | cov 584 |
| h3_qpack | 4,387,676 | cov 315 |
| hpack | 2,508,950 | cov 191 |
| hy2 | 65,841,057 | cov 228 |
| vless | 71,619,100 | cov 143 |
| vision | 48,917,876 | cov 97 |

The short deterministic pass over every parser remains in `cargo test` (`fuzz::tests::short_random_runs_do_not_panic`).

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
