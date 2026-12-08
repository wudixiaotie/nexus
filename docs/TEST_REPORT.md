# Test report

Release binary: `cargo build --release` (x86_64, LTO, panic=abort).
Musl release binary: stripped static-pie ELF, 2.7 MiB.

## Status

| Item | Status | What was run |
| --- | --- | --- |
| Hy2 32/32 | done, tested | On the release server, five back-to-back runs of 32 concurrent Hysteria TCP curls were 32/32, 32/32, 32/32, 32/32, 32/32. |
| QUIC loss recovery and congestion | done, tested | RFC 9002 packet threshold, time threshold, PTO with backoff, and persistent congestion are unit tested. Default sender is BBR. A positive `Hysteria-CC-RX` selects Brutal. Throughput under loss is below. |
| Bulk soak | done, tested | 128 VLESS + 32 Hy2 sessions each downloaded 50 MiB. 160/160 finished. No error log, process stayed up. RSS below. |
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

## Lines

| Module | Lines |
| --- | ---: |
| `src/server.rs` | 1166 |
| `src/quic/conn.rs` | 1007 |
| `src/acme.rs` | 804 |
| `src/config.rs` | 570 |
| `src/tls/clienthello.rs` | 564 |
| `src/hpack.rs` | 552 |
| `src/quic/packet.rs` | 452 |
| `src/tls/record.rs` | 409 |
| `src/tls/handshake.rs` | 390 |
| `src/vision.rs` | 383 |
| `src/pool.rs` | 373 |
| `src/util.rs` | 339 |
| `src/tls/der.rs` | 335 |
| `src/dns.rs` | 307 |
| `src/hy2.rs` | 306 |
| `src/guard.rs` | 297 |
| `src/quic/frame.rs` | 297 |
| `src/crypto.rs` | 276 |
| `src/quic/recovery.rs` | 281 |
| `src/quic/cc.rs` | 230 |
| `src/reality.rs` | 197 |
| `src/vless.rs` | 193 |
| `src/http.rs` | 191 |
| `src/log.rs` | 174 |
| `src/cli.rs` | 169 |
| `src/h3.rs` | 132 |
| `src/quic/endpoint.rs` | 128 |
| `src/fuzz.rs` | 113 |
| `src/quic/mod.rs` | 87 |
| `src/timer.rs` | 82 |
| `src/quic/crypto_keys.rs` | 74 |
| `src/main.rs` | 62 |
| `src/error.rs` | 40 |
| `src/lib.rs` | 36 |
| `src/tls/mod.rs` | 14 |
| **total** | **11030** |
