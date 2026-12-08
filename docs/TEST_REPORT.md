# Test report

Release binary under test: `cargo build --release` (x86_64, LTO, panic=abort).
The musl binary is a separate check, recorded below.

## Status

| Item | Status | What was run |
| --- | --- | --- |
| 1. QUIC split, H3, Hy2 | done, tested | `src/quic/` is packet, frame, crypto, recovery, cc, conn, endpoint. Official hysteria v2.6.3 completed a QUIC handshake, a TCP curl (`origin-ok`), and a UDP echo (`echo:ping`). |
| 2. Official-client interop | done, tested | Xray 25.10.15, VLESS + Reality + `xtls-rprx-vision`, curl through SOCKS returned `origin-ok`. Hysteria TCP curl returned `origin-ok`. Hysteria UDP returned `echo:after-wait` and `echo:n1` / `echo:n2`. `curl --http1.1` and `curl --http2` against the fallback both returned HTTP 200 and the static page. A hysteria client with the wrong password exited with `authentication error, HTTP status code: 404`. |
| 3. ACME against Pebble | done, tested | Pebble v2.7.0, tls-alpn-01, 180 s certificate. First issuance logged `certificate committed` and only then bound UDP 443 (the socket was free before that line and busy after it). A later check logged a second `certificate committed` with a new `not_after`. Injected failure (directory on a closed port) logged backoff 1 s, 2 s, 4 s, 8 s with `NEXUS_ACME_BACKOFF_DIV=3600` and did not bind UDP. The undivided schedule is 1 h, 2 h, 4 h, 8 h, then 12 h (`timer::acme_backoff`, unit tested). |
| 4. Fuzz and CI | done, tested | `nexus::fuzz::exercise` feeds every parser. `cargo test` runs 200 random inputs. `fuzz/parsers` ran 300 more without a panic. `.github/workflows/ci.yml` runs fmt, clippy, test, that fuzz binary, and `cargo build --release --target x86_64-unknown-linux-musl`. The local release musl binary is a stripped static-pie ELF, 2.7 MiB. |
| 5. Load | tested | 128/128 VLESS curls through one Xray SOCKS succeeded. 30/32 Hysteria TCP curls succeeded; 32 Hysteria QUIC handshakes were up before the transfer and two curls timed out. Peak and idle RSS are below. |
| 6. This report | done | Committed as `docs/TEST_REPORT.md`. |

## RSS

Process: `target/release/nexus`, 128 VLESS sessions plus the Hy2 sessions above, each holding one HTTP request open and then finishing.

| Measurement | KiB | MiB |
| --- | ---: | ---: |
| Peak RSS (VmHWM) | 13828 | 13.5 |
| Highest 50 ms sample | 13860 | 13.5 |
| RSS after the clients exited | 11224 | 11.0 |

Both figures are under the 200 MiB ceiling. The test transferred a few bytes per session and then closed them. It is not a bulk-throughput soak.

## Lines

| Module | Lines |
| --- | ---: |
| `src/server.rs` | 1153 |
| `src/acme.rs` | 804 |
| `src/quic/conn.rs` | 757 |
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
| `src/quic/frame.rs` | 294 |
| `src/crypto.rs` | 276 |
| `src/reality.rs` | 197 |
| `src/vless.rs` | 193 |
| `src/http.rs` | 191 |
| `src/log.rs` | 174 |
| `src/cli.rs` | 169 |
| `src/h3.rs` | 132 |
| `src/quic/endpoint.rs` | 122 |
| `src/quic/recovery.rs` | 93 |
| `src/timer.rs` | 82 |
| `src/quic/crypto_keys.rs` | 74 |
| `src/quic/mod.rs` | 70 |
| `src/fuzz.rs` | 67 |
| `src/quic/cc.rs` | 64 |
| `src/main.rs` | 62 |
| `src/error.rs` | 40 |
| `src/lib.rs` | 36 |
| `src/tls/mod.rs` | 14 |
| **total** | **10341** |

## Notes

- Clippy in CI denies warnings except a fixed allow-list (argument count, `clone` on `Copy`, deprecated `generic-array` helpers, and unused-item noise). New warnings outside that list fail the job.
- `NEXUS_ACME_ROOT` adds a PEM trust anchor for a private ACME directory. Unset, the client uses the public webpki roots.
- `NEXUS_ACME_BACKOFF_DIV` and `NEXUS_ACME_CHECK_SECS` exist so a local Pebble run can observe renewal and backoff without waiting hours. Unset, backoff is the hour schedule and the certificate is rechecked every 6 hours.
