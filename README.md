# Nexus

One statically linked binary. It serves VLESS + XTLS-Vision + Reality on TCP 443, Hysteria2 on UDP 443, an ACME tls-alpn-01 client, and a built-in static page for everyone else.

## State

There is no text config and no SQLite database. All state lives in one custom binary file, `/var/lib/nexus/nexus.db` (override with `--db`). Mode is `0600`. It is not meant to be edited by hand.

The file starts with the magic `NXDB`, a 16-bit format version (`1`), the body length, and the first 16 bytes of `SHA-256` over the body. The body holds the domain, the Reality private key and 8-byte `short_id`, users (UUID plus Hysteria2 password), the ACME account key, the ACME email and directory, the current certificate chain and key, the VPS bandwidth, and any memory overrides. Writes go to a temporary file in the same directory, `fsync`, rename, then `fsync` the directory.

`nexus config` is the only way to change the domain, the Reality key, users, and bandwidth. The running daemon reads the file at startup and writes it only when the ACME account key or the certificate changes. It refuses to start until bandwidth is set.

```bash
nexus --db /var/lib/nexus/nexus.db config set domain example.com
nexus config set bandwidth 100mbit 100mbit   # up, then down; total for every connection
nexus config set acme-email wudixiaotie@users.noreply.github.com
nexus config set acme-directory https://acme-v02.api.letsencrypt.org/directory
nexus config gen reality          # prints the client public key and short id
nexus config add user alice       # UUID for VLESS, password for Hysteria2
nexus config del user alice
nexus config set limit rtt 250ms  # optional override; see below
nexus config del limit rtt
nexus config check
nexus config show                 # hides the Reality public key, short id, user UUIDs and passwords; no links
nexus config show --reveal        # shows those (never the Reality private key, never client links)
nexus stats                       # who is online, connections per protocol, 24 h / 30 d traffic per user
nexus                             # prints this help, exit 0
nexus run                         # runs the server in the foreground (OpenRC uses this)
nexus -h
nexus config -h
```

`UP` is the cap on bytes from clients into nexus. `DOWN` is the cap on bytes from nexus out to clients. A bare integer is bytes per second. `kbit`, `mbit`, and `gbit` (and the `kbps` / `mbps` / `gbps` spellings) are decimal bits per second. A token bucket enforces that total. The even split is only among flows that are trying to send right then: an idle session, one blocked on the buffer pool, or one whose transfer already finished does not keep a share. A pacing wait is recomputed within 5 ms, so the last flow picks up bandwidth the others stopped using. Brutal uses `min(that live share, the client's Hysteria-CC-RX)`. With no declared rate the sender is BBR, still bounded by the share. The Hysteria auth response reports the server's ingress share as `Hysteria-CC-RX`.

Global flags: `--db`, `--log` (default `/var/log/nexus/nexus.log`), `--listen` (default `0.0.0.0:443`), `--acme-directory`, and the test-only `--allow-loopback`. `--allow-loopback` is not stored in the database.

The log implements `log::Log`. It buffers writes and, at 32 MiB, renames `nexus.log` to `nexus.log.1` and starts again.

## Before the first certificate

Until ACME has written a certificate, an authenticated Reality client still completes TLS and can use VLESS. A probe that fails Reality authentication is closed with no TLS bytes at all, because there is no fallback certificate yet. Hysteria2 stays unbound until that certificate is committed. Wait until `nexus config show` prints a certificate expiry before counting on the camouflage page or on UDP 443.

## Clock

Reality rejects a ClientHello whose timestamp is more than 60 seconds from the server clock, and ACME does the same with its nonces and certificate lifetimes. The host needs NTP (chrony is the usual choice). At startup the process logs a warning if the clock is earlier than the time this binary was built.

## Memory

At startup nexus reads available memory and the configured bandwidth once and logs a single `memory ...` line. Available memory is the cgroup limit when one is set (`memory.max` on cgroup v2, else `memory.limit_in_bytes` on v1), otherwise `MemAvailable` from `/proc/meminfo`. An unset cgroup and the v1 "no limit" sentinel are ignored.

The budget is `min(fraction of available memory, ceiling) - baseline`. The fraction defaults to 30%. The ceiling defaults to 200 MiB, so a 700 MiB host and a larger host land on the same budget. The baseline is the process RSS at startup plus 8 MiB for the DNS cache and per-connection objects that are not in the pools.

Buffer need is `max(up, down) x RTT x headroom`. RTT defaults to 250 ms. Headroom defaults to 2, for retransmission and reordering. The need is one shared block pool, `min(need, budget)`, at least 3 MiB. Fifteen percent of that pool is reserved for each protocol so neither can take the last block the other needs; either side may use the other seventy percent. From those sizes nexus derives the QUIC connection and stream windows, the session caps, and the per-connection read cap.

Every VLESS relay buffer (TLS raw and hold, the seal buffer, the copy loops, and Vision scratch and output) is a block from that pool, charged to VLESS. When that side's cap is spent the relay stops reading until a block is returned. QUIC receive windows are reservations against the same pool, charged to QUIC: a `MAX_DATA` value is advertised only after `reserve` succeeds, and it is never lowered for an existing connection because QUIC flow control only moves forward. Under pressure, new connections are offered a smaller initial window and existing ones are not raised above the window they already have. 64 KiB of the QUIC cap is left for packet scratch.

Any of these knobs can be overridden with `nexus config set limit KEY VALUE`:

| KEY | Meaning |
|---|---|
| `fraction` | Percent of available memory, or a fraction `0.30` |
| `ceiling` | Hard budget cap (`200mib`) |
| `rtt` | Assumed RTT (`250ms`) |
| `headroom` | Multiplier (`2`) |
| `vless-pool`, `quic-pool` | Pool sizes |
| `sessions` | Total sessions, split 4:1 VLESS:Hysteria2 |
| `quic-window`, `stream-window` | Flow-control windows |
| `per-conn` | Bytes one relay reads at a time |

`nexus config show` prints the inputs and the derived values in sections (server and certificate, Reality, bandwidth and memory, users), with aligned columns and a short Chinese note on the important rows. Without `--reveal` the Reality public key, short id, user UUIDs and passwords are hidden. `--reveal` shows them. The Reality private key and the `vless://` / `hy2://` client links are never printed. The Reality public key is printed as unpadded base64url (43 characters), the form Xray and sing-box take as `publicKey` / `password`; `short_id` is hex. For Hysteria2, the client `auth` field must be `username:password`.
QUIC `max_idle_timeout` is 30 seconds, the same default Hysteria uses; clients keepalive. A proxied TCP or UDP tunnel still closes after 300 seconds with no payload in either direction.

Client-initiated QUIC unidirectional streams are limited to three: the HTTP/3 control stream and the two QPACK streams. Any other unidirectional stream type is ignored.

Access log and per-user accounting. Every proxied connection writes two INFO lines to the log: `conn open proto=vless|hy2|hy2-udp user=NAME src=IP:PORT dst=HOST:PORT` when the outbound connection is up (the target is the domain the client sent, or the IP), and `conn close ... dur=SECONDS up=BYTES down=BYTES` when it ends. A Hysteria2 UDP tunnel logs once per session, not per datagram. A target that could not be reached logs `conn fail ... err=...`. The log therefore records which sites each user visits; it is rotated like before (32 MiB, one old generation).

Payload bytes (up = client to server, down = server to client) are counted per user in atomic counters, rolled into hourly buckets once a minute, and written to `<db>.traffic` (same style as the database: magic, checksum, atomic rename) only when something changed, and again on SIGTERM/SIGINT. Buckets older than 30 days are dropped. A crash loses at most the last minute. The same process answers `nexus stats` on a mode-0600 unix socket `<db>.sock` in the data directory, so the CLI has to run as root (or the daemon's user). `nexus stats` shows, per user: online yes/no (at least one active proxied connection), VLESS connection count, Hysteria2 connection count (TCP streams plus UDP sessions), source IPs, and up/down/total for the last 24 hours and 30 days, from hourly buckets (24 h is the last 24 hour-buckets, the current one included). Without the daemon it prints the saved history and says the daemon is not running. It never prints passwords, UUIDs or links. The output is three box-drawing tables (daemon status, connections, traffic); with the daemon stopped the connections table is left out. The daemon table also has a short resource summary: process RSS against the memory ceiling (`limit ceiling`, default 200 MiB) and the buffer-pool ledger used/budget; the payload rate up/down over the last 10 seconds (sampled once a second by the daemon) against the configured bandwidth; and the certificate's remaining days plus the result and UTC time of the last ACME issuance attempt since the daemon started. Limits are written in full-width parentheses as （上限 …）, with the percentage used for memory and the buffer pool, and rates use Mbps, so no `/` appears. With the daemon stopped, the daemon table keeps only the 状态 and 证书 groups; 上次续期 shows 不可用, and the certificate expiry comes from the database:

```
守护进程
┌──────────┬──────────────────────────────┐
│ 状态     │ 运行中                       │
│ 在线用户 │ 1 人（共 2 人）              │
├──────────┼──────────────────────────────┤
│ 内存     │ 14.3 MiB（上限 200 MiB，7%） │
│ 缓冲池   │ 0 B（上限 96 MiB，0%）       │
├──────────┼──────────────────────────────┤
│ 上行速率 │ 1.2 Mbps（上限 300 Mbps）    │
│ 下行速率 │ 18.6 Mbps（上限 300 Mbps）   │
├──────────┼──────────────────────────────┤
│ 证书     │ 还剩 61 天                   │
│ 上次续期 │ 成功，2026-12-01 03:12 UTC   │
└──────────┴──────────────────────────────┘

连接
┌─────────┬──────┬───────┬─────┬──────────────────┐
│ 用户    │ 在线 │ VLESS │ Hy2 │ 来源 IP          │
├─────────┼──────┼───────┼─────┼──────────────────┤
│ alice │  是  │     0 │  12 │ 198.51.100.10×12 │
│ bob   │  否  │     0 │   0 │                  │
└─────────┴──────┴───────┴─────┴──────────────────┘

流量
┌─────────┬────────────────────────────────┬────────────────────────────────┐
│ 用户    │          过去 24 小时          │           过去 30 天           │
│         ├──────────┬──────────┬──────────┼──────────┬──────────┬──────────┤
│         │     上行 │     下行 │     合计 │     上行 │     下行 │     合计 │
├─────────┼──────────┼──────────┼──────────┼──────────┼──────────┼──────────┤
│ alice │ 18.8 MiB │ 23.5 MiB │ 42.3 MiB │ 18.8 MiB │ 23.5 MiB │ 42.3 MiB │
│ bob   │  2.6 KiB │ 15.3 KiB │ 17.9 KiB │  2.6 KiB │ 15.3 KiB │ 17.9 KiB │
└─────────┴──────────┴──────────┴──────────┴──────────┴──────────┴──────────┘
  上行 = 客户端 → 服务器，下行 = 服务器 → 客户端
```

Daemon stopped (first table only):

```
守护进程
┌──────────┬────────────┐
│ 状态     │ 未运行     │
├──────────┼────────────┤
│ 证书     │ 还剩 61 天 │
│ 上次续期 │ 不可用     │
└──────────┴────────────┘

流量
┌─────────┬────────────────────────────────┬────────────────────────────────┐
│ 用户    │          过去 24 小时          │           过去 30 天           │
│         ├──────────┬──────────┬──────────┼──────────┬──────────┬──────────┤
│         │     上行 │     下行 │     合计 │     上行 │     下行 │     合计 │
├─────────┼──────────┼──────────┼──────────┼──────────┼──────────┼──────────┤
│ alice │ 18.8 MiB │ 23.5 MiB │ 42.3 MiB │ 18.8 MiB │ 23.5 MiB │ 42.3 MiB │
│ bob   │  2.6 KiB │ 15.3 KiB │ 17.9 KiB │  2.6 KiB │ 15.3 KiB │ 17.9 KiB │
└─────────┴──────────┴──────────┴──────────┴──────────┴──────────┴──────────┘
  上行 = 客户端 → 服务器，下行 = 服务器 → 客户端
```


Outbound connections are refused when the address is local, special-purpose, or one of the addresses the configured domain currently resolves to. That set is refreshed every 10 seconds, the same cap as the DNS cache. A NAT guest cannot see its public ingress address, so the domain's answers are what get blocked.

## Key exchange

Both TLS 1.3 servers (VLESS Reality over TCP and the Hysteria2 QUIC handshake) accept the hybrid post-quantum group `X25519MLKEM768` (0x11EC, draft-ietf-tls-ecdhe-mlkem) as well as plain `X25519`. If the ClientHello carries an `X25519MLKEM768` key share it is used; otherwise the `X25519` share is used. There is no HelloRetryRequest, so a client that offers neither share (for example P-384 only) is refused. A malformed hybrid share (wrong length, invalid ML-KEM encapsulation key, all-zero X25519 result) aborts the handshake even if an `X25519` share is also present. The certificate signature stays ECDSA P-384 (fallback) or Ed25519 (Reality); only the key exchange is post-quantum.

Reality authentication follows Xray: the auth key comes from the standalone `X25519` share if there is one, otherwise from the last 32 bytes of the hybrid share. sing-box's uTLS Chrome, Firefox and Safari fingerprints send both shares and negotiate the hybrid; the `ios` and `edge` fingerprints send only `X25519`.

The negotiated group is logged: `conn open proto=vless ... kex=x25519mlkem768|x25519` for VLESS, and `quic handshake complete kex=...` for Hysteria2.

## Build

Release profile is `opt-level = 3`, LTO, `codegen-units = 1`, `panic = abort`, strip. `opt-level = 3` is the throughput choice: the hot path is AES-GCM and copying, and LTO plus strip keep the binary small enough for a 700 MB Alpine host.

Alpine, where the host target is already `x86_64-alpine-linux-musl` (do not pass `--target x86_64-unknown-linux-musl` there):

```bash
apk add rust cargo musl-dev gcc
RUSTFLAGS="-C target-feature=+crt-static" cargo build --release
```

rustup:

```bash
rustup target add x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl
```

Confirm the binary is static with `file` and `ldd`. An OpenRC example is `deploy/nexus.openrc`. It sets `MIMALLOC_PURGE_DELAY=100` and `MIMALLOC_ARENA_EAGER_COMMIT=0`.

## Deploy

On a fresh Alpine host that already has an SSH key in `/root/.ssh/authorized_keys` (the usual `reinstall.sh --ssh-port` result):

```bash
./deploy/deploy.sh node1 100mbit 100mbit
```

The name becomes hostname `vps-node1` and domain `proxy.example.com`. The two bandwidth arguments are required (or the script prompts on a terminal). Up is client to nexus, down is nexus to client. The script installs the latest GitHub release (`nexus-linux-amd64` or `nexus-linux-arm64`, checked against `SHA256SUMS`), creates the `nexus` user and `/var/lib/nexus` (mode 0700), installs `deploy/nexus.openrc`, and writes the domain, ACME email and directory, bandwidth, Reality key, and the users `alice` and `bob` only through `nexus config`. It is meant for a freshly reinstalled system and has no `--force` option. It then waits for the TLS-ALPN-01 certificate and checks that `https://<domain>/` serves the fallback page.

Hysteria2 salamander obfuscation from the previous sing-box setup is not supported. Client links have no `obfs` parameter.

The first release is published by pushing a `v*` tag. Do not invent extra assets; the workflow uploads `nexus-linux-amd64`, `nexus-linux-arm64`, and `SHA256SUMS`.

```bash
git tag v0.1.0 && git push origin v0.1.0
```

## Dependencies

| Crate | Why it is here |
|---|---|
| `tokio` (`rt`, `net`, `time`, `macros`, `io-util`, `sync`) | Current-thread runtime, TCP/UDP, timers, semaphores. Built with `Builder::new_current_thread()` and `max_blocking_threads(2)`. |
| `aes-gcm`, `aes` | TLS 1.3 and QUIC payload AEAD, Reality session-id AEAD, and the single-block AES used for QUIC header protection. |
| `x25519-dalek` (`static_secrets`) | Reality's long-term X25519 key is loaded from the database. ring cannot construct an X25519 private key from raw bytes. |
| `ml-kem` (`default-features = false`) | Server side of `X25519MLKEM768`: checks the client's ML-KEM-768 encapsulation key (FIPS 203 modulus check) and encapsulates. Pure Rust, about 48 KB of binary. |
| `p384`, `ecdsa` | Let's Encrypt certificate, ACME account (ES384), and `CertificateVerify`. |
| `ed25519-dalek` | Reality temporary certificate key. The certificate signature field is `HMAC-SHA512`, not an Ed25519 signature; `CertificateVerify` is a real Ed25519 signature. |
| `sha2`, `hkdf`, `hmac` | TLS 1.3 / QUIC key schedule, Reality `auth_key`, and the database checksum. |
| `rand_core` / `getrandom` | Keys, short ids, passwords, record nonces. |
| `subtle` | Constant-time compares for Finished and Reality auth. |
| `rustls` + `webpki-roots` (ring, not aws-lc-rs) | Outbound ACME HTTPS only. The server handshake is in-tree, so the musl build does not need cmake. |
| `log` | The trait the rotating logger implements. |
| `mimalloc` (`default-features = false`) | Connection objects and header maps are not in the block pools. The VLESS and QUIC pools cap traffic buffers at the sizes derived at startup; mimalloc returns the rest to the OS when the purge env vars are set. |

## Layout

`config` (binary database and `nexus config`), `cli`, `log`, `limit` (startup memory plan), `bw` (token bucket and fair share), `pool` (separate VLESS and QUIC budgets), `timer`, `dns`, `guard`, `crypto`, `tls` (handshake, records, DER), `reality`, `vless`, `vision`, `quic`, `h3`, `hy2`, `http`, `acme`, `server`.

Handshake slots are 32, VLESS sessions 128, Hysteria2 sessions 32. Reality's encrypted handshake records are padded out to the same lengths as the fallback flight for the current certificate. Before a certificate exists, that target is 3072 bytes of handshake messages.
