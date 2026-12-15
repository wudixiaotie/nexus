# Nexus

One statically linked binary. It serves VLESS + XTLS-Vision + Reality on TCP 443, Hysteria2 on UDP 443, an ACME tls-alpn-01 client, and a built-in static page for everyone else.

## State

There is no text config and no SQLite database. All state lives in one custom binary file, `/var/lib/nexus/nexus.db` (override with `--db`). Mode is `0600`. It is not meant to be edited by hand.

The file starts with the magic `NXDB`, a 16-bit format version (`1`), the body length, and the first 16 bytes of `SHA-256` over the body. The body holds the domain, the Reality private key and 8-byte `short_id`, users (UUID plus Hysteria2 password), the ACME account key, the ACME email and directory, the current certificate chain and key, the VPS bandwidth, any memory overrides, and the latest ACME attempt (see below). Writes go to a temporary file in the same directory, `fsync`, rename, then `fsync` the directory.

`nexus config` is the only way to change the domain, the Reality key, users, and bandwidth. The running daemon reads the file at startup and writes it only when the ACME account key, the certificate, or the latest ACME attempt changes. It refuses to start until bandwidth is set.

```bash
nexus --db /var/lib/nexus/nexus.db config set domain example.com
nexus config set bandwidth 100mbit 100mbit   # up, then down; total for every connection
nexus config set acme-email admin@example.com
nexus config set acme-directory https://acme-v02.api.letsencrypt.org/directory
nexus config gen reality          # prints the client public key and short id
nexus config add user alice       # UUID for VLESS, password for Hysteria2
nexus config del user alice
nexus config set limit rtt 250ms  # optional override; see below
nexus config del limit rtt
nexus config set timezone +08:00  # day boundary for `nexus stat USER`; log timestamps use it too
nexus config set hy2-devices 5    # Hy2 clients per user at once (default 5; restart to apply)
nexus config set obfs on          # Hy2 salamander obfuscation, off by default (see below)
nexus config set ipv6 off         # outbound IPv6 switch, off by default (see below)
nexus config set vless-sessions 512  # VLESS sessions per user at once (default 512; restart to apply)
nexus config check
nexus config show                 # hides the Reality public key, short id, user UUIDs and passwords; no links
nexus config show --reveal        # shows those (never the Reality private key, never client links)
nexus stat                        # who is online, connections per protocol, 24 h / 30 d traffic per user and per decoy page
nexus stat --decoy                # the decoy pages' hits and traffic per day, last 30 days
nexus stat alice                  # one user's traffic for each of the last 30 days
nexus upgrade                     # replace this binary with the latest GitHub release (root)
nexus version
nexus                             # prints this help, exit 0
nexus run                         # runs the server in the foreground (the OpenRC and systemd services use this)
nexus -h
nexus config -h
```

`UP` is the cap on bytes from clients into nexus. `DOWN` is the cap on bytes from nexus out to clients. A bare integer is bytes per second. `kbit`, `mbit`, and `gbit` (and the `kbps` / `mbps` / `gbps` spellings) are decimal bits per second. A token bucket enforces that total. The even split is only among flows that are trying to send right then: an idle session, one blocked on the buffer pool, or one whose transfer already finished does not keep a share. A pacing wait is recomputed within 5 ms, so the last flow picks up bandwidth the others stopped using. Brutal uses `min(that live share, the client's Hysteria-CC-RX)`. With no declared rate the sender is BBR, still bounded by the share. The Hysteria auth response reports the server's ingress share as `Hysteria-CC-RX`.

Global flags: `--db`, `--log` (default `/var/log/nexus/nexus.log`), `--listen` (default `0.0.0.0:443`), `--acme-directory`, and the test-only `--allow-loopback`. `--allow-loopback` is not stored in the database.

The log implements `log::Log`. It buffers writes and, at 32 MiB, renames `nexus.log` to `nexus.log.1` and starts again.

## Backup and restore

All settings, users, keys and the certificate are in the one file `nexus.db` (default `/var/lib/nexus/nexus.db`); the traffic history is in `nexus.db.traffic` next to it and is optional. Both are replaced atomically (temporary file, fsync, rename), so copying them is a consistent backup even while the daemon runs:

```bash
cp -p /var/lib/nexus/nexus.db /var/lib/nexus/nexus.db.traffic /root/
```

To restore, stop the service, put the files back in `/var/lib/nexus/` owned by the daemon's user with mode 0600 (`chown nexus:nexus`, `chmod 600`), and start it again. `nexus.db.lock` and `nexus.db.sock` are recreated and never need to be copied.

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
| `sessions` | Memory-derived VLESS session cap (then bounded by users × `vless-sessions`; the Hysteria2 client cap is users × `hy2-devices`) |
| `quic-window`, `stream-window` | Flow-control windows |
| `per-conn` | Bytes one relay reads at a time |

`nexus config show` prints the inputs and the derived values in sections (server and certificate, Reality, bandwidth and memory, users), with aligned columns and a short Chinese note on the important rows. Without `--reveal` the Reality public key, short id, user UUIDs and passwords are hidden. `--reveal` shows them. The Reality private key and the `vless://` / `hy2://` client links are never printed. The Reality public key is printed as unpadded base64url (43 characters), the form Xray and sing-box take as `publicKey` / `password`; `short_id` is hex. For Hysteria2, the client `auth` field must be `username:password`.
QUIC `max_idle_timeout` is 30 seconds, the same default Hysteria uses; clients keepalive. A Hy2 UDP session still closes after 60 seconds with no payload in either direction. VLESS tunnels (since 0.8.4) and Hy2 TCP streams (since 0.8.2) have no idle timeout, so a long-lived push connection (for example Chrome/FCM `mtalk.google.com:5228`, which is silent for about 5 minutes between heartbeats) is not cut and reopened. It ends when either side closes, when the client sends STOP_SENDING or RESET_STREAM, when the QUIC connection ends (a dead client is dropped after the 30 s QUIC idle timeout), or when a peer is dead: every accepted TCP socket (VLESS clients, including the Reality fallback path) and every outbound TCP socket to the origin enable TCP keepalive (first probe after 60 s of silence, then every 15 s, 4 unanswered probes, so a peer that vanished without a FIN or RST is noticed after about 2 minutes). Before 0.8.4 a VLESS tunnel was also closed after 300 s with no payload. Connections that never finish the handshake or the VLESS request are still bounded by timeouts (3 s for the first byte, 5 s for the handshake, 15 s for the VLESS request, 10 s for the whole decoy-page exchange), and the number of sessions is bounded by the session caps. A client FIN is passed to the origin as a TCP FIN (the origin's reply is still delivered).

On UDP 443 (since 0.11.0): a QUIC connection that has not passed Hy2 `/auth` within 5 seconds of being accepted is closed, whatever PINGs keep it alive, and at most 1 such not-yet-authenticated connection per source (IPv4 address or IPv6 /64), 256 in total, exist at once, handshakes included (since 0.11.1). Such a connection gets at most two decoy answers (`/` and `/favicon.ico`) and is then closed; decoy answers are limited to 2 at once and 5 a second (burst 10) across all sources, and the TCP decoy page likewise (2 at once, a 2-second deadline). Before `/auth` a connection's memory is charged to a small separate pool, and a ClientHello is read in its own buffer pool, so unauthenticated peers never draw on proxy memory. A client stream must deliver its complete request (frame type, Hy2 TCP request or HTTP/3 headers) within 10 seconds or it is reset. Hy2 UDP replies count against the global down bandwidth like uploads count against the up bandwidth (over the cap a datagram is dropped), and at most 256 server-to-client datagrams wait in a connection's send queue; further ones are dropped, as a full router queue drops UDP. A Reality session id is remembered until its hello timestamp plus 61 seconds (the ±60 s window), at most 4096 at once; when that cache is full a new valid client gets the decoy page and the log says `reality replay cache full` (at most once a minute).

Client-initiated QUIC unidirectional streams are limited to three: the HTTP/3 control stream and the two QPACK streams. Any other unidirectional stream type is ignored.

Access log and per-user accounting. Every proxied connection writes two INFO lines to the log: `conn open proto=vless|hy2|hy2-udp user=NAME src=IP:PORT dst=HOST:PORT` when the outbound connection is up (the target is the domain the client sent, or the IP), and `conn close ... dur=SECONDS up=BYTES down=BYTES by=REASON` when it ends. `by=` says what ended it, naming the side that finished first: `origin` (the origin closed its side), `client` (the client finished sending: a Hy2 stream FIN, or a VLESS client closing), `client-reset` (the client abandoned the stream with STOP_SENDING or RESET_STREAM, or a VLESS client reset the TCP connection), `quic-gone` (the QUIC connection ended, for example after the 30 s QUIC idle timeout), `idle` (idle timeout, Hy2 UDP 60 s; VLESS no longer has an idle timeout since 0.8.4), `origin-err` or `client-err` (a read or write failed, with the error kind appended when known, for example `by=origin-err:reset`), `err` (another error) and `unknown`. The value is recorded once, when the relay ends, so it costs nothing while data is forwarded. A Hysteria2 UDP tunnel logs once per session, not per datagram. A target that could not be reached logs `conn fail ... err=...`. The log therefore records which sites each user visits; it is rotated like before (32 MiB, one old generation).

Payload bytes (up = client to server, down = server to client) are counted per user in atomic counters, rolled into hourly buckets once a minute, and written to `<db>.traffic` (same style as the database: magic, checksum, atomic rename) only when something changed, and again on SIGTERM/SIGINT. Buckets older than 30 days are dropped. A crash loses at most the last minute. The same process answers `nexus stat` on a mode-0600 unix socket `<db>.sock` in the data directory, so the CLI has to run as root (or the daemon's user). `nexus stat` shows, per user: VLESS 代理 count, Hy2 代理 count (TCP streams plus UDP sessions), Hy2 客户端 count, source IPs, and up/down/total for the last 24 hours and 30 days, from hourly buckets (24 h is the last 24 hour-buckets, the current one included). Without the daemon it prints the saved history and says the daemon is not running. A user with zero VLESS and Hy2 connections is offline; the daemon table counts online users (at least one active proxied connection). It never prints passwords, UUIDs or links. The output is three box-drawing tables (daemon status, connections, traffic); with the daemon stopped the connections table is left out. The 状态 row shows the running daemon's version, `运行中（v0.5.1）`. The daemon table also has a short resource summary: memory as `实际 3.1 MiB / 占用 14.3 MiB（上限 200 MiB，7%）` and the buffer-pool ledger used/budget. 实际 is the heap the program really holds (the sizes of all live allocations, counted by a thin wrapper around mimalloc); 占用 is the process RSS, which also includes memory the allocator keeps in reserve and has not returned to the system, so 占用 is normally larger than 实际. The percentage and the ceiling (`limit ceiling`, default 200 MiB) are based on RSS. The heap value travels as its own `M` line of the control-socket reply. Counting costs one thread-local read and one relaxed add per allocation or free on that thread's own counter (64 cache-line-padded shards, summed only when `stat` asks), measured at about 3-4 ns per allocation/free pair with no cross-thread contention; the payload rate up/down over the last 10 seconds (sampled once a second by the daemon) against the configured bandwidth; the session caps (see below); and the certificate's remaining days plus the result and UTC time of the latest ACME attempt (a failed attempt adds a 失败原因 row with the short error). Limits in the daemon table are written in full-width parentheses as （上限 …）, with the percentage used for memory and the buffer pool, and rates use Mbps. The only `/` in `nexus stat` is the `n / cap` form of the 连接 table's 合计 rows (below). With the daemon stopped, the daemon table keeps only the 状态 and 证书 groups. Both certificate rows come from the database, so they read the same whether or not the daemon runs. 上次续期 reads 从未续期 only on a fresh install that has no certificate and no attempt on record:

```
守护进程
┌────────────┬──────────────────────────────────────────────────┐
│ 状态       │ 运行中（v0.5.1）                                 │
│ 在线用户   │ 1 人（共 2 人）                                  │
├────────────┼──────────────────────────────────────────────────┤
│ 内存       │ 实际 3.1 MiB / 占用 14.3 MiB（上限 200 MiB，7%） │
│ 缓冲池     │ 0 B（上限 96 MiB，0%）                           │
├────────────┼──────────────────────────────────────────────────┤
│ VLESS 代理 │ 3（峰值 9）                                      │
│ Hy2 代理   │ 12 个（每客户端上限 1024 TCP、256 UDP）          │
│ Hy2 客户端 │ 2（峰值 4）                                      │
│ 内存可承载 │ 每用户 1895 个 VLESS 代理                        │
├────────────┼──────────────────────────────────────────────────┤
│ 上行速率   │ 1.2 Mbps（上限 300 Mbps）                        │
│ 下行速率   │ 18.6 Mbps（上限 300 Mbps）                       │
├────────────┼──────────────────────────────────────────────────┤
│ 证书       │ 还剩 61 天                                       │
│ 上次续期   │ 成功，2026-12-01 03:12 UTC                       │
└────────────┴──────────────────────────────────────────────────┘

连接
┌───────┬────────────┬──────────┬────────────┬───────────────┐
│ 用户  │ VLESS 代理 │ Hy2 代理 │ Hy2 客户端 │ 来源 IP       │
├───────┼────────────┼──────────┼────────────┼───────────────┤
│ alice │          3 │        6 │          1 │ 198.51.100.10 │
│       │          0 │        2 │          1 │ 198.51.100.17 │
│ 合计  │    3 / 512 │        8 │      2 / 5 │               │
├───────┼────────────┼──────────┼────────────┼───────────────┤
│ bob   │    0 / 512 │        0 │      0 / 5 │               │
└───────┴────────────┴──────────┴────────────┴───────────────┘

流量
┌────────────┬───────────────────────────────────────┬───────────────────────────────────────┐
│ 用户       │             过去 24 小时              │              过去 30 天               │
│            ├──────────┬──────────┬─────────────────┼──────────┬──────────┬─────────────────┤
│            │     上行 │     下行 │            合计 │     上行 │     下行 │            合计 │
├────────────┼──────────┼──────────┼─────────────────┼──────────┼──────────┼─────────────────┤
│ alice      │ 18.8 MiB │ 23.5 MiB │        42.3 MiB │ 18.8 MiB │ 23.5 MiB │        42.3 MiB │
│ bob        │  2.6 KiB │ 15.3 KiB │        17.9 KiB │  2.6 KiB │ 15.3 KiB │        17.9 KiB │
├────────────┼──────────┼──────────┼─────────────────┼──────────┼──────────┼─────────────────┤
│ 伪装 VLESS │  6.0 KiB │ 40.0 KiB │ 46.0 KiB (14次) │ 91.0 KiB │  1.2 MiB │ 1.3 MiB (212次) │
│ 伪装 Hy2   │    480 B │  1.6 KiB │   2.1 KiB (3次) │      0 B │      0 B │       0 B (0次) │
└────────────┴──────────┴──────────┴─────────────────┴──────────┴──────────┴─────────────────┘
  上行 = 客户端 → 服务器，下行 = 服务器 → 客户端
  伪装 = 没通过认证、被引到伪装页的访问，不计入用户；括号里是次数
```

**Decoy rows (0.9.0, windows since 0.10.0).** Below a rule at the end of the 流量 table, two rows `伪装 VLESS` and `伪装 Hy2` show the traffic that got the decoy page instead of a proxy, under the same 上行 / 下行 / 合计 columns for the last 24 hours and the last 30 days; the 合计 cell carries the number of hits, `46.0 KiB (14次)` (`0 B (0次)` when none). They are never part of any user's row or total. The history is kept like the users' traffic: hourly buckets (count, up, down) for both pages, rolled from lock-free atomic counters once a minute, pruned after 30 days, in `<db>.traffic`. That file is format version 2 (since 0.10.1 a version 1 file from 0.9.x is not read: it is set aside as `<db>.traffic.bad` and the history starts empty; `nexus.db` is untouched). With the daemon stopped, `nexus stat` reads the decoy rows from the file like the user rows; with the daemon running they come in its reply (`E` lines, so the counters not yet flushed are included). `伪装 VLESS` counts one exchange each time a TCP 443 connection is handed to the decoy site: a wrong or missing SNI, a ClientHello that fails Reality authentication, a replayed Reality ClientHello, and the unrecognized-name alert sent before a certificate exists. Bytes are TLS record bytes on the wire, the ClientHello included. Not counted: connections that never send a valid ClientHello, probes turned away because the per-IP, handshake or decoy slots were full, and the ACME tls-alpn-01 validation. `伪装 Hy2` counts one per HTTP/3 request on UDP 443 that is answered with the decoy page: a wrong password, a source in the `/auth` back-off, a request that is not `/auth`, or an `/auth` that finds the client cap full. Bytes are the HTTP/3 request and the response frames, without QUIC and UDP overhead; the QUIC handshake itself and the 5-second `unauthorized` reply to a Hysteria2 TCP stream sent before login are not counted. The cost is three relaxed atomic adds per decoy exchange and nothing on a proxy path (the TLS record layer keeps one plain byte count per socket read or write).

`nexus stat --decoy` shows the same two pages per day for the last 30 days (`--decoy` is an option, so a user may still be called `decoy`; it cannot be combined with a user name). Days are cut in the configured time zone like `nexus stat USER`, the newest day is on top and the last row is the 30-day total. It asks the daemon (`decoy` request on the control socket, which includes counters not yet flushed) and falls back to `<db>.traffic` when the daemon is stopped:

```
伪装页  最近 30 天每日访问（按北京时间，新的在上）
┌───────────┬───────────────────────────┬──────────────────────────┐
│ 日期      │           VLESS           │           Hy2            │
│           ├──────┬─────────┬──────────┼──────┬─────────┬─────────┤
│           │ 次数 │    上行 │     下行 │ 次数 │    上行 │    下行 │
├───────────┼──────┼─────────┼──────────┼──────┼─────────┼─────────┤
│ 12-11     │   14 │ 6.0 KiB │ 40.0 KiB │    0 │     0 B │     0 B │
│ 12-10     │    1 │   100 B │    200 B │  120 │ 1.0 MiB │ 3.0 MiB │
│ ...       │      │         │          │      │         │         │
├───────────┼──────┼─────────┼──────────┼──────┼─────────┼─────────┤
│ 30 天合计 │   15 │ 6.1 KiB │ 40.2 KiB │  120 │ 1.0 MiB │ 3.0 MiB │
└───────────┴──────┴─────────┴──────────┴──────┴─────────┴─────────┘
```

Daemon stopped (first table only):

```
守护进程
┌──────────┬────────────────────────────┐
│ 状态     │ 未运行                     │
├──────────┼────────────────────────────┤
│ 证书     │ 还剩 61 天                 │
│ 上次续期 │ 成功，2026-12-01 03:12 UTC │
└──────────┴────────────────────────────┘

流量
┌───────┬────────────────────────────────┬────────────────────────────────┐
│ 用户  │          过去 24 小时          │           过去 30 天           │
│       ├──────────┬──────────┬──────────┼──────────┬──────────┬──────────┤
│       │     上行 │     下行 │     合计 │     上行 │     下行 │     合计 │
├───────┼──────────┼──────────┼──────────┼──────────┼──────────┼──────────┤
│ alice │ 18.8 MiB │ 23.5 MiB │ 42.3 MiB │ 18.8 MiB │ 23.5 MiB │ 42.3 MiB │
│ bob   │  2.6 KiB │ 15.3 KiB │ 17.9 KiB │  2.6 KiB │ 15.3 KiB │ 17.9 KiB │
└───────┴──────────┴──────────┴──────────┴──────────┴──────────┴──────────┘
  上行 = 客户端 → 服务器，下行 = 服务器 → 客户端
```


Outbound connections are refused when the address is local, special-purpose, or one of the addresses the configured domain currently resolves to. That set is refreshed every 10 seconds, the same cap as the DNS cache. A NAT guest cannot see its public ingress address, so the domain's answers are what get blocked.

### Session caps in `nexus stat`

Two global caps are shown, both semaphores the daemon holds for the life of a session, both fixed when the daemon starts (change users or the two per-user settings, then restart):

- **VLESS cap** = the smaller of users × `vless-sessions` (default 512 per user) and the memory-derived value from `src/limit.rs` (the memory left after the buffer pool and after the Hy2 reservation below, at 32 KiB per session, 64 to 4096; `limit sessions` overrides the memory value). The memory value stays as the safety net because VLESS session state is real memory.
- **Hy2 cap** = users × `hy2-devices` (default 5 per user). It is not derived from memory. Its state is reserved first: `HY2_STATE_BYTES` per client, 192 KiB of QUIC state plus 1024 streams at about 4 KiB, taken out of the session budget before VLESS gets the rest.

- **VLESS 代理** counts VLESS proxies: one per Reality TCP connection that passed authentication. That is the same number as the VLESS 代理 column of the connections table. At the cap a new authenticated connection is closed. Separately, one user may hold at most `vless-sessions` VLESS sessions: over that, the new session is refused (nothing is evicted, TCP sessions are all live) with `conn fail proto=vless user=NAME src=… dst=… err=session limit N`; it is not a failed login.
- **Hy2 客户端** counts authenticated Hysteria2 QUIC client connections (devices), one per connection after a good `/auth`. At the cap, `/auth` is refused. Per user, at most `hy2-devices` (see the device limit below).

- **Hy2 代理** is the total of proxied TCP streams and UDP sessions over all Hy2 clients, the same number as the Hy2 代理 column of the connections table. It has no global cap. Each QUIC connection may have at most 1024 open streams (`MAX_STREAMS`, raised as streams finish) and 256 UDP sessions.

The daemon table's VLESS 代理 and Hy2 客户端 rows show the current total and the peak since the daemon started, for example `3（峰值 9）`; the caps are per user, so they are in the 合计 row of each user in the 连接 table instead, read from the database: `3 / 512` for VLESS 代理 and `2 / 5` for Hy2 客户端 (the left numbers are padded so the slashes line up). The daemon-wide caps (see above) are enforced but not displayed. One row shows the safety net instead: `内存可承载 │ 每用户 1895 个 VLESS 代理` is the memory-derived VLESS cap divided by the number of users (floor; no row with zero users or from a daemon older than 0.5.1), with `，低于设定的 512` appended when the configured `vless-sessions` is higher, meaning memory would refuse sessions before the per-user cap does. The daemon sends that cap as a 17th field of the `R` line, which older CLIs ignore. Also, the start-up memory line logs `vless_sessions` and `hy2_clients`. The six extra `R` fields still carry the caps, for older CLIs. The values come over the control socket as six extra fields at the end of the `R` line, which older CLIs ignore. A reader skips reply lines of a type it does not know, and `nexus upgrade` only checks the header and the `V` version line, so later releases can add lines without a deployed older `nexus upgrade` mistaking the new daemon for a dead one. A daemon older than 0.4.0 does not send them, so the rows are left out, as they are when the daemon is stopped.

`nexus stat` uses two terms. **代理** is one proxied request that is open now: a VLESS session, or a Hy2 TCP stream or UDP session. **客户端** is a Hy2 QUIC client connection, that is one device. The 连接 table has one column for each: 用户 | VLESS 代理 | Hy2 代理 | Hy2 客户端 | 来源 IP. The 连接 table has one row per user and source IP, so the 来源 IP column holds exactly one address per row and each row carries that address's own counts. The user's name is on the first row only, and the addresses are sorted by their total (VLESS 代理 + Hy2 代理 + Hy2 客户端) with the busiest first, so an idle Hy2 client with no open proxy still shows up. Every user then has a 合计 row with the user's totals: VLESS 代理 and Hy2 客户端 read `n / cap` (the caps are `vless-sessions` and `hy2-devices`), Hy2 代理 is the plain number, and the 来源 IP cell is empty. A user with no connection has only that row, with their name, zeros and the caps. A horizontal rule separates users. The headers carry no caps. A deleted user's row shows plain numbers. The split per address travels as extra fields at the end of the `R` line, one `name|ip=vless/hy2/clients,...` field per online user; the `U` line keeps its ten fields with the per-address total, and no new line type is added, so every older CLI (and the `nexus upgrade` readiness check of an older install) still reads the reply, and a v0.6.0 CLI reading an older daemon shows `-` for the split. The per-user Hy2 client count travels on its own `C\t<user>\t<count>` lines after the `U` lines, so a CLI older than 0.4.1 (which rejects a `U` line that is not ten fields) still reads the reply, and a daemon older than 0.4.1 sends no `C` line, which reads as 0.

### The latest ACME attempt

The daemon stores one record in the database: the time of the latest certificate order, whether it worked, and for a failure a short error (at most 120 bytes, one line). It is flag `0x80` in the body. A success is written in the same atomic store as the new certificate; a failure is written with its own load, change, store under the database lock (failures are at most one per ACME backoff step, so writes are rare). Every attempt overwrites the record, so repeated failures never grow the file. `nexus config` loads and stores the whole body under the same lock, so a config edit keeps the record, and a record write keeps config edits made meanwhile. `nexus stat` reads the record from the file, so a restart or a stopped daemon does not lose it. A database from before the record existed still reads: if it holds a certificate, the certificate's issue time is shown as the last (successful) attempt. A database that has the record cannot be opened by an older nexus (it stops at "trailing bytes"), so go back to an older binary only before the first attempt is recorded, or restore a database backup.

### `nexus stat <user>`: daily traffic

`nexus stat USER` shows one user's traffic for each of the last 30 days as a box table: 日期 (MM-DD), 上行, 下行, 合计, and 比例, a bar scaled to the busiest day. The newest day is on top and the last row is the 30-day total. Days without traffic show 0 B. Today is partial, and so is the oldest day, because the history keeps 30 × 24 hourly buckets.

**Device limit.** Each user may hold at most N authenticated Hysteria2 QUIC client connections at once (N = `hy2-devices`, default 5, 1 to 255; `nexus config set hy2-devices N`, `nexus config del hy2-devices`, shown in `nexus config show`; the daemon reads it at start, so restart to apply). It is a global value, there is no per-user override. The value is stored as a second entry in the same database extension section as the timezone; older databases read as the default.

When a connection authenticates and its user is already at N, nexus looks at that user's connections and takes the one with the longest silence (time since the last authenticated packet from the client, `Conn::last_rx`). If that silence is **more than 20 seconds** the old connection is closed (CONNECTION_CLOSE, application error `0x107`, H3_EXCESSIVE_LOAD) and the new one is accepted, with the INFO line `device evict user=NAME src=OLD silent=Ns for src=NEW`. Otherwise every connection is alive and the **new** one is refused: it is closed with the same `0x107` application error and the log gets `conn fail proto=hy2 user=NAME src=IP:PORT dst=- err=device limit N (quietest Ms)`. A connection that is heartbeating is never evicted, so an always-on PC keeps its slot while a phone that changed networks has to wait until its stale connection has been quiet for 20 s (it is gone after at most 30 s, our idle timeout, anyway). The refusal happens after the password was verified, so it is not a failed login: it does not touch the per-IP AuthBackoff, and a client sees an application close, not the decoy page a wrong password gets.

The 20 s threshold is twice the client keepalive. sing-box's hysteria2 outbound (sing-quic, which NekoBox uses; the official Hysteria client has the same defaults) runs quic-go with `KeepAlivePeriod` 10 s and `MaxIdleTimeout` 30 s (`DefaultKeepAlivePeriod` / `DefaultMaxIdleTimeout` in sing-quic `hysteria/protocol.go`, used by `hysteria2/client.go`). A live client sends something at least every ~10 s, so 20 s means two keepalives in a row were lost, and it is still below our 30 s idle timeout.

Days are cut at midnight in a configurable offset. When none is set, the host's current local offset from `/etc/localtime` is used, and Beijing time (UTC+08:00) when that file is missing (Alpine without `tzdata`). `nexus config set timezone OFFSET` takes `+08:00`, `-05:00`, `+05:30`, `utc`; `nexus config del timezone` restores the default. Since 0.11.3 the log timestamps (`--log`, default `/var/log/nexus/nexus.log`) use this offset too when it is set explicitly, written with the offset (`2026-12-14T21:13:16+08:00`); when `timezone` is not set they stay UTC with `Z` as before (the host offset and Beijing default are not used for the log). The daemon reads it at start, so restart the service after changing it. The title says which one is used (「按北京时间」 or 「按 UTC+05:30」). The offset is stored in an extension section at the end of the database body (a count of fields, then type/length/value entries; unknown types are skipped), so databases without it read as before.

A user that was deleted but still has history works and is marked （已删除）. An unknown user is an error (exit 1): 「没有这个用户：NAME」. With the daemon running the CLI asks it for the hourly history (control socket request `history`), which includes counters not yet written to `<db>.traffic`; without the daemon it reads the file.

```
alice  最近 30 天每日流量（按北京时间，新的在上）
┌───────────┬───────────┬───────────┬───────────┬──────────────────────┐
│ 日期      │      上行 │      下行 │      合计 │ 比例                 │
├───────────┼───────────┼───────────┼───────────┼──────────────────────┤
│ 12-10     │ 309.3 KiB │   4.0 MiB │   4.3 MiB │ ▏                    │
│ 12-09     │   3.4 MiB │  44.9 MiB │  48.3 MiB │ █▍                   │
...
├───────────┼───────────┼───────────┼───────────┼──────────────────────┤
│ 30 天合计 │ 757.2 MiB │   9.8 GiB │  10.5 GiB │                      │
└───────────┴───────────┴───────────┴───────────┴──────────────────────┘
  上行 = 客户端 → 服务器，下行 = 服务器 → 客户端；守护进程未运行，只统计已落盘的流量
```

## Hysteria2 obfuscation (salamander)

```
nexus config set obfs on     # makes a new random password, restart to apply
nexus config show --reveal   # the 混淆 obfs row shows it
nexus config set obfs off    # deletes the password (same as: config del obfs)
```

Default off. Turn it on when plain Hysteria2 is blocked or throttled on your network: the QUIC handshake of a plain Hy2 server is recognizable on the wire, while salamander makes every UDP datagram look like random bytes. It is the same scheme as official Hysteria 2 and sing-box (sing-quic), so sing-box, NekoBox and the official client work with it. Each datagram is an 8-byte random salt followed by the QUIC packet XORed with `BLAKE2b-256(password || salt)`, repeated over the packet. It is not encryption (QUIC/TLS still protects the payload); it only hides the protocol. Turning it on creates a 32-character URL-safe random password (the minimum the protocol accepts is 4 bytes); turning it off deletes it, and turning it on again makes a **new** password, so rotating means `off` then `on` (or just `on` again), after which every client has to be updated. `config show` hides the password without `--reveal`; links are never printed.

Trade-offs:

- **All UDP 443 traffic must be obfuscated while it is on.** Plain QUIC is not accepted, every client has to use the same password, and a client without it cannot connect at all.
- **The HTTP/3 decoy page is unreachable on UDP.** A browser or a prober that speaks plain HTTP/3 to UDP 443 gets nothing (the datagrams fail to unwrap and are dropped). The decoy on TCP 443 (Reality fallback) is unaffected.
- Each datagram is 8 bytes larger, and one BLAKE2b-256 hash plus an XOR runs per packet. Measured against a real sing-box client on the build box: 200 MiB through the daemon cost 157 CPU ticks with salamander and 154 without (about 2%), and the throughput was the same (the 1 Gbit/s bandwidth setting was the limit).
- It does not change TCP/VLESS.

sing-box client (`outbounds`):

```json
{
  "type": "hysteria2",
  "server": "your.domain",
  "server_port": 443,
  "password": "USER:PASSWORD",
  "obfs": { "type": "salamander", "password": "THE-OBFS-PASSWORD" },
  "tls": { "enabled": true, "server_name": "your.domain" }
}
```

In NekoBox fill the Hysteria2 profile's obfuscation password with the same value (it implies salamander). Official Hysteria 2 clients take `obfs: { type: salamander, salamander: { password: ... } }`.

How it was checked: the keystream and wire format match vectors printed by the official Hysteria Go code (`extras/obfs/salamander.go`, run with `golang.org/x/crypto/blake2b`) and Python `hashlib.blake2b`; a real sing-box 1.14.8 `hysteria2` outbound with salamander fetched 200 MiB through the daemon byte-for-byte; a wrong password, a client without obfs against an obfs server, and an obfs client against a plain server all fail to connect; with obfs off the same client without obfs works as before.

## IPv6 on the host

**Outbound IPv6 switch (default off).**

```
nexus config set ipv6 on     # allow outbound IPv6 (automatic route detection below)
nexus config set ipv6 off    # never dial global IPv6 (default)
nexus config del ipv6        # same as off
```

The default is off: VLESS TCP, Hysteria2 TCP streams and Hysteria2 UDP sessions never connect to a global IPv6 address, whether or not the host has an IPv6 route. A target that only has AAAA records then fails with `ipv6 disabled` (one `conn fail` line). Turn it on with `nexus config set ipv6 on` to get the automatic behavior described next. The setting is stored in the database extension section (absent means off, so older databases read as off), and the daemon reads it at startup, so a change needs a restart (`rc-service nexus restart`, or `systemctl restart nexus` on systemd), like the other config keys. `nexus config show` has a row `IPv6 出站 ipv6`. The startup log says `ipv6=disabled (config)` when the switch is off; otherwise `ipv6=on` or `ipv6=off (no route)`.

> **注意：开启 IPv6 出站有很大风险被谷歌判定为中国（送中），除非确认 IPv6 网段干净，否则建议保持关闭。**
>
> `nexus config set ipv6 on` prints this warning after saving, and the daemon writes it to the log at startup while the switch is on.

When the switch is on:

At startup nexus checks whether the host can reach the IPv6 internet: a UDP `connect` to a public IPv6 address (`2606:4700:4700::1111`), which only looks up the route and sends no packet. If IPv6 sockets cannot be created, it falls back to `/proc/net/ipv6_route` (a `::/0` route that is not the kernel's reject route). It logs one line, `ipv6=on` or `ipv6=off (no route)`, and checks again every 5 minutes, logging only when the answer changes. While the host has no IPv6 route, AAAA addresses are skipped for outbound connections (VLESS TCP, Hysteria2 TCP streams and UDP sessions), so no attempt fails with `ENETUNREACH` and nothing is logged for it. If a name has only AAAA records, the connection fails with `ipv6 unavailable (no route)`. Link-local IPv6 targets are not skipped.

The access log lines `conn open`, `conn close` and `conn fail` carry `fam=4` or `fam=6`: the address family of the remote address the server connected to (for `conn fail`, of the last address it tried). It is left out when no remote address is known, for example a session-limit refusal or a DNS failure. It is a static string, so it costs no allocation.

## Outbound connections (Happy Eyeballs)

When a proxied target is a domain name, nexus resolves A and AAAA and connects to the addresses with Happy Eyeballs (RFC 8305), the same for VLESS TCP, Hysteria2 TCP streams and Hysteria2 UDP sessions. The addresses are interleaved by family (IPv6 first, as in RFC 6724). The next address is tried when the previous attempt fails or after 250 ms, whichever comes first, so an address that fails at once (for example ENETUNREACH on a host without an IPv6 route) starts the next one at once, and a black-holed address does not hold up the other family. All attempts share one 10 s deadline (`CONNECT_TIMEOUT`). If every attempt fails, one `conn fail` line is written with the error of the attempt that failed last.

A family that answers with a "no route" error (ENETUNREACH, EHOSTUNREACH, address not available) is remembered as unreachable for 5 minutes, and its addresses are moved behind the other family's, so on a host without IPv6, IPv4 is tried first and the failed IPv6 attempt is skipped. A later successful connection on that family clears the mark. For Hysteria2 UDP sessions the socket is connected to the chosen target, which fails at once for a family with no route, so the session uses an address the server can send to.

## Hysteria2 password backoff

A failed `/auth` (wrong Hysteria2 password) blocks the source for 10 s, a second failure for 20 s, then 40 s, 80 s and so on, doubling with no upper limit (the exponent stops growing at 30, about 340 years, so the arithmetic cannot overflow). The source is the IPv4 address or the IPv6 /64. While a source is blocked, every `/auth` from it gets the same decoy page as an unknown path, even with the correct password, and a blocked attempt is not counted as another failure. A correct password from an unblocked source clears its count. After 24 hours with no failure past the end of the current block, the source is forgotten and the next failure is 10 s again. The state is in memory only: restarting the daemon clears every block. The table holds at most 4096 sources; when it is full, forgotten sources are dropped first, then the one whose block ends soonest, so a flood of new addresses cannot grow memory or evict a source that is blocked for long.

## Upgrade

```bash
nexus upgrade                 # as root: download, verify, replace, restart
nexus upgrade --check         # only report whether a newer release exists
nexus upgrade --force         # reinstall the latest release even if not newer
nexus upgrade --no-restart    # replace the binary, leave the service alone
```

The latest tag comes from the redirect of `https://github.com/wudixiaotie/nexus/releases/latest` (no API, no rate limit). `nexus upgrade` downloads `nexus-linux-amd64` or `nexus-linux-arm64` (by CPU) and `SHA256SUMS` from that release over HTTPS with the built-in rustls client, checks the SHA-256, runs the new binary once (`nexus version` must print the release's version), copies the old binary to `<path>.bak` (normally `/usr/local/bin/nexus.bak`), and renames the new file over the old one from a temporary file in the same directory. The version comparison is plain `major.minor.patch`; if the release is not newer it prints 已是最新 and stops.

When the daemon is running it is restarted through the service manager that has the `nexus` service: `systemctl restart nexus` on a systemd host that has the unit (`deploy_ubuntu.sh`), otherwise `rc-service nexus restart` when the OpenRC service exists (`deploy.sh`); with neither, the command says to restart it yourself. The rollback and the status hints use the same manager. A stopped daemon is left stopped. Then it waits up to 10 seconds for the daemon to answer on `<db>.sock` with the new version. If it does not, the `.bak` binary is put back, the service is restarted again, and the command exits with 1. It needs root and prints the steps in Chinese:

```
当前版本  v0.3.0
最新版本  v0.3.1
已下载    nexus-linux-amd64（3.6 MiB）
SHA256    校验通过
已替换    /usr/local/bin/nexus（旧版本备份为 /usr/local/bin/nexus.bak）
已重启    rc-service nexus restart
守护进程  已在运行 v0.3.1
```

`SHA256SUMS` is a file in the same release as the binary. It catches a corrupted or truncated download, but whoever could replace the binary in the release could replace the checksum file too: it protects integrity, not authenticity. Authenticity rests on the HTTPS connection to github.com and on the release being the owner's. The running binary compares the `version` in `Cargo.toml` with the release tag, so bump `Cargo.toml` (and `Cargo.lock`) before tagging a release.

For testing only, `NEXUS_UPGRADE_BASE` replaces the releases URL (with `NEXUS_ACME_ROOT` for a private CA), `NEXUS_UPGRADE_RESTART` replaces the restart command, and `NEXUS_UPGRADE_ALLOW_NONROOT` skips the root check.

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
./deploy/deploy.sh
```

The script takes no arguments and asks for seven things in order, each prompt with an example: the name (becomes hostname `vps-node1`; e.g. `node1`), the full domain (e.g. `proxy.example.com`; it must already resolve to the host), the up bandwidth (e.g. `100mbit`), the down bandwidth (e.g. `100mbit`), the user names separated by spaces (e.g. `alice bob`; the daemon needs at least one, and no names are built in), and an optional ACME account email (e.g. `admin@example.com`; press Enter to store none), and a GitHub read-only token (e.g. `github_pat_...`; required while the repository is private, press Enter to skip for a public one; the input is not echoed). Each answer is checked before anything is changed. It needs a terminal (it reads `/dev/tty` when run through a pipe). More users can be added later with `nexus config add user NAME` (restart to apply). Up is client to nexus, down is nexus to client. The script installs the latest GitHub release (`nexus-linux-amd64` or `nexus-linux-arm64`, checked against `SHA256SUMS`), creates the `nexus` user and `/var/lib/nexus` (mode 0700), installs `deploy/nexus.openrc`, and writes the domain, ACME email and directory, bandwidth, Reality key and users only through `nexus config`. It is meant for a freshly reinstalled system and has no `--force` option. It then waits for the TLS-ALPN-01 certificate and checks that `https://<domain>/` serves the fallback page.

On a fresh Ubuntu host (22.04 / 24.04 or later, systemd), use the Ubuntu counterpart instead. It asks the same seven questions and does the same steps, with `apt-get`, a systemd unit `/etc/systemd/system/nexus.service` (user `nexus`, `CAP_NET_ADMIN` and `CAP_NET_BIND_SERVICE`, `LimitNOFILE=65536`, restart on failure), `/etc/sysctl.d/99-nexus.conf`, and the login banner in `/etc/update-motd.d/00-nexus` (the default Ubuntu MOTD scripts are made non-executable). It leaves both the host firewall and the SSH configuration untouched (no `nftables`, `ufw` or `sshd_config` changes, and no check of `/root/.ssh/authorized_keys`), so make sure TCP 443 and UDP 443 are allowed if a firewall is in use. It stops if the system is not Ubuntu or Debian, or if systemd is not running. The script can also be piped, since the prompts are read from `/dev/tty`:

```bash
./deploy/deploy_ubuntu.sh
curl -fsSL https://raw.githubusercontent.com/wudixiaotie/nexus/master/deploy/deploy_ubuntu.sh | sudo bash
```

### Private repository (since 0.11.2)

With the repository private, `raw.githubusercontent.com` and `github.com/.../releases/download` answer 404. Create a Fine-grained personal access token for this repository only, with `Contents: Read-only`, and bootstrap through `api.github.com`:

```bash
curl -fsSL -H "Authorization: Bearer $TOKEN" -H "Accept: application/vnd.github.raw+json" \
  -o deploy.sh "https://api.github.com/repos/wudixiaotie/nexus/contents/deploy/deploy.sh"
sh deploy.sh          # Ubuntu: deploy_ubuntu.sh, run with bash
```

Paste the token at the last prompt (`7/7`). The script then reads the latest release from `https://api.github.com/repos/wudixiaotie/nexus/releases/latest`, downloads `nexus-linux-<arch>` and `SHA256SUMS` from the assets' API URLs (and `deploy/nexus.openrc` from `/contents/...?ref=<tag>`), and saves the token to `/var/lib/nexus/github.token` (owner root, mode 600, not readable by the `nexus` service user). The token goes to `curl` on stdin, never on its command line, and is never printed. With an empty answer the public flow is unchanged.

`nexus upgrade` reads the token from the environment variable `NEXUS_GITHUB_TOKEN` first, else from the first line of `github.token` in the database's directory (`/var/lib/nexus/github.token` for the default `--db`); both are optional. With a token it reads the release from the API and downloads the assets with `Accept: application/octet-stream`; the `Authorization` header is sent to the first host only and dropped as soon as a redirect leaves it (GitHub redirects asset downloads to its storage host, which rejects the header), and errors never contain the token. Without a token it keeps the public redirect flow, and an HTTP 404 on it adds a hint to save the token or set the variable. The database format is unchanged.

`nexus upgrade` restarts the systemd unit itself (`systemctl restart nexus`), the same way it restarts the OpenRC service on Alpine.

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
| `blake2` (`default-features = false`) | BLAKE2b-256 for the Hysteria2 salamander keystream. |
| `sha2`, `hkdf`, `hmac` | TLS 1.3 / QUIC key schedule, Reality `auth_key`, and the database checksum. |
| `rand_core` / `getrandom` | Keys, short ids, passwords, record nonces. |
| `subtle` | Constant-time compares for Finished and Reality auth. |
| `rustls` + `webpki-roots` (ring, not aws-lc-rs) | Outbound ACME HTTPS only. The server handshake is in-tree, so the musl build does not need cmake. |
| `log` | The trait the rotating logger implements. |
| `mimalloc` (`default-features = false`) | Connection objects and header maps are not in the block pools. The VLESS and QUIC pools cap traffic buffers at the sizes derived at startup; mimalloc returns the rest to the OS when the purge env vars are set. |

## Layout

`config` (binary database and `nexus config`), `cli`, `log`, `limit` (startup memory plan), `bw` (token bucket and fair share), `pool` (separate VLESS and QUIC budgets), `timer`, `dns`, `guard`, `crypto`, `tls` (handshake, records, DER), `reality`, `vless`, `vision`, `quic`, `h3`, `hy2`, `http`, `acme`, `server`.

Handshake slots are 32, VLESS sessions 128, Hysteria2 sessions 32. Reality's encrypted handshake records are padded out to the same lengths as the fallback flight for the current certificate. Before a certificate exists, that target is 3072 bytes of handshake messages.
