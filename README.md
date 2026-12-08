# Nexus

One statically linked binary. It serves VLESS + XTLS-Vision + Reality on TCP 443, Hysteria2 on UDP 443, an ACME tls-alpn-01 client, and a built-in static page for everyone else.

## State

There is no text config and no SQLite database. All state lives in one custom binary file, `/var/lib/nexus/nexus.db` (override with `--db`). Mode is `0600`. It is not meant to be edited by hand.

The file starts with the magic `NXDB`, a 16-bit format version (`1`), the body length, and the first 16 bytes of `SHA-256` over the body. The body holds the domain, the Reality private key and 8-byte `short_id`, users (UUID plus Hysteria2 password), the ACME account key, and the current certificate chain and key. Writes go to a temporary file in the same directory, `fsync`, rename, then `fsync` the directory.

`nexus config` is the only way to change the domain, the Reality key, and users. The running daemon reads the file at startup and writes it only when the ACME account key or the certificate changes.

```bash
nexus --db /var/lib/nexus/nexus.db config set domain example.com
nexus config gen reality          # prints the client public key and short id
nexus config gen user alice       # UUID for VLESS, password for Hysteria2
nexus config rm user alice
nexus config check
nexus config show                 # redacts private keys; prints client links
```

Global flags: `--db`, `--log` (default `/var/log/nexus.log`), `--listen` (default `0.0.0.0:443`), `--acme-directory`, and the test-only `--allow-loopback`. `--allow-loopback` is not stored in the database.

The log implements `log::Log`. It buffers writes and, at 32 MiB, renames `nexus.log` to `nexus.log.1` and starts again.

## Before the first certificate

Until ACME has written a certificate, an authenticated Reality client still completes TLS and can use VLESS. A probe that fails Reality authentication is closed with no TLS bytes at all, because there is no fallback certificate yet. Hysteria2 stays unbound until that certificate is committed. Wait until `nexus config show` prints a certificate expiry before counting on the camouflage page or on UDP 443.

## Clock

Reality rejects a ClientHello whose timestamp is more than 60 seconds from the server clock, and ACME does the same with its nonces and certificate lifetimes. The host needs NTP (chrony is the usual choice). At startup the process logs a warning if the clock is earlier than the time this binary was built.

## Memory

The 200 MiB ceiling is split like this:

| Piece | Budget |
|---|---|
| Process, tokio, mimalloc arenas, certificates | about 40 MiB, not a hard pool |
| VLESS block pool | 16 MiB |
| QUIC block pool, including reserved receive windows | 48 MiB |
| Headroom under 200 MiB | the rest |

The two pools do not borrow from each other, so a full set of Hysteria2 sessions cannot take the buffers VLESS needs. QUIC's receive window starts at most at 1 MiB per connection and only after `reserve` succeeds against the QUIC pool (64 KiB of that pool is left for packet scratch). QUIC flow-control offsets only increase, so under pressure new connections are offered a smaller window and existing ones are not raised with `MAX_DATA`. Bytes a client was permitted to send are covered by that reservation and are not dropped to save memory.

QUIC `max_idle_timeout` is 30 seconds, the same default Hysteria uses; clients keepalive. A proxied TCP or UDP tunnel still closes after 300 seconds with no payload in either direction.

Client-initiated QUIC unidirectional streams are limited to three: the HTTP/3 control stream and the two QPACK streams. Any other unidirectional stream type is ignored.

Outbound connections are refused when the address is local, special-purpose, or one of the addresses the configured domain currently resolves to. That set is refreshed every 10 seconds, the same cap as the DNS cache. A NAT guest cannot see its public ingress address, so the domain's answers are what get blocked.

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

## Dependencies

| Crate | Why it is here |
|---|---|
| `tokio` (`rt`, `net`, `time`, `macros`, `io-util`, `sync`) | Current-thread runtime, TCP/UDP, timers, semaphores. Built with `Builder::new_current_thread()` and `max_blocking_threads(2)`. |
| `aes-gcm`, `aes` | TLS 1.3 and QUIC payload AEAD, Reality session-id AEAD, and the single-block AES used for QUIC header protection. |
| `x25519-dalek` (`static_secrets`) | Reality's long-term X25519 key is loaded from the database. ring cannot construct an X25519 private key from raw bytes. |
| `p384`, `ecdsa` | Let's Encrypt certificate, ACME account (ES384), and `CertificateVerify`. |
| `ed25519-dalek` | Reality temporary certificate key. The certificate signature field is `HMAC-SHA512`, not an Ed25519 signature; `CertificateVerify` is a real Ed25519 signature. |
| `sha2`, `hkdf`, `hmac` | TLS 1.3 / QUIC key schedule, Reality `auth_key`, and the database checksum. |
| `rand_core` / `getrandom` | Keys, short ids, passwords, record nonces. |
| `subtle` | Constant-time compares for Finished and Reality auth. |
| `rustls` + `webpki-roots` (ring, not aws-lc-rs) | Outbound ACME HTTPS only. The server handshake is in-tree, so the musl build does not need cmake. |
| `log` | The trait the rotating logger implements. |
| `mimalloc` (`default-features = false`) | Connection objects and header maps are not in the block pools. The VLESS and QUIC pools cap traffic buffers at 16 MiB and 48 MiB; mimalloc returns the rest to the OS when the purge env vars are set. |

## Layout

`config` (binary database and `nexus config`), `cli`, `log`, `pool` (separate 16 MiB VLESS and 48 MiB QUIC budgets), `timer`, `dns`, `guard`, `crypto`, `tls` (handshake, records, DER), `reality`, `vless`, `vision`, `quic`, `h3`, `hy2`, `http`, `acme`, `server`.

Handshake slots are 32, VLESS sessions 128, Hysteria2 sessions 32. Reality's encrypted handshake records are padded out to the same lengths as the fallback flight for the current certificate. Before a certificate exists, that target is 3072 bytes of handshake messages.
