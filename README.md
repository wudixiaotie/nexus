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
| `mimalloc` (`default-features = false`) | Connection objects and header maps are not in the block pool. The pool caps traffic buffers at 64 MiB so the process stays under the 200 MiB ceiling; mimalloc is what returns the rest to the OS when the purge env vars are set. |

## Layout

`config` (binary database and `nexus config`), `cli`, `log`, `pool` (4/8/16 KiB blocks, 64 MiB budget), `timer`, `dns`, `guard`, `crypto`, `tls` (handshake, records, DER), `reality`, `vless`, `vision`, `quic`, `h3`, `hy2`, `http`, `acme`, `server`.

Traffic buffers come from the pool. Past the budget, allocation fails and the connection is dropped. Handshake slots are 32, VLESS sessions 128, Hysteria2 sessions 32.
