# Nexus

极简多用户 OpenAI 兼容聊天服务端。设置域名后，同一进程里做 HTTPS：ACME TLS-ALPN-01、伪装页、`/nexus` 页面和 `/nexus/api/*`。

## 路由

监听 `127.0.0.1`，默认端口 8888（位置参数可改）。

| 路径 | 行为 |
|---|---|
| `/nexus/api/*` | 登录、对话、补全 |
| `/nexus`、`/nexus/*` | [web/index.html](web/index.html) |
| `/` 和其他路径 | `<html><body><h1>Service is running.</h1></body></html>` |

未设置 `NEXUS_DOMAIN` / `--domain`，或显式 `--http` 时，仍是明文 HTTP。设置域名后只在这个地址上做 TLS，证书是 ECDSA P-384。

## 使用

```bash
./nexus provider add openai sk-xxx
./nexus provider list
./nexus user create alice

./nexus serve                  # 127.0.0.1:8888 明文
./nexus serve 6666
./nexus serve --domain example.com   # HTTPS + ACME
```

证书写到 `/var/lib/nexus/certs/<域名>.crt`（0644）和 `.key`（0600）。目录 0750。ACME 账户在同目录 `account.json`，0600。剩余不足 30 天会续期，下一握手即用新证。还没有证书时，内存里放一张自签占位证，不写盘。

TLS 用 rustls + aws-lc-rs，密钥交换优先 `X25519MLKEM768`。出站请求仍走 reqwest 的 ring，不链接 OpenSSL。

## 编译

发布配置是 `opt-level = z`、LTO、`codegen-units = 1`、`panic = abort`、strip。aws-lc-sys 需要 cmake。

```bash
apk add --no-cache curl gcc g++ musl-dev cmake make
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source "$HOME/.cargo/env"
rustup target add x86_64-unknown-linux-musl

CC_x86_64_unknown_linux_musl=musl-gcc \
  cargo build --release --locked --target x86_64-unknown-linux-musl
```

二进制：`target/x86_64-unknown-linux-musl/release/nexus`。
