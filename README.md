# Nexus

极简多用户 OpenAI 兼容聊天服务端。0.2 起在同一进程里终止 HTTPS：ACME TLS-ALPN-01、伪装页、`/nexus` 静态页和 `/nexus/api/*`。前面用 [shoes](https://github.com/cfal/shoes) 接 443，不再需要 Caddy 或 sing-box。

## 路由

监听 `127.0.0.1:8888`（可用位置参数改端口）。

| 路径 | 行为 |
|---|---|
| `/nexus/api/*` | 原来的登录、对话、补全接口 |
| `/nexus`、`/nexus/*` | [web/index.html](web/index.html) |
| `/` 和其他路径 | `<html><body><h1>Service is running.</h1></body></html>` |

未设置 `NEXUS_DOMAIN` / `--domain`，或显式 `--http` 时，仍是明文 HTTP，本机可以直接用。设置域名后只在这个地址上做 TLS，证书是 ECDSA P-384。

## 本地

```bash
./nexus provider add openai sk-xxx
./nexus provider list
./nexus user create alice

./nexus serve                  # 127.0.0.1:8888 明文
./nexus serve 6666
./nexus serve --domain example.com   # HTTPS + ACME
./nexus reality-key            # shoes Reality 用的 X25519 私钥/公钥，base64url
```

证书写到 `/var/lib/nexus/certs/<域名>.crt`（0644）和 `.key`（0640）。目录 0750。ACME 账户在同目录 `account.json`，0600。剩余不足 30 天会续期，下一握手即用新证。占位自签证书只在内存里，不会写盘，避免 shoes 拿去给 TUIC。

TLS 用 rustls + aws-lc-rs，密钥交换优先 `X25519MLKEM768`。出站请求仍走 reqwest 的 ring，不链接 OpenSSL。

## Alpine：nexus + shoes

`deploy/alpine.sh <VPS_NAME>` 假定域名是 `<domain>`。它会：

1. 512M swap、`swappiness=20`、关掉 IPv6、`fq` + `bbr`。
2. nftables 默认丢弃，只放行 SSH、443/tcp、443/udp。
3. 装 shoes musl 构建。nexus 用已有的 `/usr/local/bin/nexus`，或 `NEXUS_BIN=`，或 GitHub release 里的 `nexus`。先打 tag（`v*`）让 CI 产出这个静态文件，再跑脚本。
4. 生成 alice 的 Reality / TUIC 凭据。bob 的备用 UUID 和密码写在 `/etc/shoes/users.env`（0600），**不会**进 shoes 配置。当前 shoes 每个 VLESS 块只有一个 `user_id`，每个 TUIC 块只有一对 uuid/password。
5. 先只起 Reality（TCP 443 落到 `127.0.0.1:8888`，SNI 必须是这个域名，Let's Encrypt 的 `acme-tls/1` 才能进来），等证书落盘后再把 TUIC（UDP 443）写进配置并重启 shoes。TUIC 没有 `congestion_control` 字段；BBR 是系统 sysctl，客户端自己再开 bbr。
6. 出站规则拒绝 `10/8`、`172.16/12`、`192.168/16`、`127/8`、`100.64/10`、`fc00::/7`、`fe80::/10`、`::1`，其余 `direct`。这只管被代理的目标，不管 Reality 回落到本机 8888。

可选：`DNS_TOKEN=... SSH_PORT=22 deploy/alpine.sh <VPS_NAME>`。

模板见 [deploy/shoes.yaml.template](deploy/shoes.yaml.template)。

### 客户端

- VLESS + Reality，TCP 443，flow `xtls-rprx-vision`，security `reality`，SNI = 域名，fingerprint `chrome`，public key / short id 用部署脚本打印的值。
- TUIC v5，UDP 443，uuid + password，TLS 用公网证书，ALPN `h3`，congestion `bbr`，关闭 0-RTT。
- sing-box、v2rayN、Shadowrocket、Mihomo 都可以。换 bob 时改配置里的 uuid/password 再重启 shoes。

## 编译

发布配置已是 `opt-level = z`、LTO、`codegen-units = 1`、`panic = abort`、strip。aws-lc-sys 需要 cmake。

```bash
apk add --no-cache curl gcc g++ musl-dev cmake make
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source "$HOME/.cargo/env"
rustup target add x86_64-unknown-linux-musl

CC_x86_64_unknown_linux_musl=musl-gcc \
  cargo build --release --locked --target x86_64-unknown-linux-musl
```

二进制：`target/x86_64-unknown-linux-musl/release/nexus`。
