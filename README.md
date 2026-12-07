# Nexus

极简多用户 OpenAI 兼容聊天服务端，支持多模型供应商。

## 功能

- 多用户隔离（每个用户独立对话）
- 多模型供应商（数据库配置 base_url + key）
- 同一对话内可随时切换模型
- CLI 管理用户和供应商
- SQLite 存储，内存占用极低

## 使用

```bash
# 添加模型供应商
./nexus provider add openai https://api.openai.com/v1 sk-xxx
./nexus provider add claude https://api.anthropic.com/v1 sk-ant-xxx
./nexus provider list

# 创建用户
./nexus user create alice

# 启动服务（默认 8080，可指定端口）
./nexus serve
./nexus serve 6666
```

## 在 Alpine 上编译

TLS 走 rustls（`ring`），SQLite 用 `bundled`，不需要系统 OpenSSL。

```bash
apk add --no-cache curl gcc musl-dev
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source $HOME/.cargo/env
rustup target add x86_64-unknown-linux-musl

cargo build --release --locked --target x86_64-unknown-linux-musl
# 二进制：target/x86_64-unknown-linux-musl/release/nexus
```
