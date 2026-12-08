mod gateway;

use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{delete, get, post},
    Json, Router,
};
use clap::{Parser, Subcommand};
use futures_util::Stream;
use std::pin::Pin;
use std::task::{Context, Poll};
use reqwest::Client;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::{net::SocketAddr, sync::Arc};
use tokio::sync::Mutex;
use uuid::Uuid;

type Db = Arc<Mutex<Connection>>;

#[derive(Parser)]
#[command(name = "nexus", about = "Lightweight multi-user OpenAI-compatible chat server", arg_required_else_help = true)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Start the HTTP server
    Serve {
        /// Port on 127.0.0.1 (default: 8888)
        #[arg(default_value = "8888")]
        port: u16,
        /// Public DNS name. Enables HTTPS and ACME TLS-ALPN-01.
        #[arg(long, env = "NEXUS_DOMAIN")]
        domain: Option<String>,
        /// ACME directory URL
        #[arg(long, env = "NEXUS_ACME_DIRECTORY", default_value = "https://acme-v02.api.letsencrypt.org/directory")]
        acme_directory: String,
        /// PEM certificate directory shared with shoes
        #[arg(long, env = "NEXUS_CERT_DIR", default_value = "/var/lib/nexus/certs")]
        cert_dir: std::path::PathBuf,
        /// Force plaintext HTTP even when a domain is set
        #[arg(long)]
        http: bool,
    },
    /// Print an X25519 Reality keypair (base64url, no padding)
    RealityKey,
    /// Manage users
    User {
        #[command(subcommand)]
        action: UserAction,
    },
    /// Manage LLM providers
    Provider {
        #[command(subcommand)]
        action: ProviderAction,
    },
}

#[derive(Subcommand)]
enum ProviderAction {
    /// Add a provider. Known names fill in the base URL.
    /// `nexus provider add openai <key>` or `nexus provider add custom https://example/v1 <key>`
    Add {
        name: String,
        /// Base URL, or the API key when the name is a known provider
        base_url: Option<String>,
        /// API key when a base URL was also given
        api_key: Option<String>,
    },
    /// Show built-in base URLs
    Presets,
    /// List models from one provider so you can pick a default
    Models { name: String },
    /// Set the one model used for this provider
    Model { name: String, model: String },
    /// Delete a provider by name
    Del { name: String },
    /// List all providers
    List,
}

#[derive(Subcommand)]
enum UserAction {
    /// Create a new user. The password is typed hidden, twice.
    Create { name: String },
    /// Set a new password and TOTP secret. The password is typed hidden, twice.
    Passwd { name: String },
    /// Delete a user by name
    Del { name: String },
    /// List all users
    List,
}

#[derive(Clone)]
struct AppState {
    db: Db,
    http: Client,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt::init();

    let cli = Cli::parse();
    let db_path = std::env::var("DB_PATH").unwrap_or_else(|_| "/var/lib/nexus/nexus.db".to_string());
    if let Some(parent) = std::path::Path::new(&db_path).parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }

    let conn = Connection::open(&db_path)?;
    init_db(&conn)?;

    match cli.command {
        Commands::Serve {
            port,
            domain,
            acme_directory,
            cert_dir,
            http,
        } => {
            let state = AppState {
                db: Arc::new(Mutex::new(conn)),
                http: Client::builder().build()?,
            };

            let app = gateway::attach(
                Router::new()
                    .route("/nexus/api/login", post(login))
                    .route("/nexus/api/chat/completions", post(chat_completions))
                    .route("/nexus/api/conversations", get(list_conversations).post(create_conversation))
                    .route("/nexus/api/conversations/{id}", delete(delete_conversation).patch(set_conversation_choice))
                    .route("/nexus/api/conversations/{id}/messages", get(get_messages))
                    .route("/nexus/api/models", get(list_models))
                    .route("/health", get(|| async { "ok" })),
            )
            .layer(axum::extract::DefaultBodyLimit::max(40 * 1024 * 1024))
            .with_state(state);

            let addr: SocketAddr = format!("127.0.0.1:{port}").parse()?;
            if http || domain.is_none() {
                tracing::info!("plaintext HTTP on {addr}");
                let listener = tokio::net::TcpListener::bind(addr).await?;
                axum::serve(listener, app).await?;
            } else {
                let domain = domain.expect("domain");
                tracing::info!("HTTPS on {addr} for {domain}");
                gateway::serve_tls(addr, domain, acme_directory, cert_dir, app).await?;
            }
        }
        Commands::RealityKey => {
            let (private_key, public_key) = gateway::reality_keypair();
            println!("private_key={private_key}");
            println!("public_key={public_key}");
        }
        Commands::User { action } => handle_user_cmd(&conn, action)?,
        Commands::Provider { action } => handle_provider_cmd(&conn, action).await?,
    }

    Ok(())
}

fn init_db(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "
        CREATE TABLE IF NOT EXISTS users (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL UNIQUE,
            created_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS conversations (
            id TEXT PRIMARY KEY,
            user_id TEXT NOT NULL,
            title TEXT NOT NULL DEFAULT 'New Chat',
            created_at INTEGER NOT NULL,
            updated_at INTEGER NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS providers (
            name TEXT PRIMARY KEY,
            base_url TEXT NOT NULL,
            api_key TEXT NOT NULL,
            created_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS messages (
            id TEXT PRIMARY KEY,
            conversation_id TEXT NOT NULL,
            role TEXT NOT NULL,
            content TEXT NOT NULL,
            provider TEXT,
            model TEXT,
            created_at INTEGER NOT NULL,
            FOREIGN KEY (conversation_id) REFERENCES conversations(id) ON DELETE CASCADE
        );
        CREATE INDEX IF NOT EXISTS idx_conv_user ON conversations(user_id);
        CREATE INDEX IF NOT EXISTS idx_msg_conv ON messages(conversation_id);
        CREATE TABLE IF NOT EXISTS sessions (
            token TEXT PRIMARY KEY,
            user_id TEXT NOT NULL,
            created_at INTEGER NOT NULL
        );
        ",
    )?;
    let _ = conn.execute("ALTER TABLE users ADD COLUMN password_hash TEXT NOT NULL DEFAULT ''", []);
    let _ = conn.execute("ALTER TABLE users ADD COLUMN totp_secret TEXT NOT NULL DEFAULT ''", []);
    let _ = conn.execute("ALTER TABLE providers ADD COLUMN default_model TEXT NOT NULL DEFAULT ''", []);
    let _ = conn.execute("ALTER TABLE conversations ADD COLUMN provider TEXT NOT NULL DEFAULT ''", []);
    let _ = conn.execute("ALTER TABLE conversations ADD COLUMN model TEXT NOT NULL DEFAULT ''", []);
    let _ = conn.execute("ALTER TABLE messages ADD COLUMN thinking TEXT NOT NULL DEFAULT ''", []);
    Ok(())
}

fn known_base_url(name: &str) -> Option<&'static str> {
    match name.to_ascii_lowercase().as_str() {
        "openai" => Some("https://api.openai.com/v1"),
        "anthropic" | "claude" => Some("https://api.anthropic.com/v1"),
        "gemini" | "google" => Some("https://generativelanguage.googleapis.com/v1beta/openai"),
        "xai" | "grok" => Some("https://api.x.ai/v1"),
        "deepseek" => Some("https://api.deepseek.com/v1"),
        "mistral" => Some("https://api.mistral.ai/v1"),
        "groq" => Some("https://api.groq.com/openai/v1"),
        "openrouter" => Some("https://openrouter.ai/api/v1"),
        "moonshot" | "kimi" => Some("https://api.moonshot.cn/v1"),
        "zhipu" | "glm" => Some("https://open.bigmodel.cn/api/paas/v4"),
        "qwen" | "dashscope" => Some("https://dashscope.aliyuncs.com/compatible-mode/v1"),
        _ => None,
    }
}

fn preset_rows() -> Vec<(&'static str, &'static str)> {
    vec![
        ("openai", known_base_url("openai").unwrap()),
        ("anthropic", known_base_url("anthropic").unwrap()),
        ("gemini", known_base_url("gemini").unwrap()),
        ("xai", known_base_url("xai").unwrap()),
        ("deepseek", known_base_url("deepseek").unwrap()),
        ("mistral", known_base_url("mistral").unwrap()),
        ("groq", known_base_url("groq").unwrap()),
        ("openrouter", known_base_url("openrouter").unwrap()),
        ("moonshot", known_base_url("moonshot").unwrap()),
        ("zhipu", known_base_url("zhipu").unwrap()),
        ("qwen", known_base_url("qwen").unwrap()),
    ]
}

fn resolve_provider(name: &str, first: Option<String>, second: Option<String>) -> anyhow::Result<(String, String)> {
    let preset = known_base_url(name).map(|s| s.to_string());
    let is_url = |s: &str| s.starts_with("https://") || s.starts_with("http://");
    match (first, second, preset) {
        (Some(url), Some(key), _) if is_url(&url) => Ok((url, key)),
        (Some(url), None, _) if is_url(&url) => Ok((url, prompt_hidden("API Key: ")?)),
        (Some(key), None, Some(url)) => Ok((url, key)),
        (None, None, Some(url)) => Ok((url, prompt_hidden("API Key: ")?)),
        (None, _, None) | (Some(_), None, None) => {
            anyhow::bail!("未知供应商 {name}。请写上地址: nexus provider add {name} https://example/v1 <key>\n或用 nexus provider presets 查看内置名字");
        }
        (Some(url), Some(_), _) => anyhow::bail!("地址要以 http:// 或 https:// 开头: {url}"),
        (None, Some(_), Some(_)) => anyhow::bail!("参数顺序不对"),
    }
}

async fn handle_provider_cmd(conn: &Connection, action: ProviderAction) -> anyhow::Result<()> {
    match action {
        ProviderAction::Add { name, base_url, api_key } => {
            let (base_url, api_key) = resolve_provider(&name, base_url, api_key)?;
            let base_url = base_url.trim_end_matches('/').to_string();
            let now = chrono::Utc::now().timestamp();
            conn.execute(
                "INSERT INTO providers (name, base_url, api_key, created_at, default_model) VALUES (?1, ?2, ?3, ?4, '')
                 ON CONFLICT(name) DO UPDATE SET base_url = excluded.base_url, api_key = excluded.api_key",
                params![name, base_url, api_key, now],
            )?;
            println!("Added provider: {name}");
            println!("{base_url}");
        }
        ProviderAction::Presets => {
            println!("{:<12} BASE_URL", "NAME");
            for (name, url) in preset_rows() {
                println!("{:<12} {url}", name);
            }
        }
        ProviderAction::Models { name } => {
            let row: Option<(String, String)> = conn
                .query_row(
                    "SELECT base_url, api_key FROM providers WHERE name = ?1",
                    params![name],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?;
            let Some((base_url, api_key)) = row else {
                anyhow::bail!("没有这个供应商: {name}");
            };
            let client = Client::builder().build()?;
            let resp = client
                .get(format!("{}/models", base_url.trim_end_matches('/')))
                .header("authorization", format!("Bearer {api_key}"))
                .timeout(std::time::Duration::from_secs(20))
                .send()
                .await
                .map_err(|e| anyhow::anyhow!("拉取模型失败: {e}"))?;
            if !resp.status().is_success() {
                anyhow::bail!("拉取模型失败: {}", resp.status());
            }
            let body = resp.json::<serde_json::Value>().await.map_err(|e| anyhow::anyhow!(e))?;
            let ids = model_ids_from_body(&body);
            if ids.is_empty() {
                anyhow::bail!("这个供应商没有返回模型列表");
            }
            for id in ids {
                println!("{id}");
            }
        }
        ProviderAction::Model { name, model } => {
            let model = clean_model_id(&model);
            if model.is_empty() {
                anyhow::bail!("模型名是空的");
            }
            let n = conn.execute(
                "UPDATE providers SET default_model = ?1 WHERE name = ?2",
                params![model, name],
            )?;
            if n == 0 {
                anyhow::bail!("没有这个供应商: {name}");
            }
            println!("{name} 默认模型: {model}");
        }
        ProviderAction::Del { name } => {
            let n = conn.execute("DELETE FROM providers WHERE name = ?1", params![name])?;
            if n == 0 {
                println!("Provider not found: {}", name);
            } else {
                println!("Deleted provider: {}", name);
            }
        }
        ProviderAction::List => {
            let mut stmt = conn.prepare("SELECT name, default_model, base_url FROM providers ORDER BY name")?;
            let rows = stmt.query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?, row.get::<_, String>(2)?))
            })?;
            println!("{:<16} {:<24} BASE_URL", "NAME", "MODEL");
            for row in rows {
                let (name, model, url) = row?;
                println!("{:<16} {:<24} {}", name, model, url);
            }
        }
    }
    Ok(())
}

fn handle_user_cmd(conn: &Connection, action: UserAction) -> anyhow::Result<()> {
    match action {
        UserAction::Create { name } => {
            let password = prompt_password_twice()?;
            ensure_password(&password)?;
            let (hash, totp) = credentials(&password)?;
            let id = Uuid::new_v4().to_string();
            let now = chrono::Utc::now().timestamp();
            conn.execute(
                "INSERT INTO users (id, name, created_at, password_hash, totp_secret) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![id, name, now, hash, totp],
            )?;
            println!("Created user: {}", name);
            print_totp(&name, &totp);
        }
        UserAction::Passwd { name } => {
            let password = prompt_password_twice()?;
            ensure_password(&password)?;
            let (hash, totp) = credentials(&password)?;
            let user_id: Option<String> = conn
                .query_row("SELECT id FROM users WHERE name = ?1", params![name], |row| row.get(0))
                .optional()?;
            let Some(user_id) = user_id else {
                println!("User not found: {}", name);
                return Ok(());
            };
            conn.execute(
                "UPDATE users SET password_hash = ?1, totp_secret = ?2 WHERE id = ?3",
                params![hash, totp, user_id],
            )?;
            conn.execute("DELETE FROM sessions WHERE user_id = ?1", params![user_id])?;
            println!("Updated user: {}", name);
            print_totp(&name, &totp);
        }
        UserAction::Del { name } => {
            let user_id: Option<String> = conn
                .query_row("SELECT id FROM users WHERE name = ?1", params![name], |row| row.get(0))
                .optional()?;
            let Some(user_id) = user_id else {
                println!("User not found: {}", name);
                return Ok(());
            };
            conn.execute("DELETE FROM sessions WHERE user_id = ?1", params![user_id])?;
            conn.execute("DELETE FROM users WHERE id = ?1", params![user_id])?;
            println!("Deleted user: {}", name);
        }
        UserAction::List => {
            let mut stmt = conn.prepare("SELECT name, created_at FROM users ORDER BY created_at")?;
            let rows = stmt.query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)))?;
            println!("{:<16} CREATED", "NAME");
            for row in rows {
                let (name, ts) = row?;
                let dt = chrono::DateTime::from_timestamp(ts, 0)
                    .map(|d| d.format("%Y-%m-%d").to_string())
                    .unwrap_or_default();
                println!("{:<16} {}", name, dt);
            }
        }
    }
    Ok(())
}

fn prompt_password_twice() -> anyhow::Result<String> {
    let first = prompt_hidden("密码: ")?;
    let second = prompt_hidden("再输入一次: ")?;
    if first != second {
        anyhow::bail!("两次密码不一致");
    }
    Ok(first)
}

fn prompt_hidden(prompt: &str) -> anyhow::Result<String> {
    use std::io::{Read, Write};
    use std::os::fd::AsRawFd;
    eprint!("{prompt}");
    std::io::stderr().flush()?;
    let mut tty = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .map_err(|_| anyhow::anyhow!("请在终端里输入"))?;
    let fd = tty.as_raw_fd();
    let mut old = std::mem::MaybeUninit::<libc::termios>::uninit();
    if unsafe { libc::tcgetattr(fd, old.as_mut_ptr()) } != 0 {
        anyhow::bail!("无法读取终端设置");
    }
    let old = unsafe { old.assume_init() };
    let mut hidden = old;
    hidden.c_lflag &= !libc::ECHO;
    if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &hidden) } != 0 {
        anyhow::bail!("无法关闭密码回显");
    }
    let restore = NoEcho { fd, old };
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        if tty.read(&mut byte)? == 0 {
            break;
        }
        if byte[0] == b'\n' || byte[0] == b'\r' {
            break;
        }
        buf.push(byte[0]);
    }
    drop(restore);
    eprintln!();
    String::from_utf8(buf).map_err(|_| anyhow::anyhow!("密码不是文本"))
}

struct NoEcho {
    fd: i32,
    old: libc::termios,
}

impl Drop for NoEcho {
    fn drop(&mut self) {
        unsafe {
            libc::tcsetattr(self.fd, libc::TCSANOW, &self.old);
        }
    }
}

fn ensure_password(password: &str) -> anyhow::Result<()> {
    if password.chars().count() < 8 {
        anyhow::bail!("密码至少 8 位");
    }
    Ok(())
}

fn credentials(password: &str) -> anyhow::Result<(String, String)> {
    use argon2::password_hash::SaltString;
    use argon2::{Argon2, PasswordHasher};
    let salt_bytes = random_bytes(16)?;
    let salt = SaltString::encode_b64(&salt_bytes).map_err(|e| anyhow::anyhow!(e))?;
    let hash = Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map_err(|e| anyhow::anyhow!(e))?
        .to_string();
    let raw = random_bytes(20)?;
    Ok((hash, base32(&raw)))
}

fn random_bytes(n: usize) -> anyhow::Result<Vec<u8>> {
    use std::io::Read;
    let mut buf = vec![0u8; n];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut buf)?;
    Ok(buf)
}

fn print_totp(name: &str, secret: &str) {
    let url = format!(
        "otpauth://totp/Nexus:{}?secret={}&issuer=Nexus",
        url_encode(name),
        secret
    );
    println!("用手机验证器扫下面的二维码。验证码每 30 秒变一次，密钥只显示这一次。");
    if let Err(err) = print_qr(&url) {
        println!("二维码生成失败: {err}");
    }
    println!("TOTP secret: {secret}");
    println!("{url}");
}

fn url_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn print_qr(data: &str) -> anyhow::Result<()> {
    let code = qrcode::QrCode::with_error_correction_level(data.as_bytes(), qrcode::EcLevel::L)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let w = code.width();
    let q = 1;
    let n = w + q * 2;
    let dark = |x: usize, y: usize| {
        x >= q && y >= q && x < w + q && y < w + q && code[(x - q, y - q)] == qrcode::types::Color::Dark
    };
    let mut y = 0;
    while y < n {
        for x in 0..n {
            let top = dark(x, y);
            let bottom = y + 1 < n && dark(x, y + 1);
            let cell = match (top, bottom) {
                (true, true) => "\u{1b}[30;47m\u{2588}\u{1b}[0m",
                (true, false) => "\u{1b}[30;47m\u{2580}\u{1b}[0m",
                (false, true) => "\u{1b}[30;47m\u{2584}\u{1b}[0m",
                (false, false) => "\u{1b}[47m \u{1b}[0m",
            };
            print!("{cell}");
        }
        println!();
        y += 2;
    }
    Ok(())
}

fn base32(data: &[u8]) -> String {
    const ALPH: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::new();
    let mut buf = 0u32;
    let mut bits = 0;
    for &b in data {
        buf = (buf << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPH[((buf >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(ALPH[((buf << (5 - bits)) & 31) as usize] as char);
    }
    out
}

fn base32_decode(s: &str) -> Option<Vec<u8>> {
    let mut buf = 0u32;
    let mut bits = 0;
    let mut out = Vec::new();
    for c in s.chars() {
        let val = match c {
            'A'..='Z' => c as u32 - 'A' as u32,
            'a'..='z' => c as u32 - 'a' as u32,
            '2'..='7' => c as u32 - '2' as u32 + 26,
            '=' => break,
            _ => return None,
        };
        buf = (buf << 5) | val;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
        }
    }
    Some(out)
}

fn hotp(secret: &[u8], counter: u64) -> u32 {
    use hmac::{Hmac, Mac};
    use sha1::Sha1;
    let mut mac = Hmac::<Sha1>::new_from_slice(secret).expect("hmac key");
    mac.update(&counter.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let off = (digest[19] & 0x0f) as usize;
    let bin = u32::from_be_bytes([digest[off], digest[off + 1], digest[off + 2], digest[off + 3]])
        & 0x7fff_ffff;
    bin % 1_000_000
}

fn totp_ok(secret_b32: &str, code: &str, now: i64) -> bool {
    let Some(secret) = base32_decode(secret_b32.trim()) else {
        return false;
    };
    if secret.is_empty() {
        return false;
    }
    let code = code.trim();
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let step = now.div_euclid(30);
    (-1..=1).any(|delta| format!("{:06}", hotp(&secret, (step + delta) as u64)) == code)
}

#[derive(Deserialize)]
struct LoginReq {
    name: String,
    password: String,
    code: String,
}

async fn login(State(state): State<AppState>, Json(body): Json<LoginReq>) -> Result<Json<serde_json::Value>, StatusCode> {
    use argon2::{Argon2, PasswordVerifier};
    use argon2::password_hash::PasswordHash;
    let db = state.db.lock().await;
    let row: Option<(String, String, String)> = db
        .query_row(
            "SELECT id, password_hash, totp_secret FROM users WHERE name = ?1",
            params![body.name],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let Some((user_id, hash, totp)) = row else {
        return Err(StatusCode::UNAUTHORIZED);
    };
    let parsed = PasswordHash::new(&hash).map_err(|_| StatusCode::UNAUTHORIZED)?;
    if Argon2::default().verify_password(body.password.as_bytes(), &parsed).is_err() {
        return Err(StatusCode::UNAUTHORIZED);
    }
    if !totp_ok(&totp, &body.code, chrono::Utc::now().timestamp()) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let token = Uuid::new_v4().to_string();
    let now = chrono::Utc::now().timestamp();
    db.execute(
        "INSERT INTO sessions (token, user_id, created_at) VALUES (?1, ?2, ?3)",
        params![token, user_id, now],
    )
    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(serde_json::json!({ "token": token })))
}

async fn auth(headers: &HeaderMap, db: &Db) -> Result<String, StatusCode> {
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .ok_or(StatusCode::UNAUTHORIZED)?;
    let key = auth.strip_prefix("Bearer ").unwrap_or(auth);
    let db = db.lock().await;
    let user_id: Option<String> = db
        .query_row(
            "SELECT user_id FROM sessions WHERE token = ?1",
            params![key],
            |row| row.get(0),
        )
        .optional()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    user_id.ok_or(StatusCode::UNAUTHORIZED)
}

#[derive(Deserialize)]
struct ChatRequest {
    model: String,
    messages: Vec<Message>,
    stream: Option<bool>,
    conversation_id: Option<String>,
    provider: Option<String>,   // 新增：指定本次用哪个 provider
    #[serde(flatten)]
    extra: serde_json::Value,
}

#[derive(Serialize, Deserialize, Clone)]
struct Message {
    role: String,
    content: serde_json::Value,
}

fn message_text(content: &serde_json::Value) -> String {
    match content {
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Array(parts) => parts
            .iter()
            .filter_map(|part| {
                if let Some(text) = part.get("text").and_then(|v| v.as_str()) {
                    if text.trim().is_empty() {
                        return None;
                    }
                    return Some(text.to_string());
                }
                match part.get("type").and_then(|v| v.as_str()) {
                    Some("image_url") => Some("图片".to_string()),
                    Some("file") => part
                        .get("file")
                        .and_then(|f| f.get("filename"))
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string())
                        .or_else(|| Some("PDF".to_string())),
                    _ => None,
                }
            })
            .collect::<Vec<_>>()
            .join(" "),
        other => other.to_string(),
    }
}

fn title_from_text(text: &str) -> String {
    let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
    flat.chars().take(32).collect()
}

struct SsePiece {
    content: String,
    thinking: String,
}

fn sse_piece(line: &str) -> Option<SsePiece> {
    let rest = line.trim().strip_prefix("data:")?.trim();
    if rest.is_empty() || rest == "[DONE]" {
        return None;
    }
    let v: serde_json::Value = serde_json::from_str(rest).ok()?;
    Some(piece_from_choice(&v["choices"][0]))
}

fn piece_from_choice(choice: &serde_json::Value) -> SsePiece {
    let delta = if choice.get("delta").map(|v| !v.is_null()).unwrap_or(false) {
        &choice["delta"]
    } else {
        &choice["message"]
    };
    let marked = delta
        .pointer("/extra_content/google/thought")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
        || delta.get("thought").and_then(|v| v.as_bool()).unwrap_or(false);
    let mut content = String::new();
    let mut thinking = String::new();
    match &delta["content"] {
        serde_json::Value::String(s) => {
            if marked {
                thinking.push_str(s);
            } else {
                content.push_str(s);
            }
        }
        serde_json::Value::Array(parts) => {
            for part in parts {
                let text = part.get("text").and_then(|v| v.as_str()).unwrap_or("");
                let thought = part.get("thought").and_then(|v| v.as_bool()).unwrap_or(false)
                    || part.get("type").and_then(|v| v.as_str()) == Some("thinking");
                if thought {
                    thinking.push_str(text);
                } else {
                    content.push_str(text);
                }
            }
        }
        _ => {}
    }
    if let Some(s) = delta.get("reasoning_content").and_then(|v| v.as_str()) {
        thinking.push_str(s);
    } else if let Some(s) = delta.get("reasoning").and_then(|v| v.as_str()) {
        thinking.push_str(s);
    }
    SsePiece { content, thinking }
}

fn sse_delta(line: &str) -> Option<String> {
    let piece = sse_piece(line)?;
    if piece.content.is_empty() {
        None
    } else {
        Some(piece.content)
    }
}

fn enable_thoughts(body: &mut serde_json::Value, provider: &str, base_url: &str) {
    let gemini = provider.eq_ignore_ascii_case("gemini")
        || provider.eq_ignore_ascii_case("google")
        || base_url.contains("generativelanguage.googleapis.com");
    if !gemini {
        return;
    }
    let Some(obj) = body.as_object_mut() else { return };
    let extra = obj.entry("extra_body").or_insert_with(|| serde_json::json!({}));
    let Some(extra) = extra.as_object_mut() else { return };
    let google = extra.entry("google").or_insert_with(|| serde_json::json!({}));
    let Some(google) = google.as_object_mut() else { return };
    let cfg = google.entry("thinking_config").or_insert_with(|| serde_json::json!({}));
    if let Some(cfg) = cfg.as_object_mut() {
        cfg.entry("include_thoughts").or_insert(serde_json::json!(true));
    }
}

struct TeeSave<S> {
    inner: S,
    acc: String,
    think: String,
    pending: String,
    db: Db,
    conv_id: String,
    provider: String,
    model: String,
    saved: bool,
}

impl<S> TeeSave<S> {
    fn take_line(&mut self) {
        while let Some(idx) = self.pending.find('\n') {
            let line: String = self.pending.drain(..=idx).collect();
            if let Some(piece) = sse_piece(line.trim_end_matches(['\r', '\n'])) {
                self.acc.push_str(&piece.content);
                self.think.push_str(&piece.thinking);
            }
        }
    }

    fn save(&mut self) {
        if self.saved {
            return;
        }
        self.take_line();
        let leftover = self.pending.trim().to_string();
        if let Some(piece) = sse_piece(&leftover) {
            self.acc.push_str(&piece.content);
            self.think.push_str(&piece.thinking);
        }
        self.pending.clear();
        let text = self.acc.trim().to_string();
        let thinking = self.think.trim().to_string();
        if text.is_empty() && thinking.is_empty() {
            self.saved = true;
            return;
        }
        self.saved = true;
        let stored = serde_json::to_string(&text).unwrap_or_else(|_| "\"\"".to_string());
        let db = self.db.clone();
        let conv_id = self.conv_id.clone();
        let provider = self.provider.clone();
        let model = self.model.clone();
        tokio::spawn(async move {
            let conn = db.lock().await;
            let now = chrono::Utc::now().timestamp();
            let _ = conn.execute(
                "INSERT INTO messages (id, conversation_id, role, content, provider, model, created_at, thinking) VALUES (?1, ?2, 'assistant', ?3, ?4, ?5, ?6, ?7)",
                params![Uuid::new_v4().to_string(), conv_id, stored, provider, model, now, thinking],
            );
        });
    }
}

impl<S> Stream for TeeSave<S>
where
    S: Stream<Item = Result<bytes::Bytes, reqwest::Error>> + Unpin,
{
    type Item = Result<bytes::Bytes, std::io::Error>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_next(cx) {
            Poll::Ready(Some(Ok(chunk))) => {
                if let Ok(text) = std::str::from_utf8(&chunk) {
                    this.pending.push_str(text);
                    this.take_line();
                }
                Poll::Ready(Some(Ok(chunk)))
            }
            Poll::Ready(Some(Err(err))) => {
                this.save();
                Poll::Ready(Some(Err(std::io::Error::other(err))))
            }
            Poll::Ready(None) => {
                this.save();
                Poll::Ready(None)
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<S> Drop for TeeSave<S> {
    fn drop(&mut self) {
        self.save();
    }
}

async fn chat_completions(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(mut req): Json<ChatRequest>,
) -> Result<Response, StatusCode> {
    let user_id = auth(&headers, &state.db).await?;
    req.model = clean_model_id(&req.model);

    // 选择 provider
    let provider_name = req.provider.clone().unwrap_or_else(|| "default".to_string());
    let (base_url, api_key) = {
        let db = state.db.lock().await;
        db.query_row(
            "SELECT base_url, api_key FROM providers WHERE name = ?1",
            params![provider_name],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
        )
        .optional()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .ok_or(StatusCode::BAD_REQUEST)?
    };

    let conv_id = if let Some(id) = req.conversation_id.clone() {
        // verify ownership
        let db = state.db.lock().await;
        let ok: bool = db
            .query_row(
                "SELECT 1 FROM conversations WHERE id = ?1 AND user_id = ?2",
                params![id, user_id],
                |_| Ok(true),
            )
            .optional()
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
            .unwrap_or(false);
        if !ok {
            return Err(StatusCode::FORBIDDEN);
        }
        id
    } else {
        let id = Uuid::new_v4().to_string();
        let now = chrono::Utc::now().timestamp();
        let db = state.db.lock().await;
        db.execute(
            "INSERT INTO conversations (id, user_id, title, created_at, updated_at) VALUES (?1, ?2, 'New Chat', ?3, ?3)",
            params![id, user_id, now],
        )
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        id
    };

    // Load history
    let history = {
        let db = state.db.lock().await;
        let mut stmt = db
            .prepare("SELECT role, content FROM messages WHERE conversation_id = ?1 ORDER BY created_at")
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        let rows = stmt
            .query_map(params![conv_id], |row| {
                Ok(Message {
                    role: row.get(0)?,
                    content: serde_json::from_str(&row.get::<_, String>(1)?).unwrap_or(serde_json::Value::String(row.get(1)?)),
                })
            })
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
    };

    // Save new user message(s)
    {
        let db = state.db.lock().await;
        let now = chrono::Utc::now().timestamp();
        let mut first_user = None;
        for msg in &req.messages {
            if msg.role == "user" || msg.role == "system" {
                let content_str = serde_json::to_string(&msg.content).unwrap_or_default();
                db.execute(
                    "INSERT INTO messages (id, conversation_id, role, content, provider, model, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                    params![Uuid::new_v4().to_string(), conv_id, msg.role, content_str, provider_name, req.model, now],
                )
                .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
                if msg.role == "user" && first_user.is_none() {
                    first_user = Some(message_text(&msg.content));
                }
            }
        }
        if history.is_empty() {
            if let Some(text) = first_user {
                let title = title_from_text(&text);
                if !title.is_empty() {
                    let _ = db.execute(
                        "UPDATE conversations SET title = ?1 WHERE id = ?2 AND title IN ('New Chat', '新对话')",
                        params![title, conv_id],
                    );
                }
            }
        }
        db.execute(
            "UPDATE conversations SET updated_at = ?1, provider = ?2, model = ?3 WHERE id = ?4",
            params![now, provider_name, req.model, conv_id],
        )
        .ok();
    }

    // Build full messages
    let mut full_messages = history;
    full_messages.extend(req.messages.clone());

    let mut body = serde_json::json!({
        "model": req.model,
        "messages": full_messages,
        "stream": req.stream.unwrap_or(false),
    });
    if let serde_json::Value::Object(map) = &mut req.extra {
        for (k, v) in map {
            body[k] = v.clone();
        }
    }
    enable_thoughts(&mut body, &provider_name, &base_url);

    let url = format!("{}/chat/completions", base_url.trim_end_matches('/'));
    let resp = state
        .http
        .post(&url)
        .header("Authorization", format!("Bearer {}", api_key))
        .header("Content-Type", "application/json")
        .json(&body)
        .send()
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;

    let status = resp.status();
    if !status.is_success() {
        let text = resp.text().await.unwrap_or_default();
        return Ok((status, text).into_response());
    }

    let is_stream = req.stream.unwrap_or(false);
    if is_stream {
        // 流式直接透传（assistant 消息暂不自动入库，可后续完善）
        let tee = TeeSave {
            inner: resp.bytes_stream(),
            acc: String::new(),
            think: String::new(),
            pending: String::new(),
            db: state.db.clone(),
            conv_id,
            provider: provider_name,
            model: req.model,
            saved: false,
        };
        let body = axum::body::Body::from_stream(tee);
        Ok(Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "text/event-stream")
            .body(body)
            .unwrap())
    } else {
        let json: serde_json::Value = resp.json().await.map_err(|_| StatusCode::BAD_GATEWAY)?;
        let piece = piece_from_choice(&json["choices"][0]);
        if !piece.content.is_empty() || !piece.thinking.is_empty() {
            let db = state.db.lock().await;
            let now = chrono::Utc::now().timestamp();
            let stored = serde_json::to_string(&piece.content).unwrap_or_else(|_| "\"\"".to_string());
            let _ = db.execute(
                "INSERT INTO messages (id, conversation_id, role, content, provider, model, created_at, thinking) VALUES (?1, ?2, 'assistant', ?3, ?4, ?5, ?6, ?7)",
                params![Uuid::new_v4().to_string(), conv_id, stored, provider_name, req.model, now, piece.thinking],
            );
        }
        Ok(Json(json).into_response())
    }
}

async fn list_conversations(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<serde_json::Value>>, StatusCode> {
    let user_id = auth(&headers, &state.db).await?;
    let db = state.db.lock().await;
    let mut stmt = db
        .prepare("SELECT id, title, created_at, updated_at, provider, model FROM conversations WHERE user_id = ?1 ORDER BY updated_at DESC")
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let rows = stmt
        .query_map(params![user_id], |row| {
            Ok(serde_json::json!({
                "id": row.get::<_, String>(0)?,
                "title": row.get::<_, String>(1)?,
                "created_at": row.get::<_, i64>(2)?,
                "updated_at": row.get::<_, i64>(3)?,
                "provider": row.get::<_, String>(4)?,
                "model": clean_model_id(&row.get::<_, String>(5)?),
            }))
        })
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let list = rows.collect::<Result<Vec<_>, _>>().map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(list))
}

async fn set_conversation_choice(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let user_id = auth(&headers, &state.db).await?;
    let provider = body["provider"].as_str().unwrap_or("").trim().to_string();
    if provider.is_empty() {
        return Err(StatusCode::BAD_REQUEST);
    }
    let db = state.db.lock().await;
    let model: String = db
        .query_row(
            "SELECT default_model FROM providers WHERE name = ?1",
            params![provider],
            |row| row.get(0),
        )
        .optional()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .ok_or(StatusCode::BAD_REQUEST)?;
    if model.is_empty() {
        return Err(StatusCode::BAD_REQUEST);
    }
    let model = clean_model_id(&model);
    let n = db
        .execute(
            "UPDATE conversations SET provider = ?1, model = ?2 WHERE id = ?3 AND user_id = ?4",
            params![provider, model, id, user_id],
        )
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    if n == 0 {
        return Err(StatusCode::NOT_FOUND);
    }
    Ok(Json(serde_json::json!({"provider": provider, "model": model})))
}

async fn create_conversation(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let user_id = auth(&headers, &state.db).await?;
    let id = Uuid::new_v4().to_string();
    let title = body["title"].as_str().unwrap_or("New Chat").to_string();
    let now = chrono::Utc::now().timestamp();
    let db = state.db.lock().await;
    db.execute(
        "INSERT INTO conversations (id, user_id, title, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?4)",
        params![id, user_id, title, now],
    )
    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(serde_json::json!({"id": id, "title": title})))
}

async fn delete_conversation(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<StatusCode, StatusCode> {
    let user_id = auth(&headers, &state.db).await?;
    let db = state.db.lock().await;
    let n = db
        .execute(
            "DELETE FROM conversations WHERE id = ?1 AND user_id = ?2",
            params![id, user_id],
        )
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    if n == 0 {
        Err(StatusCode::NOT_FOUND)
    } else {
        Ok(StatusCode::NO_CONTENT)
    }
}

async fn get_messages(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Vec<serde_json::Value>>, StatusCode> {
    let user_id = auth(&headers, &state.db).await?;
    let db = state.db.lock().await;
    // verify
    let ok: bool = db
        .query_row(
            "SELECT 1 FROM conversations WHERE id = ?1 AND user_id = ?2",
            params![id, user_id],
            |_| Ok(true),
        )
        .optional()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .unwrap_or(false);
    if !ok {
        return Err(StatusCode::FORBIDDEN);
    }
    let mut stmt = db
        .prepare("SELECT role, content, thinking FROM messages WHERE conversation_id = ?1 ORDER BY created_at")
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let rows = stmt
        .query_map(params![id], |row| {
            let content_str: String = row.get(1)?;
            let content = serde_json::from_str(&content_str).unwrap_or(serde_json::Value::String(content_str));
            let thinking: String = row.get(2)?;
            let mut item = serde_json::json!({ "role": row.get::<_, String>(0)?, "content": content });
            if !thinking.is_empty() {
                item["thinking"] = serde_json::Value::String(thinking);
            }
            Ok(item)
        })
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let msgs = rows.collect::<Result<Vec<_>, _>>().map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(msgs))
}

fn clean_model_id(id: &str) -> String {
    let id = id.trim();
    id.strip_prefix("models/").unwrap_or(id).to_string()
}

fn model_ids_from_body(body: &serde_json::Value) -> Vec<String> {
    body.get("data")
        .and_then(|data| data.as_array())
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.get("id").and_then(|id| id.as_str()).map(clean_model_id))
                .filter(|id| !id.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

async fn list_models(State(state): State<AppState>, headers: HeaderMap) -> Result<Response, StatusCode> {
    let _user_id = auth(&headers, &state.db).await?;
    let rows: Vec<(String, String)> = {
        let db = state.db.lock().await;
        let mut stmt = db
            .prepare("SELECT name, default_model FROM providers ORDER BY name")
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        let mapped = stmt
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        mapped.collect::<Result<Vec<_>, _>>().map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
    };
    let mut data = Vec::new();
    let mut errors = Vec::new();
    for (name, model) in rows {
        if model.is_empty() {
            errors.push(serde_json::json!({"provider": name, "error": "未设置默认模型"}));
        } else {
            data.push(serde_json::json!({"id": clean_model_id(&model), "provider": name, "object": "model"}));
        }
    }
    Ok(Json(serde_json::json!({"object": "list", "data": data, "errors": errors})).into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6238_sha1_vector() {
        let secret = b"12345678901234567890";
        assert_eq!(hotp(secret, 59 / 30), 287082);
    }

    #[test]
    fn totp_accepts_current_code() {
        let secret = base32(b"12345678901234567890");
        let now = 59;
        let code = format!("{:06}", hotp(b"12345678901234567890", (now / 30) as u64));
        assert!(totp_ok(&secret, &code, now));
        assert!(!totp_ok(&secret, "000000", now));
    }

    #[test]
    fn title_clips_to_one_line() {
        assert_eq!(title_from_text("  你好\n世界  "), "你好 世界");
        assert_eq!(title_from_text(&"字".repeat(40)).chars().count(), 32);
    }

    #[test]
    fn sse_reads_delta() {
        assert_eq!(
            sse_delta("data: {\"choices\":[{\"delta\":{\"content\":\"你\"}}]}").as_deref(),
            Some("你")
        );
        assert_eq!(sse_delta("data: [DONE]"), None);
    }

    #[test]
    fn separates_thinking_from_answer() {
        let thought = sse_piece(r#"data: {"choices":[{"delta":{"content":"先想","extra_content":{"google":{"thought":true}}}}]}"#).unwrap();
        assert_eq!(thought.thinking, "先想");
        assert_eq!(thought.content, "");
        let both = sse_piece(r#"data: {"choices":[{"delta":{"reasoning_content":"因为","content":"好"}}]}"#).unwrap();
        assert_eq!(both.thinking, "因为");
        assert_eq!(both.content, "好");
    }

    #[test]
    fn attachment_title_skips_file_bytes() {
        let content = serde_json::json!([
            {"type": "text", "text": "看这份材料"},
            {"type": "image_url", "image_url": {"url": "data:image/png;base64,aaaa"}},
            {"type": "file", "file": {"filename": "合同.pdf", "file_data": "data:application/pdf;base64,bbbb"}}
        ]);
        assert_eq!(message_text(&content), "看这份材料 图片 合同.pdf");
    }

    #[test]
    fn known_provider_skips_base_url() {
        let (url, key) = resolve_provider("OpenAI", Some("sk-test".into()), None).unwrap();
        assert_eq!(url, "https://api.openai.com/v1");
        assert_eq!(key, "sk-test");
        let (url, key) = resolve_provider(
            "custom",
            Some("https://example.com/v1".into()),
            Some("k".into()),
        )
        .unwrap();
        assert_eq!(url, "https://example.com/v1");
        assert_eq!(key, "k");
        assert!(resolve_provider("custom", Some("sk".into()), None).is_err());
    }

    #[test]
    fn reads_openai_model_list() {
        let body = serde_json::json!({"data": [{"id": "gpt-4o"}, {"id": "models/gemini-4-neon"}, {"id": ""}]});
        assert_eq!(model_ids_from_body(&body), vec!["gpt-4o", "gemini-4-neon"]);
    }
}
