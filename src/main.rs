use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{delete, get, post},
    Json, Router,
};
use clap::{Parser, Subcommand};
use futures_util::StreamExt;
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
        /// Port to listen on (default: 8080)
        #[arg(default_value = "8080")]
        port: u16,
    },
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
    /// Add a provider
    Add {
        name: String,
        base_url: String,
        api_key: String,
    },
    /// Delete a provider by name
    Del { name: String },
    /// List all providers
    List,
}

#[derive(Subcommand)]
enum UserAction {
    /// Create a new user
    Create { name: String },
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
        Commands::Serve { port } => {
            let state = AppState {
                db: Arc::new(Mutex::new(conn)),
                http: Client::builder().build()?,
            };

            let app = Router::new()
                .route("/nexus/api/chat/completions", post(chat_completions))
                .route("/nexus/api/conversations", get(list_conversations).post(create_conversation))
                .route("/nexus/api/conversations/{id}", delete(delete_conversation))
                .route("/nexus/api/conversations/{id}/messages", get(get_messages))
                .route("/nexus/api/models", get(list_models))
                .route("/health", get(|| async { "ok" }))
                .with_state(state);

            let addr: SocketAddr = format!("127.0.0.1:{}", port).parse()?;
            tracing::info!("Listening on {}", addr);
            let listener = tokio::net::TcpListener::bind(addr).await?;
            axum::serve(listener, app).await?;
        }
        Commands::User { action } => handle_user_cmd(&conn, action)?,
        Commands::Provider { action } => handle_provider_cmd(&conn, action)?,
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
        ",
    )?;
    Ok(())
}

fn handle_provider_cmd(conn: &Connection, action: ProviderAction) -> anyhow::Result<()> {
    match action {
        ProviderAction::Add { name, base_url, api_key } => {
            let now = chrono::Utc::now().timestamp();
            conn.execute(
                "INSERT OR REPLACE INTO providers (name, base_url, api_key, created_at) VALUES (?1, ?2, ?3, ?4)",
                params![name, base_url.trim_end_matches('/'), api_key, now],
            )?;
            println!("Added provider: {}", name);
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
            let mut stmt = conn.prepare("SELECT name, base_url, created_at FROM providers ORDER BY name")?;
            let rows = stmt.query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?, row.get::<_, i64>(2)?))
            })?;
            println!("{:<16} BASE_URL", "NAME");
            for row in rows {
                let (name, url, _) = row?;
                println!("{:<16} {}", name, url);
            }
        }
    }
    Ok(())
}

fn handle_user_cmd(conn: &Connection, action: UserAction) -> anyhow::Result<()> {
    match action {
        UserAction::Create { name } => {
            let id = Uuid::new_v4().to_string();
            let now = chrono::Utc::now().timestamp();
            conn.execute(
                "INSERT INTO users (id, name, created_at) VALUES (?1, ?2, ?3)",
                params![id, name, now],
            )?;
            println!("Created user: {}", name);
            println!("API Key: {}", id);
        }
        UserAction::Del { name } => {
            let changed = conn.execute("DELETE FROM users WHERE name = ?1", params![name])?;
            if changed == 0 {
                println!("User not found: {}", name);
            } else {
                println!("Deleted user: {}", name);
            }
        }
        UserAction::List => {
            let mut stmt = conn.prepare("SELECT name, id, created_at FROM users ORDER BY created_at")?;
            let rows = stmt.query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            })?;
            println!("{:<16} {:<36} CREATED", "NAME", "KEY");
            for row in rows {
                let (name, id, ts) = row?;
                let dt = chrono::DateTime::from_timestamp(ts, 0)
                    .map(|d| d.format("%Y-%m-%d").to_string())
                    .unwrap_or_default();
                println!("{:<16} {:<36} {}", name, id, dt);
            }
        }
    }
    Ok(())
}

async fn auth(headers: &HeaderMap, db: &Db) -> Result<String, StatusCode> {
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .ok_or(StatusCode::UNAUTHORIZED)?;
    let key = auth.strip_prefix("Bearer ").unwrap_or(auth);
    let db = db.lock().await;
    let exists: bool = db
        .query_row(
            "SELECT 1 FROM users WHERE id = ?1",
            params![key],
            |_| Ok(true),
        )
        .optional()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .unwrap_or(false);
    if exists {
        Ok(key.to_string())
    } else {
        Err(StatusCode::UNAUTHORIZED)
    }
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

async fn chat_completions(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(mut req): Json<ChatRequest>,
) -> Result<Response, StatusCode> {
    let user_id = auth(&headers, &state.db).await?;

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
        for msg in &req.messages {
            if msg.role == "user" || msg.role == "system" {
                let content_str = serde_json::to_string(&msg.content).unwrap_or_default();
                db.execute(
                    "INSERT INTO messages (id, conversation_id, role, content, provider, model, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                    params![Uuid::new_v4().to_string(), conv_id, msg.role, content_str, provider_name, req.model, now],
                )
                .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
            }
        }
        db.execute(
            "UPDATE conversations SET updated_at = ?1 WHERE id = ?2",
            params![now, conv_id],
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
        let stream = resp.bytes_stream();
        let body = axum::body::Body::from_stream(stream.map(|r| {
            r.map(|b| b).map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))
        }));
        Ok(Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "text/event-stream")
            .body(body)
            .unwrap())
    } else {
        let json: serde_json::Value = resp.json().await.map_err(|_| StatusCode::BAD_GATEWAY)?;
        // Save assistant reply
        if let Some(content) = json["choices"][0]["message"]["content"].as_str() {
            let db = state.db.lock().await;
            let now = chrono::Utc::now().timestamp();
            let _ = db.execute(
                "INSERT INTO messages (id, conversation_id, role, content, provider, model, created_at) VALUES (?1, ?2, 'assistant', ?3, ?4, ?5, ?6)",
                params![Uuid::new_v4().to_string(), conv_id, content, provider_name, req.model, now],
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
        .prepare("SELECT id, title, created_at, updated_at FROM conversations WHERE user_id = ?1 ORDER BY updated_at DESC")
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let rows = stmt
        .query_map(params![user_id], |row| {
            Ok(serde_json::json!({
                "id": row.get::<_, String>(0)?,
                "title": row.get::<_, String>(1)?,
                "created_at": row.get::<_, i64>(2)?,
                "updated_at": row.get::<_, i64>(3)?,
            }))
        })
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let list = rows.collect::<Result<Vec<_>, _>>().map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(list))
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
) -> Result<Json<Vec<Message>>, StatusCode> {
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
        .prepare("SELECT role, content FROM messages WHERE conversation_id = ?1 ORDER BY created_at")
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let rows = stmt
        .query_map(params![id], |row| {
            let content_str: String = row.get(1)?;
            let content = serde_json::from_str(&content_str).unwrap_or(serde_json::Value::String(content_str));
            Ok(Message {
                role: row.get(0)?,
                content,
            })
        })
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let msgs = rows.collect::<Result<Vec<_>, _>>().map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(msgs))
}

async fn list_models(State(state): State<AppState>) -> Result<Response, StatusCode> {
    // 简单返回已配置的 providers 作为可选模型来源
    let db = state.db.lock().await;
    let mut stmt = db.prepare("SELECT name FROM providers").map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let names: Vec<String> = stmt.query_map([], |row| row.get(0)).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .collect::<Result<Vec<_>, _>>().map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    let models: Vec<_> = names.iter().map(|n| serde_json::json!({"id": n, "object": "model"})).collect();
    Ok(Json(serde_json::json!({"object": "list", "data": models})).into_response())
}
