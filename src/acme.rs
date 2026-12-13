//! ACME client for tls-alpn-01.
//!
//! The account key is a P-384 key. The caller must persist it before any
//! order is created; [`issue`] invokes `persist_account` as soon as the key
//! exists and never mints a replacement after a failure. One order at a time
//! is the caller's mutex.

use std::sync::Arc;
use std::time::Duration;

use std::io::{Read, Write};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Mutex;

use crate::crypto;
use crate::dns::Resolver;
use crate::guard::Guard;
use crate::tls::der::{self, Spki};
use crate::tls::handshake::{self, p384_from_pkcs8, p384_to_pkcs8, p384_xy};
use crate::util::{self, b64url_decode, b64url_encode};
use crate::Result;

#[derive(Clone)]
pub struct ChallengeCert {
    pub domain: String,
    pub cert: Vec<u8>,
    pub key_pkcs8: Vec<u8>,
}

pub struct Issued {
    pub account_pkcs8: Vec<u8>,
    pub chain: Vec<Vec<u8>>,
    pub cert_key_pkcs8: Vec<u8>,
    pub not_before: u64,
    pub not_after: u64,
}

fn acme_account_body(email: &str) -> String {
    if email.is_empty() {
        return r#"{"termsOfServiceAgreed":true}"#.to_string();
    }
    format!(r#"{{"termsOfServiceAgreed":true,"contact":["mailto:{email}"]}}"#)
}

/// Order a certificate for `domain`. The tls-alpn-01 challenge certificate
/// is published in `challenge` while the order runs and is cleared on every
/// way out, an early error included. (A caller that drops this future on a
/// timeout clears it itself, see `server::run_issue`.)
pub async fn issue(
    directory: &str,
    domain: &str,
    account_pkcs8: Option<Vec<u8>>,
    persist_account: impl FnMut(&[u8]) -> Result<()>,
    challenge: Arc<Mutex<Option<ChallengeCert>>>,
    allow_loopback: bool,
    email: &str,
) -> Result<Issued> {
    let res = issue_inner(
        directory,
        domain,
        account_pkcs8,
        persist_account,
        Arc::clone(&challenge),
        allow_loopback,
        email,
    )
    .await;
    *challenge.lock().await = None;
    res
}

async fn issue_inner(
    directory: &str,
    domain: &str,
    account_pkcs8: Option<Vec<u8>>,
    mut persist_account: impl FnMut(&[u8]) -> Result<()>,
    challenge: Arc<Mutex<Option<ChallengeCert>>>,
    allow_loopback: bool,
    email: &str,
) -> Result<Issued> {
    let account = match account_pkcs8 {
        Some(k) => k,
        None => {
            let key = p384::ecdsa::SigningKey::random(&mut rand_core::OsRng);
            let der = p384_to_pkcs8(&key)?;
            persist_account(&der)?;
            der
        }
    };
    // Persist again if the caller handed us a key that was not on disk yet.
    // A second write of the same bytes is harmless and keeps the "before any
    // order" rule obvious.
    persist_account(&account)?;
    let key = p384_from_pkcs8(&account)?;
    let (host, port, path_prefix) = parse_https(directory)?;
    let resolver = Resolver::from_system();
    let guard = Guard::collect(allow_loopback);
    let dir_json = http_json(
        &resolver,
        &guard,
        &host,
        port,
        "GET",
        &path_prefix,
        None,
        &[],
    )
    .await?;
    let new_nonce = json_str(&dir_json, "newNonce").ok_or_else(|| err!("directory newNonce"))?;
    let new_account =
        json_str(&dir_json, "newAccount").ok_or_else(|| err!("directory newAccount"))?;
    let new_order = json_str(&dir_json, "newOrder").ok_or_else(|| err!("directory newOrder"))?;
    let mut nonce = fetch_nonce(&resolver, &guard, &host, port, new_nonce).await?;

    let (kid, nonce2) = post_jws(
        &resolver,
        &guard,
        &host,
        port,
        new_account,
        &key,
        None,
        &nonce,
        &acme_account_body(email),
    )
    .await?;
    nonce = nonce2;
    let kid = kid.ok_or_else(|| err!("account location"))?;

    let order_body = format!(r#"{{"identifiers":[{{"type":"dns","value":"{domain}"}}]}}"#);
    let (order_json, nonce2, order_loc) = post_jws_body(
        &resolver,
        &guard,
        &host,
        port,
        new_order,
        &key,
        Some(&kid),
        &nonce,
        order_body.as_bytes(),
    )
    .await?;
    nonce = nonce2;
    let order_url = order_loc.ok_or_else(|| err!("order location"))?;
    let authz_url = json_str(&order_json, "authorizations")
        .or_else(|| first_string_after(&order_json, "authorizations"))
        .ok_or_else(|| err!("order authorizations"))?
        .to_string();
    let finalize = json_str(&order_json, "finalize")
        .ok_or_else(|| err!("order finalize"))?
        .to_string();

    // The authorization is read with POST-as-GET (RFC 8555 6.3).
    let authz_json = post_as_get(
        &resolver, &guard, &host, port, &authz_url, &key, &kid, &mut nonce,
    )
    .await?;
    // A reused authorization is already valid. Posting to its challenge is an error.
    if !json_status(&authz_json, "valid") {
        let token = challenge_field(&authz_json, "token").ok_or_else(|| err!("challenge token"))?;
        let chall_url = challenge_url(&authz_json).ok_or_else(|| err!("tls-alpn-01 url"))?;

        let thumb = jwk_thumbprint(&key)?;
        let key_auth = format!("{token}.{}", b64url_encode(&thumb));
        let digest = crypto::sha256(key_auth.as_bytes());
        let (ckey, cert, _, _) = handshake::self_signed_p384(domain, Some(digest), 3600)?;
        let ckey_der = p384_to_pkcs8(&ckey)?;
        {
            let mut slot = challenge.lock().await;
            *slot = Some(ChallengeCert {
                domain: domain.to_string(),
                cert,
                key_pkcs8: ckey_der,
            });
        }
        let (_empty, nonce2, _) = post_jws_body(
            &resolver,
            &guard,
            &host,
            port,
            &chall_url,
            &key,
            Some(&kid),
            &nonce,
            b"{}",
        )
        .await?;
        nonce = nonce2;

        for _ in 0..30 {
            tokio::time::sleep(Duration::from_secs(1)).await;
            let body = post_as_get(
                &resolver, &guard, &host, port, &authz_url, &key, &kid, &mut nonce,
            )
            .await?;
            if json_status(&body, "valid") {
                break;
            }
            if json_status(&body, "invalid") {
                *challenge.lock().await = None;
                return Err(err!("authorization invalid: {body}"));
            }
        }
        if !json_status(
            &post_as_get(
                &resolver, &guard, &host, port, &authz_url, &key, &kid, &mut nonce,
            )
            .await?,
            "valid",
        ) {
            *challenge.lock().await = None;
            return Err(err!("authorization not valid"));
        }
    }

    let cert_key = p384::ecdsa::SigningKey::random(&mut rand_core::OsRng);
    let (x, y) = p384_xy(&cert_key);
    let spki = Spki::P384 { x, y };
    let info = der::certification_request_info(&spki, domain);
    use p384::ecdsa::signature::Signer;
    let sig: p384::ecdsa::Signature = cert_key.sign(&info);
    let csr = der::certification_request(&info, sig.to_der().as_bytes());
    let fin_body = format!(r#"{{"csr":"{}"}}"#, b64url_encode(&csr));
    let mut cert_url = None;
    match post_jws_body(
        &resolver,
        &guard,
        &host,
        port,
        &finalize,
        &key,
        Some(&kid),
        &nonce,
        fin_body.as_bytes(),
    )
    .await
    {
        Ok((fin_json, nonce2, _)) => {
            nonce = nonce2;
            cert_url = json_str(&fin_json, "certificate").map(|s| s.to_string());
        }
        Err(e) => {
            // A retried finalize can observe an order that the first POST
            // already completed. The order URL still has the certificate.
            let msg = e.to_string();
            if !msg.contains("orderNotReady") {
                *challenge.lock().await = None;
                return Err(e);
            }
        }
    }
    for _ in 0..30 {
        if cert_url.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
        let body = post_as_get(
            &resolver, &guard, &host, port, &order_url, &key, &kid, &mut nonce,
        )
        .await?;
        if let Some(u) = json_str(&body, "certificate") {
            cert_url = Some(u.to_string());
        }
        if json_status(&body, "invalid") {
            *challenge.lock().await = None;
            return Err(err!("order invalid: {body}"));
        }
    }
    let cert_url = cert_url.ok_or_else(|| err!("no certificate url"))?;
    let pem = post_as_get(
        &resolver, &guard, &host, port, &cert_url, &key, &kid, &mut nonce,
    )
    .await?;
    *challenge.lock().await = None;
    let chain = if pem.contains("BEGIN CERTIFICATE") {
        der::pem_certs(&pem)?
    } else {
        vec![b64url_decode(pem.trim()).or_else(|_| util::b64_decode(pem.trim()))?]
    };
    let (nb, na) = cert_times(chain.first().map(Vec::as_slice).unwrap_or(&[]))
        .unwrap_or((util::now_unix(), util::now_unix() + 90 * 24 * 3600));
    Ok(Issued {
        account_pkcs8: account,
        chain,
        cert_key_pkcs8: p384_to_pkcs8(&cert_key)?,
        not_before: nb,
        not_after: na,
    })
}

fn jwk_thumbprint(key: &p384::ecdsa::SigningKey) -> Result<[u8; 32]> {
    let (x, y) = p384_xy(key);
    let json = format!(
        r#"{{"crv":"P-384","kty":"EC","x":"{}","y":"{}"}}"#,
        b64url_encode(&x),
        b64url_encode(&y)
    );
    Ok(crypto::sha256(json.as_bytes()))
}

fn jws(
    key: &p384::ecdsa::SigningKey,
    url: &str,
    nonce: &str,
    kid: Option<&str>,
    payload: &[u8],
) -> Result<Vec<u8>> {
    let (x, y) = p384_xy(key);
    let protected = if let Some(kid) = kid {
        format!(r#"{{"alg":"ES384","kid":"{kid}","nonce":"{nonce}","url":"{url}"}}"#)
    } else {
        format!(
            r#"{{"alg":"ES384","jwk":{{"crv":"P-384","kty":"EC","x":"{}","y":"{}"}},"nonce":"{nonce}","url":"{url}"}}"#,
            b64url_encode(&x),
            b64url_encode(&y)
        )
    };
    let prot = b64url_encode(protected.as_bytes());
    let pay = b64url_encode(payload);
    let signing = format!("{prot}.{pay}");
    use p384::ecdsa::signature::Signer;
    let sig: p384::ecdsa::Signature = key.sign(signing.as_bytes());
    let raw = sig.to_bytes();
    let body = format!(
        r#"{{"protected":"{prot}","payload":"{pay}","signature":"{}"}}"#,
        b64url_encode(raw.as_ref())
    );
    Ok(body.into_bytes())
}

async fn post_jws(
    resolver: &Resolver,
    guard: &Guard,
    host: &str,
    port: u16,
    url: &str,
    key: &p384::ecdsa::SigningKey,
    kid: Option<&str>,
    nonce: &str,
    payload: &str,
) -> Result<(Option<String>, String)> {
    let (body, nonce, loc) = post_jws_body(
        resolver,
        guard,
        host,
        port,
        url,
        key,
        kid,
        nonce,
        payload.as_bytes(),
    )
    .await?;
    let _ = body;
    Ok((loc, nonce))
}

async fn post_jws_body(
    resolver: &Resolver,
    guard: &Guard,
    host: &str,
    port: u16,
    url: &str,
    key: &p384::ecdsa::SigningKey,
    kid: Option<&str>,
    nonce: &str,
    payload: &[u8],
) -> Result<(String, String, Option<String>)> {
    let path = url_path(host, url)?;
    let mut nonce = nonce.to_string();
    for _ in 0..6 {
        let body = jws(key, url, &nonce, kid, payload)?;
        let (status, headers, resp) = https(
            resolver,
            guard,
            host,
            port,
            "POST",
            &path,
            &[("Content-Type", "application/jose+json")],
            &body,
        )
        .await?;
        let new_nonce = header(&headers, "replay-nonce").unwrap_or_default();
        let text = String::from_utf8_lossy(&resp);
        if status == 400 && text.contains("badNonce") && !new_nonce.is_empty() {
            nonce = new_nonce;
            continue;
        }
        if new_nonce.is_empty() {
            return Err(err!("missing nonce"));
        }
        if !(200..300).contains(&status) {
            return Err(err!("acme {status}: {text}"));
        }
        let loc = header(&headers, "location");
        return Ok((text.into_owned(), new_nonce, loc));
    }
    Err(err!("acme nonce rejected"))
}

async fn post_as_get(
    resolver: &Resolver,
    guard: &Guard,
    host: &str,
    port: u16,
    url: &str,
    key: &p384::ecdsa::SigningKey,
    kid: &str,
    nonce: &mut String,
) -> Result<String> {
    let (body, next, _) =
        post_jws_body(resolver, guard, host, port, url, key, Some(kid), nonce, b"").await?;
    *nonce = next;
    Ok(body)
}

async fn fetch_nonce(
    resolver: &Resolver,
    guard: &Guard,
    host: &str,
    port: u16,
    url: &str,
) -> Result<String> {
    let path = url_path(host, url)?;
    let (_status, headers, _) = https(resolver, guard, host, port, "HEAD", &path, &[], &[]).await?;
    header(&headers, "replay-nonce").ok_or_else(|| err!("newNonce"))
}

async fn http_json(
    resolver: &Resolver,
    guard: &Guard,
    host: &str,
    port: u16,
    method: &str,
    path: &str,
    _auth: Option<(&p384::ecdsa::SigningKey, &str, &mut String)>,
    body: &[u8],
) -> Result<String> {
    let (_st, _h, resp) = https(resolver, guard, host, port, method, path, &[], body).await?;
    Ok(String::from_utf8_lossy(&resp).into_owned())
}

/// One ACME HTTPS exchange.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// A whole order, from account to certificate.
pub const ORDER_TIMEOUT: Duration = Duration::from_secs(600);

async fn https(
    resolver: &Resolver,
    guard: &Guard,
    host: &str,
    port: u16,
    method: &str,
    path: &str,
    extra: &[(&str, &str)],
    body: &[u8],
) -> Result<(u16, Vec<(String, String)>, Vec<u8>)> {
    let ips = resolver.lookup(host).await?;
    let mut last = err!("acme connect");
    for ip in ips {
        if !guard.allowed(ip) {
            last = err!("acme target {ip} blocked");
            continue;
        }
        match tokio::time::timeout(Duration::from_secs(10), TcpStream::connect((ip, port))).await {
            Ok(Ok(sock)) => {
                // M14: the whole exchange (TLS, request, response) has one
                // deadline; a stalled CA cannot hang renewal forever.
                return match tokio::time::timeout(
                    REQUEST_TIMEOUT,
                    https_on(sock, host, method, path, extra, body),
                )
                .await
                {
                    Ok(r) => r,
                    Err(_) => Err(err!("acme request timeout ({host}{path})")),
                };
            }
            Ok(Err(e)) => last = e.into(),
            Err(_) => last = err!("acme connect timeout"),
        }
    }
    Err(last)
}

fn tls_client(host: &str) -> Result<rustls::ClientConnection> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    add_extra_roots(&mut roots);
    let config = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name =
        rustls::pki_types::ServerName::try_from(host.to_string()).map_err(|_| err!("sni"))?;
    Ok(rustls::ClientConnection::new(Arc::new(config), name)?)
}

async fn https_on(
    sock: TcpStream,
    host: &str,
    method: &str,
    path: &str,
    extra: &[(&str, &str)],
    body: &[u8],
) -> Result<(u16, Vec<(String, String)>, Vec<u8>)> {
    let mut conn = tls_client(host)?;
    let mut sock = sock;
    drive_handshake(&mut conn, &mut sock).await?;
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in extra {
        req.push_str(k);
        req.push_str(": ");
        req.push_str(v);
        req.push_str("\r\n");
    }
    req.push_str("\r\n");
    write_tls(&mut conn, &mut sock, req.as_bytes()).await?;
    if !body.is_empty() {
        write_tls(&mut conn, &mut sock, body).await?;
    }
    let raw = read_tls_all(&mut conn, &mut sock, usize::MAX).await?;
    parse_http(&raw)
}

/// One HTTPS GET for `nexus upgrade`: no redirects followed (the caller
/// decides), at most `max_body` bytes of response, `timeout` for the whole
/// exchange. Returns status, lowercase headers and the decoded body. The
/// body of a response with a Content-Length that did not arrive in full is
/// an error, as is a chunked body that does not end.
pub(crate) async fn https_get(
    url: &str,
    max_body: usize,
    timeout: Duration,
) -> Result<(u16, Vec<(String, String)>, Vec<u8>)> {
    https_get_with(url, "nexus-upgrade", &[], max_body, timeout).await
}

/// [`https_get`] with a User-Agent and extra request headers (an `Accept`
/// among them replaces the default). A header name or value with a control
/// character is refused, so a bad token cannot add headers.
pub(crate) async fn https_get_with(
    url: &str,
    user_agent: &str,
    extra: &[(&str, &str)],
    max_body: usize,
    timeout: Duration,
) -> Result<(u16, Vec<(String, String)>, Vec<u8>)> {
    let (host, port, path) = parse_https(url)?;
    let mut lines = String::new();
    let mut accept = "*/*";
    for (k, v) in extra {
        if k.bytes().chain(v.bytes()).any(|b| b < 0x20 || b == 0x7f) {
            return Err(err!("bad request header"));
        }
        if k.eq_ignore_ascii_case("accept") {
            accept = v;
        } else {
            lines.push_str(&format!("{k}: {v}\r\n"));
        }
    }
    if user_agent.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(err!("bad user agent"));
    }
    let work = async {
        let sock = TcpStream::connect((host.as_str(), port)).await?;
        let mut conn = tls_client(&host)?;
        let mut sock = sock;
        drive_handshake(&mut conn, &mut sock).await?;
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {user_agent}\r\nAccept: {accept}\r\n{lines}Accept-Encoding: identity\r\nConnection: close\r\n\r\n"
        );
        write_tls(&mut conn, &mut sock, req.as_bytes()).await?;
        // Headers are small; allow for them on top of the body.
        let raw = read_tls_all(&mut conn, &mut sock, max_body.saturating_add(16 * 1024)).await?;
        let (status, headers, body) = parse_http(&raw)?;
        if let Some(n) = header(&headers, "content-length").and_then(|v| v.parse::<usize>().ok()) {
            if body.len() != n {
                return Err(err!("response truncated ({} of {n} bytes)", body.len()));
            }
        }
        if body.len() > max_body {
            return Err(err!("response larger than {max_body} bytes"));
        }
        Ok((status, headers, body))
    };
    tokio::time::timeout(timeout, work)
        .await
        .map_err(|_| err!("request timed out"))?
}

async fn drive_handshake(conn: &mut rustls::ClientConnection, sock: &mut TcpStream) -> Result<()> {
    while conn.is_handshaking() {
        while conn.wants_write() {
            let mut buf = [0u8; 2048];
            let n = conn.write_tls(&mut &mut buf[..])?;
            sock.write_all(&buf[..n]).await?;
        }
        let mut buf = [0u8; 2048];
        let n = sock.read(&mut buf).await?;
        if n == 0 {
            return Err(err!("acme tls eof"));
        }
        let mut read = &buf[..n];
        conn.read_tls(&mut read)?;
        conn.process_new_packets()?;
    }
    Ok(())
}

async fn write_tls(
    conn: &mut rustls::ClientConnection,
    sock: &mut TcpStream,
    data: &[u8],
) -> Result<()> {
    let mut off = 0;
    while off < data.len() {
        let n = conn.writer().write(&data[off..])?;
        off += n;
        while conn.wants_write() {
            let mut buf = [0u8; 2048];
            let n = conn.write_tls(&mut &mut buf[..])?;
            sock.write_all(&buf[..n]).await?;
        }
    }
    Ok(())
}

async fn read_tls_all(
    conn: &mut rustls::ClientConnection,
    sock: &mut TcpStream,
    max: usize,
) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = sock.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        // read_tls may take only part of the slice when its buffer is full:
        // feed the rest after the plaintext is drained.
        let mut read = &buf[..n];
        while !read.is_empty() {
            let took = conn.read_tls(&mut read)?;
            let state = conn.process_new_packets()?;
            let mut left = state.plaintext_bytes_to_read();
            while left > 0 {
                let mut plain = vec![0u8; left.min(64 * 1024)];
                let got = conn.reader().read(&mut plain)?;
                if got == 0 {
                    break;
                }
                out.extend_from_slice(&plain[..got]);
                left -= got;
                if out.len() > max {
                    return Err(err!("response larger than {max} bytes"));
                }
            }
            if took == 0 {
                break;
            }
        }
    }
    Ok(out)
}

fn parse_http(raw: &[u8]) -> Result<(u16, Vec<(String, String)>, Vec<u8>)> {
    // Byte-wise: a binary body must reach the caller untouched.
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| err!("http"))?;
    let head = String::from_utf8_lossy(&raw[..split]);
    let body = &raw[split + 4..];
    let mut lines = head.lines();
    let status_line = lines.next().ok_or_else(|| err!("status"))?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .unwrap_or("0")
        .parse::<u16>()
        .unwrap_or(0);
    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
        }
    }
    let body = if header(&headers, "transfer-encoding")
        .map(|v| v.to_ascii_lowercase().contains("chunked"))
        .unwrap_or(false)
    {
        dechunk(body)?
    } else if let Some(n) = header(&headers, "content-length") {
        let n = n.parse::<usize>().unwrap_or(body.len());
        body[..n.min(body.len())].to_vec()
    } else {
        body.to_vec()
    };
    Ok((status, headers, body))
}

/// Decode a `Transfer-Encoding: chunked` body. The terminating zero-size
/// chunk must be present, so a cut connection is an error, not a short file.
fn dechunk(mut raw: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let eol = raw
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| err!("chunked body cut"))?;
        let line = std::str::from_utf8(&raw[..eol]).map_err(|_| err!("bad chunk size"))?;
        let size_text = line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_text, 16).map_err(|_| err!("bad chunk size"))?;
        raw = &raw[eol + 2..];
        if size == 0 {
            return Ok(out);
        }
        if raw.len() < size + 2 || &raw[size..size + 2] != b"\r\n" {
            return Err(err!("chunked body cut"));
        }
        out.extend_from_slice(&raw[..size]);
        raw = &raw[size + 2..];
    }
}

fn header(headers: &[(String, String)], name: &str) -> Option<String> {
    headers
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.clone())
}

fn parse_https(url: &str) -> Result<(String, u16, String)> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| err!("acme url"))?;
    let (hostport, path) = rest.split_once('/').unwrap_or((rest, ""));
    let path = format!("/{path}");
    let (host, port) = if let Some((h, p)) = hostport.split_once(':') {
        (h.to_string(), p.parse::<u16>().map_err(|_| err!("port"))?)
    } else {
        (hostport.to_string(), 443)
    };
    Ok((host, port, path))
}

fn url_path(host: &str, url: &str) -> Result<String> {
    if let Some(rest) = url.strip_prefix("https://") {
        let (_, path) = rest.split_once('/').unwrap_or((rest, ""));
        Ok(format!("/{path}"))
    } else if url.starts_with('/') {
        Ok(url.to_string())
    } else {
        let _ = host;
        Ok(format!("/{url}"))
    }
}

/// `NEXUS_ACME_ROOT` is a PEM file of extra trust anchors. Pebble's
/// certificate is not in the public root set, and production leaves the
/// variable unset.
fn add_extra_roots(roots: &mut rustls::RootCertStore) {
    let Ok(path) = std::env::var("NEXUS_ACME_ROOT") else {
        return;
    };
    let Ok(text) = std::fs::read_to_string(&path) else {
        ::log::error!("acme root {path} unreadable");
        return;
    };
    for der in pem_ders(&text) {
        if let Err(e) = roots.add(rustls::pki_types::CertificateDer::from(der)) {
            ::log::error!("acme root: {e}");
        }
    }
}

fn pem_ders(text: &str) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut b64 = String::new();
    let mut inside = false;
    for line in text.lines() {
        if line.contains("BEGIN CERTIFICATE") {
            inside = true;
            b64.clear();
            continue;
        }
        if line.contains("END CERTIFICATE") {
            if let Ok(der) = util::b64_decode(&b64) {
                out.push(der);
            }
            inside = false;
            continue;
        }
        if inside {
            b64.push_str(line.trim());
        }
    }
    out
}

fn json_status(body: &str, status: &str) -> bool {
    let compact: String = body.chars().filter(|c| !c.is_whitespace()).collect();
    compact.contains(&format!("\"status\":\"{status}\""))
}

fn json_str<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let pat = format!("\"{key}\"");
    let i = json.find(&pat)?;
    let rest = json[i + pat.len()..]
        .trim_start()
        .strip_prefix(':')?
        .trim_start();
    let rest = rest.strip_prefix('"')?;
    let end = rest.find('"')?;
    Some(&rest[..end])
}

fn first_string_after<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let pat = format!("\"{key}\"");
    let i = json.find(&pat)?;
    let rest = &json[i..];
    let q1 = rest.find('[')?;
    let slice = &rest[q1..];
    let s = slice.find('"')? + 1;
    let e = slice[s..].find('"')? + s;
    Some(&slice[s..e])
}

fn challenge_field<'a>(authz: &'a str, key: &str) -> Option<&'a str> {
    // Each challenge object has its own token. Take the tls-alpn-01 object
    // only, so a preceding http-01 token cannot land in the certificate.
    let idx = authz.find("tls-alpn-01")?;
    let start = authz[..idx].rfind('{')?;
    let mut depth = 0i32;
    for (i, c) in authz[start..].char_indices() {
        match c {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return json_str(&authz[start..start + i + 1], key);
                }
            }
            _ => {}
        }
    }
    None
}

fn challenge_url(authz: &str) -> Option<String> {
    challenge_field(authz, "url").map(|s| s.to_string())
}

fn cert_times(der: &[u8]) -> Option<(u64, u64)> {
    let mut times = Vec::new();
    let mut i = 0;
    while i + 2 < der.len() && times.len() < 2 {
        if der[i] == 0x17 && der[i + 1] == 13 && i + 15 <= der.len() {
            if let Some(t) = parse_utc(&der[i + 2..i + 15]) {
                times.push(t);
            }
            i += 15;
        } else if der[i] == 0x18 && der[i + 1] == 15 && i + 17 <= der.len() {
            if let Some(t) = parse_gen(&der[i + 2..i + 17]) {
                times.push(t);
            }
            i += 17;
        } else {
            i += 1;
        }
    }
    if times.len() >= 2 {
        Some((times[0], times[1]))
    } else {
        None
    }
}

fn parse_utc(b: &[u8]) -> Option<u64> {
    if b.len() < 13 {
        return None;
    }
    let s = std::str::from_utf8(b).ok()?;
    let yy: i64 = s[0..2].parse().ok()?;
    let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
    ymdhms(year, &s[2..])
}

fn parse_gen(b: &[u8]) -> Option<u64> {
    let s = std::str::from_utf8(b).ok()?;
    let year: i64 = s[0..4].parse().ok()?;
    ymdhms(year, &s[4..])
}

fn ymdhms(year: i64, rest: &str) -> Option<u64> {
    let mo: u64 = rest[0..2].parse().ok()?;
    let d: u64 = rest[2..4].parse().ok()?;
    let hh: u64 = rest[4..6].parse().ok()?;
    let mm: u64 = rest[6..8].parse().ok()?;
    let ss: u64 = rest[8..10].parse().ok()?;
    // Days from civil (Howard Hinnant), inverse of the date writer.
    let y = if mo <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let mp = if mo > 2 { mo - 3 } else { mo + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = (era * 146097 + doe as i64 - 719468) as u64;
    Some(days * 86400 + hh * 3600 + mm * 60 + ss)
}

#[cfg(test)]
mod tests {
    #[test]
    fn http_response_parsing_is_binary_safe_and_decodes_chunks() {
        let mut raw = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n".to_vec();
        raw.extend_from_slice(&[0xff, 0x00, 0xfe, b'\r', b'\n']);
        let (st, h, body) = super::parse_http(&raw).unwrap();
        assert_eq!(st, 200);
        assert_eq!(super::header(&h, "content-length").as_deref(), Some("5"));
        assert_eq!(body, [0xff, 0x00, 0xfe, b'\r', b'\n']);

        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWiki\r\n5;x=1\r\npedia\r\n0\r\n\r\n";
        assert_eq!(super::parse_http(chunked).unwrap().2, b"Wikipedia");
        // A chunked body that stops early is an error, not a short file.
        let cut = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWiki\r\n5\r\npe";
        assert!(super::parse_http(cut).is_err());
        let bad = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n";
        assert!(super::parse_http(bad).is_err());
        // A redirect has headers and no body.
        let r = b"HTTP/1.1 302 Found\r\nLocation: https://x/y\r\n\r\n";
        let (st, h, body) = super::parse_http(r).unwrap();
        assert_eq!((st, body.len()), (302, 0));
        assert_eq!(
            super::header(&h, "location").as_deref(),
            Some("https://x/y")
        );
    }

    use super::*;

    /// M5: an order that fails before it gets anywhere (here the directory
    /// cannot be reached) still clears the challenge slot.
    #[tokio::test]
    async fn challenge_slot_is_cleared_when_the_order_fails_early() {
        let challenge = Arc::new(Mutex::new(Some(ChallengeCert {
            domain: "proxy.example.com".into(),
            cert: vec![1, 2, 3],
            key_pkcs8: vec![4, 5, 6],
        })));
        // Bind and close a port so nothing listens on it.
        let port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let account =
            p384_to_pkcs8(&p384::ecdsa::SigningKey::random(&mut rand_core::OsRng)).unwrap();
        let res = issue(
            &format!("https://127.0.0.1:{port}/directory"),
            "proxy.example.com",
            Some(account),
            |_| Ok(()),
            Arc::clone(&challenge),
            true,
            "",
        )
        .await;
        assert!(res.is_err());
        assert!(challenge.lock().await.is_none(), "challenge left published");
    }

    #[test]
    fn jws_is_three_part() {
        let key = p384::ecdsa::SigningKey::random(&mut rand_core::OsRng);
        let body = jws(
            &key,
            "https://example.com/acme/new-acct",
            "nonce",
            None,
            b"{}",
        )
        .unwrap();
        let s = String::from_utf8(body).unwrap();
        assert!(s.contains("\"protected\""));
        assert!(s.contains("\"payload\""));
        assert!(s.contains("\"signature\""));
        let thumb = jwk_thumbprint(&key).unwrap();
        assert_eq!(thumb.len(), 32);
    }

    #[test]
    fn directory_url_parse() {
        let (h, p, path) = parse_https("https://acme-v02.api.letsencrypt.org/directory").unwrap();
        assert_eq!(h, "acme-v02.api.letsencrypt.org");
        assert_eq!(p, 443);
        assert_eq!(path, "/directory");
    }
}
