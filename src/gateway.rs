use std::fs::{self, OpenOptions};
use std::io::{Cursor, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use arc_swap::{ArcSwap, ArcSwapOption};
use axum::body::Body;
use axum::http::{Request, StatusCode, Uri};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::service::TowerToHyperService;
use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, ChallengeType, Identifier, NewAccount,
    NewOrder, OrderStatus, RetryPolicy,
};
use rcgen::{CertificateParams, CustomExtension, KeyPair, PKCS_ECDSA_P384_SHA384};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::ServerConfig;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;
use x25519_dalek::{PublicKey, StaticSecret};

const ACME_ALPN: &[u8] = b"acme-tls/1";
const CAMOUFLAGE: &str = "<html><body><h1>Service is running.</h1></body></html>";
const INDEX_HTML: &str = include_str!("../web/index.html");
const RENEW_BEFORE_SECS: u64 = 30 * 24 * 60 * 60;

pub fn attach<S>(router: Router<S>) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    router.route("/", get(camouflage)).fallback(fallback)
}

async fn camouflage() -> Html<&'static str> {
    Html(CAMOUFLAGE)
}

async fn fallback(uri: Uri) -> Response {
    let path = uri.path();
    if path == "/nexus" || (path.starts_with("/nexus/") && !path.starts_with("/nexus/api")) {
        return Html(INDEX_HTML).into_response();
    }
    if path.starts_with("/nexus/api") {
        return StatusCode::NOT_FOUND.into_response();
    }
    Html(CAMOUFLAGE).into_response()
}

pub fn reality_keypair() -> (String, String) {
    let mut bytes = [0u8; 32];
    rustls::crypto::aws_lc_rs::default_provider()
        .secure_random
        .fill(&mut bytes)
        .expect("system random");
    let secret = StaticSecret::from(bytes);
    let public = PublicKey::from(&secret);
    (
        URL_SAFE_NO_PAD.encode(secret.to_bytes()),
        URL_SAFE_NO_PAD.encode(public.to_bytes()),
    )
}

fn needs_renewal(not_after: i64, now: i64) -> bool {
    not_after <= now.saturating_add(RENEW_BEFORE_SECS as i64)
}

fn install_provider() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

fn acme_challenge_cert(domain: &str, digest: &[u8; 32]) -> Result<(String, String)> {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384)?;
    let mut params = CertificateParams::new(vec![domain.to_string()])?;
    params.custom_extensions = vec![CustomExtension::new_acme_identifier(digest)];
    let cert = params.self_signed(&key)?;
    Ok((cert.pem(), key.serialize_pem()))
}

fn placeholder(domain: &str) -> Result<Arc<CertifiedKey>> {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384)?;
    let params = CertificateParams::new(vec![domain.to_string()])?;
    let cert = params.self_signed(&key)?;
    Ok(Arc::new(certified_from_pem(&cert.pem(), &key.serialize_pem())?))
}

fn first_cert_der(pem: &str) -> Result<Vec<u8>> {
    let der = certs_from_pem(pem)?
        .into_iter()
        .next()
        .context("no certificate in pem")?;
    Ok(der.as_ref().to_vec())
}

fn certs_from_pem(pem: &str) -> Result<Vec<CertificateDer<'static>>> {
    let mut reader = Cursor::new(pem.as_bytes());
    let certs = rustls_pemfile::certs(&mut reader).collect::<std::io::Result<Vec<_>>>()?;
    if certs.is_empty() {
        bail!("empty certificate pem");
    }
    Ok(certs)
}

fn key_from_pem(pem: &str) -> Result<PrivateKeyDer<'static>> {
    let mut reader = Cursor::new(pem.as_bytes());
    rustls_pemfile::private_key(&mut reader)?.context("no private key in pem")
}

fn certified_from_pem(pem: &str, key_pem: &str) -> Result<CertifiedKey> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let certs = certs_from_pem(pem)?;
    let key = provider
        .key_provider
        .load_private_key(key_from_pem(key_pem)?)
        .map_err(|err| anyhow::anyhow!("private key: {err}"))?;
    // ACME TLS-ALPN-01 certs carry a critical acmeIdentifier extension.
    // webpki refuses that, so don't run CertifiedKey::keys_match here.
    Ok(CertifiedKey::new(certs, key))
}

fn cert_not_after(der: &[u8]) -> Result<i64> {
    let (_, cert) = x509_parser::parse_x509_certificate(der)
        .map_err(|err| anyhow::anyhow!("parse certificate: {err:?}"))?;
    Ok(cert.validity().not_after.timestamp())
}

fn check_domain(domain: &str) -> Result<()> {
    if domain.is_empty()
        || domain.contains('/')
        || domain.contains('\\')
        || domain.contains('\0')
        || domain.contains("..")
    {
        bail!("invalid domain");
    }
    Ok(())
}

fn write_cert_pair(dir: &Path, domain: &str, cert_pem: &str, key_pem: &str) -> Result<()> {
    check_domain(domain)?;
    fs::create_dir_all(dir)?;
    set_mode(dir, 0o750);
    let crt = dir.join(format!("{domain}.crt"));
    let key = dir.join(format!("{domain}.key"));
    atomic_write(&key, key_pem.as_bytes(), 0o640)?;
    atomic_write(&crt, cert_pem.as_bytes(), 0o644)?;
    Ok(())
}

fn atomic_write(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    let tmp = PathBuf::from(format!("{}.tmp", path.display()));
    {
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp)
            .with_context(|| format!("create {}", tmp.display()))?;
        file.write_all(bytes)?;
        file.sync_all()?;
    }
    set_mode(&tmp, mode);
    fs::rename(&tmp, path).with_context(|| format!("rename {}", path.display()))?;
    Ok(())
}

fn set_mode(path: &Path, mode: u32) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode));
    }
    #[cfg(not(unix))]
    let _ = (path, mode);
}

fn load_fresh(dir: &Path, domain: &str) -> Result<Option<Arc<CertifiedKey>>> {
    check_domain(domain)?;
    let crt = dir.join(format!("{domain}.crt"));
    let key = dir.join(format!("{domain}.key"));
    if !crt.is_file() || !key.is_file() {
        return Ok(None);
    }
    let pem = fs::read_to_string(&crt)?;
    let key_pem = fs::read_to_string(&key)?;
    let der = first_cert_der(&pem)?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    if needs_renewal(cert_not_after(&der)?, now) {
        return Ok(None);
    }
    Ok(Some(Arc::new(certified_from_pem(&pem, &key_pem)?)))
}

#[derive(Debug)]
struct CertResolver {
    domain: String,
    live: Arc<ArcSwap<CertifiedKey>>,
    challenge: Arc<ArcSwapOption<CertifiedKey>>,
}

impl ResolvesServerCert for CertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let sni_ok = client_hello
            .server_name()
            .is_some_and(|name| name.eq_ignore_ascii_case(&self.domain));
        let acme = client_hello
            .alpn()
            .is_some_and(|mut offered| offered.any(|proto| proto == ACME_ALPN));
        if sni_ok && acme {
            if let Some(challenge) = self.challenge.load_full() {
                return Some(challenge);
            }
        }
        Some(self.live.load_full())
    }
}

fn server_config(resolver: Arc<CertResolver>) -> Result<ServerConfig> {
    install_provider();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| anyhow::anyhow!("tls versions: {err}"))?
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    config.alpn_protocols = vec![ACME_ALPN.to_vec(), b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(config)
}

pub async fn serve_tls(
    addr: std::net::SocketAddr,
    domain: String,
    acme_directory: String,
    cert_dir: PathBuf,
    app: Router,
) -> Result<()> {
    install_provider();
    check_domain(&domain)?;
    fs::create_dir_all(&cert_dir)?;
    set_mode(&cert_dir, 0o750);

    let live = match load_fresh(&cert_dir, &domain)? {
        Some(cert) => cert,
        None => placeholder(&domain)?,
    };
    let live = Arc::new(ArcSwap::from(live));
    let challenge = Arc::new(ArcSwapOption::empty());
    let resolver = Arc::new(CertResolver {
        domain: domain.clone(),
        live: live.clone(),
        challenge: challenge.clone(),
    });
    let acceptor = TlsAcceptor::from(Arc::new(server_config(resolver)?));
    let listener = TcpListener::bind(addr).await?;

    let renew_domain = domain.clone();
    let renew_dir = cert_dir.clone();
    let renew_live = live.clone();
    let renew_challenge = challenge.clone();
    tokio::spawn(async move {
        maintain(
            renew_domain,
            acme_directory,
            renew_dir,
            renew_live,
            renew_challenge,
        )
        .await;
    });

    accept_loop(listener, acceptor, app).await
}

async fn maintain(
    domain: String,
    directory: String,
    cert_dir: PathBuf,
    live: Arc<ArcSwap<CertifiedKey>>,
    challenge: Arc<ArcSwapOption<CertifiedKey>>,
) {
    loop {
        let delay = match ensure_cert(&domain, &directory, &cert_dir, &live, &challenge).await {
            Ok(()) => Duration::from_secs(12 * 60 * 60),
            Err(err) => {
                tracing::error!("acme: {err:#}");
                Duration::from_secs(60)
            }
        };
        tokio::time::sleep(delay).await;
    }
}

async fn ensure_cert(
    domain: &str,
    directory: &str,
    cert_dir: &Path,
    live: &Arc<ArcSwap<CertifiedKey>>,
    challenge: &Arc<ArcSwapOption<CertifiedKey>>,
) -> Result<()> {
    if let Some(cert) = load_fresh(cert_dir, domain)? {
        live.store(cert);
        return Ok(());
    }
    obtain(domain, directory, cert_dir, challenge).await?;
    let cert = load_fresh(cert_dir, domain)?.context("certificate missing after issuance")?;
    live.store(cert);
    Ok(())
}

struct ClearOnDrop<'a>(&'a ArcSwapOption<CertifiedKey>);

impl Drop for ClearOnDrop<'_> {
    fn drop(&mut self) {
        self.0.store(None);
    }
}

async fn load_account(cert_dir: &Path, directory: &str) -> Result<Account> {
    fs::create_dir_all(cert_dir)?;
    set_mode(cert_dir, 0o750);
    let path = cert_dir.join("account.json");
    if path.is_file() {
        let text = fs::read_to_string(&path)?;
        let credentials: AccountCredentials = serde_json::from_str(&text)?;
        return Ok(Account::builder()?.from_credentials(credentials).await?);
    }
    let contact: &[&str] = &[];
    let (account, credentials) = Account::builder()?
        .create(
            &NewAccount {
                contact,
                terms_of_service_agreed: true,
                only_return_existing: false,
            },
            directory.to_string(),
            None,
        )
        .await?;
    atomic_write(&path, serde_json::to_vec(&credentials)?.as_slice(), 0o600)?;
    Ok(account)
}

async fn obtain(
    domain: &str,
    directory: &str,
    cert_dir: &Path,
    challenge: &Arc<ArcSwapOption<CertifiedKey>>,
) -> Result<()> {
    let _clear = ClearOnDrop(challenge);
    let account = load_account(cert_dir, directory).await?;
    let identifier = Identifier::Dns(domain.to_string());
    let mut order = account
        .new_order(&NewOrder::new(&[identifier]))
        .await?;
    {
        let mut authorizations = order.authorizations();
        while let Some(next) = authorizations.next().await {
            let mut auth = next?;
            if auth.status == AuthorizationStatus::Valid {
                continue;
            }
            let mut handle = auth
                .challenge(ChallengeType::TlsAlpn01)
                .context("acme server did not offer tls-alpn-01")?;
            let digest_owned = handle.key_authorization().digest();
            let bytes = digest_owned.as_ref();
            if bytes.len() != 32 {
                bail!("tls-alpn digest is {} bytes", bytes.len());
            }
            let mut digest = [0u8; 32];
            digest.copy_from_slice(bytes);
            let (pem, key) = acme_challenge_cert(domain, &digest)?;
            challenge.store(Some(Arc::new(certified_from_pem(&pem, &key)?)));
            handle.set_ready().await?;
        }
    }
    let retries = RetryPolicy::new()
        .initial_delay(Duration::from_secs(1))
        .timeout(Duration::from_secs(180));
    let status = order.poll_ready(&retries).await?;
    if status != OrderStatus::Ready {
        bail!("acme order not ready: {status:?}");
    }
    let key_pem = order.finalize().await?;
    let cert_pem = order.poll_certificate(&retries).await?;
    write_cert_pair(cert_dir, domain, &cert_pem, &key_pem)?;
    Ok(())
}

async fn accept_loop(listener: TcpListener, acceptor: TlsAcceptor, app: Router) -> Result<()> {
    loop {
        let (tcp, _) = listener.accept().await?;
        let acceptor = acceptor.clone();
        let app = app.clone();
        tokio::spawn(async move {
            if let Err(err) = handle_conn(tcp, acceptor, app).await {
                tracing::debug!("connection: {err:#}");
            }
        });
    }
}

fn into_axum(request: Request<hyper::body::Incoming>) -> Request<Body> {
    request.map(Body::new)
}

async fn handle_conn(tcp: TcpStream, acceptor: TlsAcceptor, app: Router) -> Result<()> {
    let tls = acceptor.accept(tcp).await.context("tls handshake")?;
    let alpn = tls.get_ref().1.alpn_protocol().map(|proto| proto.to_vec());
    if alpn.as_deref() == Some(ACME_ALPN) {
        return Ok(());
    }
    let io = TokioIo::new(tls);
    let service = TowerToHyperService::new(app.map_request(into_axum));
    if alpn.as_deref() == Some(b"h2".as_slice()) {
        hyper::server::conn::http2::Builder::new(TokioExecutor::new())
            .serve_connection(io, service)
            .await
            .context("http2")?;
    } else {
        hyper::server::conn::http1::Builder::new()
            .serve_connection(io, service)
            .await
            .context("http1")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::pki_types::{ServerName, UnixTime};
    use rustls::{ClientConfig, DigitallySignedStruct, Error, SignatureScheme};
    use std::net::SocketAddr;
    use tokio_rustls::TlsConnector;

    #[test]
    fn renewal_window_is_thirty_days() {
        assert!(needs_renewal(1_000, 1_000));
        assert!(needs_renewal(1_000, 1_001));
        assert!(needs_renewal(1_000 + RENEW_BEFORE_SECS as i64, 1_000));
        assert!(!needs_renewal(1_000 + RENEW_BEFORE_SECS as i64 + 1, 1_000));
    }

    #[test]
    fn challenge_cert_is_p384_and_embeds_digest() {
        install_provider();
        let digest = [0x11u8; 32];
        let (pem, key) = acme_challenge_cert("example.com", &digest).unwrap();
        assert!(key.contains("BEGIN PRIVATE KEY"));
        let der = first_cert_der(&pem).unwrap();
        assert!(der.windows(32).any(|window| window == digest));
        assert!(der.windows(5).any(|window| window == [0x2b, 0x81, 0x04, 0x00, 0x22]));
        assert!(der.windows(11).any(|window| window == b"example.com"));
    }

    #[test]
    fn cert_files_are_group_readable() {
        let dir = std::env::temp_dir().join(format!("nexus-certs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (pem, key) = acme_challenge_cert("files.example", &[3u8; 32]).unwrap();
        write_cert_pair(&dir, "files.example", &pem, &key).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let crt = std::fs::metadata(dir.join("files.example.crt")).unwrap().permissions().mode() & 0o777;
            let key_mode = std::fs::metadata(dir.join("files.example.key")).unwrap().permissions().mode() & 0o777;
            assert_eq!(crt, 0o644);
            assert_eq!(key_mode, 0o640);
        }
        let loaded = load_fresh(&dir, "files.example").unwrap();
        assert!(loaded.is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reality_keypair_is_raw_x25519() {
        let (private_key, public_key) = reality_keypair();
        assert_eq!(URL_SAFE_NO_PAD.decode(private_key).unwrap().len(), 32);
        assert_eq!(URL_SAFE_NO_PAD.decode(public_key).unwrap().len(), 32);
    }

    #[test]
    fn aws_lc_prefers_x25519mlkem768() {
        let groups = rustls::crypto::aws_lc_rs::default_provider().kx_groups;
        assert_eq!(groups[0].name(), rustls::NamedGroup::X25519MLKEM768);
    }

    #[tokio::test]
    async fn routes_keep_api_and_serve_camouflage() {
        let app = attach(
            Router::new()
                .route("/health", get(|| async { "ok" }))
                .route("/nexus/api/models", get(|| async { "models" })),
        );
        let root = app.clone().oneshot(Request::builder().uri("/").body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(root.status(), StatusCode::OK);
        let text = to_bytes(root.into_body(), 1024).await.unwrap();
        assert_eq!(&text[..], CAMOUFLAGE.as_bytes());

        let health = app.clone().oneshot(Request::builder().uri("/health").body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(to_bytes(health.into_body(), 64).await.unwrap().as_ref(), b"ok");

        let models = app.clone().oneshot(Request::builder().uri("/nexus/api/models").body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(to_bytes(models.into_body(), 64).await.unwrap().as_ref(), b"models");

        let spa = app.oneshot(Request::builder().uri("/nexus/").body(Body::empty()).unwrap()).await.unwrap();
        let page = to_bytes(spa.into_body(), usize::MAX).await.unwrap();
        let page = std::str::from_utf8(&page).unwrap();
        assert!(page.contains("<!DOCTYPE") || page.contains("<html") || page.contains("<div"));
        assert!(!page.is_empty());
    }

    #[derive(Debug)]
    struct AcceptAny;

    impl ServerCertVerifier for AcceptAny {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, Error> {
            Ok(ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            vec![
                SignatureScheme::ECDSA_NISTP384_SHA384,
                SignatureScheme::ECDSA_NISTP256_SHA256,
                SignatureScheme::ED25519,
            ]
        }
    }

    #[tokio::test]
    async fn https_and_acme_alpn_share_the_port() {
        install_provider();
        let domain = "alpn.example";
        let digest = [0x42u8; 32];
        let (challenge_pem, challenge_key) = acme_challenge_cert(domain, &digest).unwrap();
        let challenge_ck = certified_from_pem(&challenge_pem, &challenge_key).unwrap();
        let live = placeholder(domain).unwrap();
        let challenge = Arc::new(ArcSwapOption::from_pointee(challenge_ck));
        let resolver = Arc::new(CertResolver {
            domain: domain.to_string(),
            live: Arc::new(ArcSwap::from(live)),
            challenge,
        });
        let acceptor = TlsAcceptor::from(Arc::new(server_config(resolver).unwrap()));
        let app = attach(Router::new().route("/health", get(|| async { "ok" })));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = accept_loop(listener, acceptor, app).await;
        });

        let client = reqwest::Client::builder()
            .danger_accept_invalid_certs(true)
            .build()
            .unwrap();
        let mut body = String::new();
        for _ in 0..40 {
            match client.get(format!("https://127.0.0.1:{port}/")).send().await {
                Ok(response) => {
                    body = response.text().await.unwrap();
                    break;
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
            }
        }
        assert_eq!(body, CAMOUFLAGE);

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut client_cfg = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAny))
            .with_no_client_auth();
        client_cfg.alpn_protocols = vec![ACME_ALPN.to_vec()];
        let connector = TlsConnector::from(Arc::new(client_cfg));
        let tcp = TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], port))).await.unwrap();
        let tls = connector
            .connect(ServerName::try_from(domain).unwrap(), tcp)
            .await
            .unwrap();
        let peer = tls.get_ref().1.peer_certificates().unwrap()[0].as_ref().to_vec();
        assert!(peer.windows(32).any(|window| window == digest));
        assert_eq!(tls.get_ref().1.alpn_protocol(), Some(ACME_ALPN));
    }
}
