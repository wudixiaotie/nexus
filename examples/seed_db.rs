//! Write a local database with a Reality key, one user, and a self-signed
//! P-384 certificate so interop tests can run without ACME.
//! Usage: cargo run --example seed_db -- /tmp/nexus.db example.com

use std::env;
use std::path::PathBuf;

use nexus::config::{Config, User};
use nexus::crypto::x25519_generate;
use nexus::tls::handshake::{p384_to_pkcs8, self_signed_p384};
use nexus::util::{self, hex_encode, uuid_format};

fn main() {
    let mut args = env::args().skip(1);
    let path = PathBuf::from(args.next().expect("db path"));
    let domain = args.next().unwrap_or_else(|| "example.com".into());
    let with_cert = args.next().as_deref() != Some("nocert");
    let (sk, pk) = x25519_generate();
    let sid: [u8; 8] = util::random();
    let user = User {
        name: "alice".into(),
        uuid: util::uuid_v4(),
        password: "interop-password-alice".into(),
    };
    let mut cfg = Config::default();
    cfg.domain = domain.clone();
    cfg.reality_sk = Some(sk);
    cfg.short_id = Some(sid);
    cfg.users.push(user.clone());
    if with_cert {
        let (key, cert, nb, na) = self_signed_p384(&domain, None, 86400 * 30).expect("cert");
        cfg.certs = vec![cert];
        cfg.cert_key_pkcs8 = Some(p384_to_pkcs8(&key).expect("pkcs8"));
        cfg.cert_not_before = Some(nb);
        cfg.cert_not_after = Some(na);
    }
    cfg.store(&path).expect("store");
    println!("db {}", path.display());
    println!("domain {domain}");
    println!("public {}", hex_encode(&pk));
    println!("short {}", hex_encode(&sid));
    println!("uuid {}", uuid_format(&user.uuid));
    println!("password {}", user.password);
}
