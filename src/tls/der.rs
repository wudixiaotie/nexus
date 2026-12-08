//! Small DER writer for the Reality certificate, the ACME CSR, and the
//! tls-alpn-01 challenge certificate. No decoder beyond what those need.

use crate::util::now_unix;
use crate::Result;

pub const OID_ED25519: &[u8] = &[0x2b, 0x65, 0x70];
pub const OID_EC_PUBLIC: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
pub const OID_SECP384R1: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];
pub const OID_ECDSA_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];
pub const OID_SAN: &[u8] = &[0x55, 0x1d, 0x11];
pub const OID_BASIC: &[u8] = &[0x55, 0x1d, 0x13];
pub const OID_ACME: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x1f];
pub const OID_EXT_REQ: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x0e];

#[derive(Clone, Copy)]
pub enum Alg {
    Ed25519,
    EcdsaP384,
}

pub enum Spki {
    Ed25519([u8; 32]),
    P384 { x: [u8; 48], y: [u8; 48] },
}

pub fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut o = Vec::with_capacity(4 + content.len());
    o.push(tag);
    write_len(&mut o, content.len());
    o.extend_from_slice(content);
    o
}

fn write_len(o: &mut Vec<u8>, len: usize) {
    if len < 128 {
        o.push(len as u8);
    } else if len < 256 {
        o.push(0x81);
        o.push(len as u8);
    } else if len < 65536 {
        o.push(0x82);
        o.push((len >> 8) as u8);
        o.push(len as u8);
    } else {
        o.push(0x83);
        o.push((len >> 16) as u8);
        o.push((len >> 8) as u8);
        o.push(len as u8);
    }
}

pub fn seq(content: &[u8]) -> Vec<u8> {
    tlv(0x30, content)
}

pub fn integer(bytes: &[u8]) -> Vec<u8> {
    let mut i = 0;
    while i + 1 < bytes.len() && bytes[i] == 0 && bytes[i + 1] & 0x80 == 0 {
        i += 1;
    }
    if bytes.is_empty() {
        return tlv(0x02, &[0]);
    }
    if bytes[i] & 0x80 != 0 {
        let mut c = Vec::with_capacity(bytes.len() - i + 1);
        c.push(0);
        c.extend_from_slice(&bytes[i..]);
        tlv(0x02, &c)
    } else {
        tlv(0x02, &bytes[i..])
    }
}

pub fn bit_string(content: &[u8]) -> Vec<u8> {
    let mut c = Vec::with_capacity(1 + content.len());
    c.push(0x00);
    c.extend_from_slice(content);
    tlv(0x03, &c)
}

pub fn octet(content: &[u8]) -> Vec<u8> {
    tlv(0x04, content)
}

pub fn oid(body: &[u8]) -> Vec<u8> {
    tlv(0x06, body)
}

fn alg_id(alg: Alg) -> Vec<u8> {
    match alg {
        Alg::Ed25519 => seq(&oid(OID_ED25519)),
        Alg::EcdsaP384 => seq(&oid(OID_ECDSA_SHA384)),
    }
}

fn spki(key: &Spki) -> Vec<u8> {
    match key {
        Spki::Ed25519(pk) => {
            let mut inner = seq(&oid(OID_ED25519));
            inner.extend(bit_string(pk));
            seq(&inner)
        }
        Spki::P384 { x, y } => {
            let mut alg = oid(OID_EC_PUBLIC);
            alg.extend(oid(OID_SECP384R1));
            let mut point = [0u8; 97];
            point[0] = 0x04;
            point[1..49].copy_from_slice(x);
            point[49..97].copy_from_slice(y);
            let mut inner = seq(&alg);
            inner.extend(bit_string(&point));
            seq(&inner)
        }
    }
}

fn utc_or_gen(unix: u64) -> Vec<u8> {
    let (y, m, d, hh, mm, ss) = civil(unix);
    if (1950..2050).contains(&y) {
        let s = format!("{:02}{:02}{:02}{:02}{:02}{:02}Z", y % 100, m, d, hh, mm, ss);
        tlv(0x17, s.as_bytes())
    } else {
        let s = format!("{y:04}{m:02}{d:02}{hh:02}{mm:02}{ss:02}Z");
        tlv(0x18, s.as_bytes())
    }
}

fn civil(unix: u64) -> (i64, u32, u32, u32, u32, u32) {
    let days = (unix / 86400) as i64;
    let tod = (unix % 86400) as u32;
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    let y = if m <= 2 { y + 1 } else { y };
    let hh = tod / 3600;
    let mm = (tod % 3600) / 60;
    let ss = tod % 60;
    (y, m, d, hh, mm, ss)
}

fn extension(oid_body: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
    let mut inner = oid(oid_body);
    if critical {
        inner.extend(tlv(0x01, &[0xff]));
    }
    inner.extend(octet(value));
    seq(&inner)
}

fn san(dns: &[&str]) -> Vec<u8> {
    let mut names = Vec::new();
    for d in dns {
        names.extend(tlv(0x82, d.as_bytes()));
    }
    let value = seq(&names);
    extension(OID_SAN, false, &value)
}

fn acme_ext(hash: &[u8; 32]) -> Vec<u8> {
    // acmeIdentifier ::= OCTET STRING (32), then wrapped as extnValue.
    let ident = octet(hash);
    extension(OID_ACME, true, &ident)
}

pub struct CertSpec<'a> {
    pub serial: &'a [u8],
    pub not_before: u64,
    pub not_after: u64,
    pub spki: &'a Spki,
    pub alg: Alg,
    pub dns: &'a [&'a str],
    pub acme: Option<&'a [u8; 32]>,
}

/// Returns (full certificate, tbsCertificate). The caller replaces the
/// signature for Reality; everyone else signs `tbs`.
pub fn tbs_and_cert(spec: &CertSpec<'_>, signature: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut exts = Vec::new();
    if !spec.dns.is_empty() {
        exts.extend(san(spec.dns));
    }
    if let Some(h) = spec.acme {
        exts.extend(acme_ext(h));
    }
    let mut tbs_inner = Vec::new();
    if !exts.is_empty() {
        // version v3
        let ver = integer(&[2]);
        tbs_inner.extend(tlv(0xa0, &ver));
    }
    tbs_inner.extend(integer(spec.serial));
    tbs_inner.extend(alg_id(spec.alg));
    tbs_inner.extend(seq(&[])); // issuer
    let mut validity = utc_or_gen(spec.not_before);
    validity.extend(utc_or_gen(spec.not_after));
    tbs_inner.extend(seq(&validity));
    tbs_inner.extend(seq(&[])); // subject
    tbs_inner.extend(spki(spec.spki));
    if !exts.is_empty() {
        let ext_seq = seq(&exts);
        tbs_inner.extend(tlv(0xa3, &ext_seq));
    }
    let tbs = seq(&tbs_inner);
    let mut body = tbs.clone();
    body.extend(alg_id(spec.alg));
    body.extend(bit_string(signature));
    (seq(&body), tbs)
}

/// Self-signed shell with a zero signature. Reality overwrites the last 64
/// bytes with HMAC-SHA512(auth_key, ed25519 public key), which is how
/// Xray-core checks the temporary certificate.
pub fn ed25519_template(public: &[u8; 32], not_before: u64, not_after: u64) -> Vec<u8> {
    let spki = Spki::Ed25519(*public);
    let spec = CertSpec {
        serial: &[1],
        not_before,
        not_after,
        spki: &spki,
        alg: Alg::Ed25519,
        dns: &[],
        acme: None,
    };
    let (cert, _) = tbs_and_cert(&spec, &[0u8; 64]);
    cert
}

pub fn sign_certificate(spec: &CertSpec<'_>, signature: &[u8]) -> Vec<u8> {
    tbs_and_cert(spec, signature).0
}

pub fn certification_request_info(spki_key: &Spki, dns: &str) -> Vec<u8> {
    let san_ext = san(&[dns]);
    let mut attr_inner = oid(OID_EXT_REQ);
    let exts = seq(&san_ext);
    attr_inner.extend(tlv(0x31, &exts)); // SET
    let attr = seq(&attr_inner);
    let mut info = integer(&[0]);
    info.extend(seq(&[]));
    info.extend(spki(spki_key));
    info.extend(tlv(0xa0, &attr));
    seq(&info)
}

pub fn certification_request(info: &[u8], signature: &[u8]) -> Vec<u8> {
    let mut body = info.to_vec();
    body.extend(alg_id(Alg::EcdsaP384));
    body.extend(bit_string(signature));
    seq(&body)
}

pub fn pem_certs(pem: &str) -> Result<Vec<Vec<u8>>> {
    let mut out = Vec::new();
    let mut acc = String::new();
    let mut inside = false;
    for line in pem.lines() {
        if line.contains("BEGIN CERTIFICATE") {
            inside = true;
            acc.clear();
            continue;
        }
        if line.contains("END CERTIFICATE") {
            out.push(crate::util::b64_decode(&acc)?);
            inside = false;
            continue;
        }
        if inside {
            acc.push_str(line.trim());
        }
    }
    if out.is_empty() {
        return Err(err!("no certificate in pem"));
    }
    Ok(out)
}

/// True when `sig` occupies the final bytes of an Ed25519 certificate.
pub fn signature_tail(cert: &[u8], sig_len: usize) -> Result<&[u8]> {
    if cert.len() < sig_len + 2 {
        return Err(err!("cert short"));
    }
    Ok(&cert[cert.len() - sig_len..])
}

pub fn now_window(valid_secs: u64) -> (u64, u64) {
    let now = now_unix();
    (now.saturating_sub(60), now.saturating_add(valid_secs))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ed25519_cert_ends_with_signature() {
        let pk = [7u8; 32];
        let cert = ed25519_template(&pk, 1_700_000_000, 1_800_000_000);
        assert!(cert.len() > 64);
        // BIT STRING header sits immediately before the 64 signature bytes.
        let n = cert.len();
        assert_eq!(&cert[n - 64..], &[0u8; 64]);
        assert_eq!(cert[n - 64 - 1], 0x00);
        assert!(cert.windows(3).any(|w| w == OID_ED25519));
        assert!(cert.windows(32).any(|w| w == pk));
    }

    #[test]
    fn acme_extension_is_critical_octet() {
        let hash = [9u8; 32];
        let spki = Spki::P384 {
            x: [1u8; 48],
            y: [2u8; 48],
        };
        let spec = CertSpec {
            serial: &[2],
            not_before: 1_700_000_000,
            not_after: 1_700_100_000,
            spki: &spki,
            alg: Alg::EcdsaP384,
            dns: &["example.com"],
            acme: Some(&hash),
        };
        let (cert, _) = tbs_and_cert(&spec, &[0u8; 8]);
        assert!(cert.windows(OID_ACME.len()).any(|w| w == OID_ACME));
        assert!(cert.windows(32).any(|w| w == hash));
        assert!(cert.windows(11).any(|w| w == b"example.com"));
    }
}
