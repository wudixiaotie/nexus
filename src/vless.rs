//! VLESS request header. Version 0, TCP command only.
//!
//! Addons are a small protobuf: field 1 is the flow string. UDP and Mux are
//! rejected by the caller. The response header is `[0x00, 0x00]`.

use crate::util::{read_u16, varint_parse};
use crate::{Error, Result};

pub const CMD_TCP: u8 = 0x01;
pub const CMD_UDP: u8 = 0x02;
pub const CMD_MUX: u8 = 0x03;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Addr {
    V4([u8; 4]),
    V6([u8; 16]),
    Domain(String),
}

impl Addr {
    pub fn host(&self) -> String {
        match self {
            Addr::V4(o) => format!("{}.{}.{}.{}", o[0], o[1], o[2], o[3]),
            Addr::V6(o) => {
                let v = std::net::Ipv6Addr::from(*o);
                v.to_string()
            }
            Addr::Domain(d) => d.clone(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct Request {
    pub uuid: [u8; 16],
    pub flow: String,
    pub command: u8,
    pub port: u16,
    pub addr: Addr,
    pub header_len: usize,
}

/// `Ok(None)` means the buffer does not yet contain a full header.
pub fn parse(buf: &[u8]) -> Result<Option<Request>> {
    if buf.is_empty() {
        return Ok(None);
    }
    if buf[0] != 0 {
        return Err(err!("vless version"));
    }
    if buf.len() < 1 + 16 + 1 {
        return Ok(None);
    }
    let mut uuid = [0u8; 16];
    uuid.copy_from_slice(&buf[1..17]);
    let addons_len = buf[17] as usize;
    if buf.len() < 18 + addons_len {
        return Ok(None);
    }
    let flow = parse_addons(&buf[18..18 + addons_len])?;
    let mut i = 18 + addons_len;
    if buf.len() < i + 1 + 2 + 1 {
        return Ok(None);
    }
    let command = buf[i];
    i += 1;
    let port = read_u16(&buf[i..])?;
    i += 2;
    let atyp = buf[i];
    i += 1;
    let addr = match atyp {
        1 => {
            if buf.len() < i + 4 {
                return Ok(None);
            }
            let mut a = [0u8; 4];
            a.copy_from_slice(&buf[i..i + 4]);
            i += 4;
            Addr::V4(a)
        }
        2 => {
            if buf.len() < i + 1 {
                return Ok(None);
            }
            let n = buf[i] as usize;
            i += 1;
            if buf.len() < i + n {
                return Ok(None);
            }
            let s = std::str::from_utf8(&buf[i..i + n]).map_err(|_| err!("vless domain"))?;
            i += n;
            Addr::Domain(s.to_string())
        }
        3 => {
            if buf.len() < i + 16 {
                return Ok(None);
            }
            let mut a = [0u8; 16];
            a.copy_from_slice(&buf[i..i + 16]);
            i += 16;
            Addr::V6(a)
        }
        _ => return Err(err!("vless address type")),
    };
    if command != CMD_TCP && command != CMD_UDP && command != CMD_MUX {
        return Err(err!("vless command"));
    }
    Ok(Some(Request {
        uuid,
        flow,
        command,
        port,
        addr,
        header_len: i,
    }))
}

fn parse_addons(buf: &[u8]) -> Result<String> {
    let mut i = 0;
    let mut flow = String::new();
    while i < buf.len() {
        let tag = buf[i];
        i += 1;
        let field = tag >> 3;
        let wire = tag & 7;
        if wire != 2 {
            return Err(err!("vless addon wire type"));
        }
        if i >= buf.len() {
            return Err(err!("vless addon truncated"));
        }
        let (len, n) = varint_parse(&buf[i..])?;
        i += n;
        let len = len as usize;
        if i + len > buf.len() {
            return Err(err!("vless addon length"));
        }
        if field == 1 {
            flow = String::from_utf8_lossy(&buf[i..i + len]).into_owned();
        }
        i += len;
    }
    Ok(flow)
}

pub fn response_header() -> [u8; 2] {
    [0x00, 0x00]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_tcp_with_flow() {
        let flow = b"xtls-rprx-vision";
        let mut buf = Vec::new();
        buf.push(0);
        buf.extend_from_slice(&[7u8; 16]);
        buf.push(2 + flow.len() as u8);
        buf.push(0x0a);
        buf.push(flow.len() as u8);
        buf.extend_from_slice(flow);
        buf.push(CMD_TCP);
        buf.extend_from_slice(&443u16.to_be_bytes());
        buf.push(2);
        buf.push(11);
        buf.extend_from_slice(b"example.com");
        buf.extend_from_slice(b"payload");
        let req = parse(&buf).unwrap().unwrap();
        assert_eq!(req.flow, "xtls-rprx-vision");
        assert_eq!(req.port, 443);
        assert_eq!(req.addr, Addr::Domain("example.com".into()));
        assert_eq!(&buf[req.header_len..], b"payload");
        assert!(parse(&buf[..10]).unwrap().is_none());
    }

    #[test]
    fn fuzz_short_inputs() {
        let mut s = 7u64;
        for _ in 0..300 {
            s = s.wrapping_mul(6364136223846793005).wrapping_add(1);
            let n = (s % 80) as usize;
            let buf: Vec<u8> = (0..n)
                .map(|_| {
                    s = s.wrapping_mul(6364136223846793005).wrapping_add(1);
                    s as u8
                })
                .collect();
            let _ = parse(&buf);
        }
    }
}
