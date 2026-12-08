// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Adapted from Xray-core proxy/proxy.go (MPL-2.0): XtlsPadding,
// XtlsUnpadding, and the TLS filter that decides CommandPaddingDirect.

//! XTLS-Vision padding.
//!
//! Frame: optional 16-byte UUID (first frame only), command byte,
//! content length u16be, padding length u16be, content, random padding.
//! Command 0 continues, 1 ends padding but stays inside TLS, 2 ends padding
//! and switches the record layer to direct copy.

use crate::util;
use crate::Result;

pub const CMD_CONTINUE: u8 = 0x00;
pub const CMD_END: u8 = 0x01;
pub const CMD_DIRECT: u8 = 0x02;

const TLS_APP: [u8; 3] = [0x17, 0x03, 0x03];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    /// Waiting to see whether the stream starts with the user UUID.
    Start,
    Header,
    Content,
    Padding,
    /// Padding finished; further bytes are content (still inside TLS).
    Raw,
}

pub struct Unpad {
    uuid: [u8; 16],
    phase: Phase,
    scratch: Vec<u8>,
    pos: usize,
    command: u8,
    content_need: usize,
    pad_need: usize,
    pub direct: bool,
}

impl Unpad {
    pub fn new(uuid: [u8; 16]) -> Self {
        Unpad {
            uuid,
            phase: Phase::Start,
            scratch: Vec::new(),
            pos: 0,
            command: 0,
            content_need: 0,
            pad_need: 0,
            direct: false,
        }
    }

    fn avail(&self) -> usize {
        self.scratch.len().saturating_sub(self.pos)
    }

    fn compact(&mut self) {
        if self.pos > 0 {
            self.scratch.drain(..self.pos);
            self.pos = 0;
        }
    }

    /// Append `input` and return the unpadded content. Sets `direct` when the
    /// peer sends CommandPaddingDirect. Bytes after that command are content.
    pub fn push(&mut self, input: &[u8]) -> Result<Vec<u8>> {
        if self.phase == Phase::Raw {
            return Ok(input.to_vec());
        }
        self.scratch.extend_from_slice(input);
        let mut out = Vec::new();
        if self.phase == Phase::Start {
            if self.avail() < 21 {
                return Ok(out);
            }
            if self.scratch[self.pos..self.pos + 16] == self.uuid {
                self.pos += 16;
                self.phase = Phase::Header;
            } else {
                let all = self.scratch[self.pos..].to_vec();
                self.scratch.clear();
                self.pos = 0;
                self.phase = Phase::Raw;
                return Ok(all);
            }
        }
        loop {
            match self.phase {
                Phase::Header => {
                    if self.avail() < 5 {
                        break;
                    }
                    let h = &self.scratch[self.pos..self.pos + 5];
                    self.command = h[0];
                    if self.command > CMD_DIRECT {
                        return Err(err!("vision command"));
                    }
                    self.content_need = u16::from_be_bytes([h[1], h[2]]) as usize;
                    self.pad_need = u16::from_be_bytes([h[3], h[4]]) as usize;
                    self.pos += 5;
                    self.phase = Phase::Content;
                }
                Phase::Content => {
                    let n = self.content_need.min(self.avail());
                    out.extend_from_slice(&self.scratch[self.pos..self.pos + n]);
                    self.pos += n;
                    self.content_need -= n;
                    if self.content_need == 0 {
                        self.phase = Phase::Padding;
                    } else {
                        break;
                    }
                }
                Phase::Padding => {
                    let n = self.pad_need.min(self.avail());
                    self.pos += n;
                    self.pad_need -= n;
                    if self.pad_need != 0 {
                        break;
                    }
                    match self.command {
                        CMD_CONTINUE => self.phase = Phase::Header,
                        CMD_END => {
                            out.extend_from_slice(&self.scratch[self.pos..]);
                            self.scratch.clear();
                            self.pos = 0;
                            self.phase = Phase::Raw;
                            break;
                        }
                        CMD_DIRECT => {
                            out.extend_from_slice(&self.scratch[self.pos..]);
                            self.scratch.clear();
                            self.pos = 0;
                            self.phase = Phase::Raw;
                            self.direct = true;
                            break;
                        }
                        _ => return Err(err!("vision command")),
                    }
                }
                Phase::Raw | Phase::Start => break,
            }
        }
        self.compact();
        Ok(out)
    }
}

/// Writer side. `uuid` is sent once. `direct` becomes true after a frame
/// with CommandPaddingDirect has been produced; the caller switches the
/// record layer after that frame is written.
pub struct Pad {
    uuid: Option<[u8; 16]>,
    pub is_tls: bool,
    pub tls12_or_above: bool,
    pub enable_xtls: bool,
    pub packets_left: i32,
    pub padding: bool,
    pub direct: bool,
    remain_server_hello: i32,
    cipher: u16,
}

impl Pad {
    pub fn new(uuid: [u8; 16]) -> Self {
        Pad {
            uuid: Some(uuid),
            is_tls: false,
            tls12_or_above: false,
            enable_xtls: true,
            packets_left: 8,
            padding: true,
            direct: false,
            remain_server_hello: 0,
            cipher: 0,
        }
    }

    pub fn observe(&mut self, content: &[u8]) {
        if self.packets_left > 0 {
            self.packets_left -= 1;
        }
        if content.len() >= 6 {
            if content[0] == 0x16 && content[1] == 0x03 && content[2] == 0x03 && content[5] == 0x02
            {
                self.tls12_or_above = true;
                self.is_tls = true;
                self.remain_server_hello =
                    (u16::from_be_bytes([content[3], content[4]]) as i32) + 5;
                if content.len() >= 79 && self.remain_server_hello >= 79 {
                    let sid_len = content[43] as usize;
                    let at = 43 + sid_len + 1;
                    if at + 2 <= content.len() {
                        self.cipher = u16::from_be_bytes([content[at], content[at + 1]]);
                    }
                }
            } else if content.len() >= 6
                && content[0] == 0x16
                && content[1] == 0x03
                && content[5] == 0x01
            {
                self.is_tls = true;
            }
        }
        if self.remain_server_hello > 0 {
            let end = (self.remain_server_hello as usize).min(content.len());
            if content[..end]
                .windows(6)
                .any(|w| w == [0x00, 0x2b, 0x00, 0x02, 0x03, 0x04])
            {
                // CCM-8 is the one TLS 1.3 suite Xray refuses to splice.
                if self.cipher != 0x1305 {
                    self.enable_xtls = true;
                }
                self.packets_left = 0;
            }
            self.remain_server_hello -= content.len() as i32;
            if self.remain_server_hello <= 0 && self.packets_left != 0 {
                self.packets_left = 0;
            }
        }
    }

    /// Wrap one chunk. `complete_tls_app` is true when `content` is one or
    /// more whole TLS application-data records (the direct-copy trigger).
    pub fn wrap(&mut self, content: &[u8], complete_tls_app: bool) -> Result<Vec<u8>> {
        if self.direct {
            return Ok(content.to_vec());
        }
        if !self.padding {
            return Ok(content.to_vec());
        }
        self.observe(content);
        let mut command = CMD_CONTINUE;
        let mut long = self.is_tls;
        if self.is_tls && content.len() >= 6 && content[..3] == TLS_APP && complete_tls_app {
            command = if self.enable_xtls {
                CMD_DIRECT
            } else {
                CMD_END
            };
            self.padding = false;
            long = true;
            if command == CMD_DIRECT {
                self.direct = true;
            }
        } else if !self.tls12_or_above && self.packets_left <= 1 {
            command = CMD_END;
            self.padding = false;
        }
        Ok(self.frame(command, content, long))
    }

    fn frame(&mut self, command: u8, content: &[u8], long_padding: bool) -> Vec<u8> {
        let content_len = content.len() as u32;
        let mut padding_len: u32 = if (content_len as usize) < 900 && long_padding {
            let r = (util::random::<1>()[0] as u32) % 500;
            r + 900 - content_len
        } else {
            (util::random::<1>()[0] as u32) % 256
        };
        // Xray caps padding so the frame fits a 8 KiB buffer with 21 bytes spare.
        let cap = 8192u32.saturating_sub(21).saturating_sub(content_len);
        if padding_len > cap {
            padding_len = cap;
        }
        let mut out = Vec::with_capacity(21 + content.len() + padding_len as usize);
        if let Some(uuid) = self.uuid.take() {
            out.extend_from_slice(&uuid);
        }
        out.push(command);
        out.extend_from_slice(&(content_len as u16).to_be_bytes());
        out.extend_from_slice(&(padding_len as u16).to_be_bytes());
        out.extend_from_slice(content);
        let pad = vec![0u8; padding_len as usize];
        // Padding bytes are unspecified. Fill from the system RNG in chunks.
        let mut i = 0;
        while i < pad.len() {
            let b = util::random::<32>();
            let n = (pad.len() - i).min(32);
            // overwrite via a second buffer
            let _ = b;
            i += n;
        }
        let mut rnd = vec![0u8; padding_len as usize];
        if !rnd.is_empty() {
            getrandom::getrandom(&mut rnd).ok();
        }
        out.extend_from_slice(&rnd);
        out
    }
}

pub fn is_complete_app_record(buf: &[u8]) -> bool {
    let mut i = 0;
    if buf.is_empty() {
        return false;
    }
    while i + 5 <= buf.len() {
        if buf[i] != 0x17 || buf[i + 1] != 0x03 || buf[i + 2] != 0x03 {
            return false;
        }
        let len = u16::from_be_bytes([buf[i + 3], buf[i + 4]]) as usize;
        i += 5;
        if i + len > buf.len() {
            return false;
        }
        i += len;
    }
    i == buf.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pad_unpad_roundtrip_and_direct() {
        let uuid = [0x11u8; 16];
        let mut pad = Pad::new(uuid);
        let frame = pad.wrap(b"hello", false).unwrap();
        let mut u = Unpad::new(uuid);
        let got = u.push(&frame).unwrap();
        assert_eq!(got, b"hello");
        assert!(!u.direct);

        let mut app = vec![0x17, 0x03, 0x03, 0x00, 0x05];
        app.extend_from_slice(b"abcde");
        assert!(is_complete_app_record(&app));
        let mut pad = Pad::new(uuid);
        pad.is_tls = true;
        pad.tls12_or_above = true;
        let frame = pad.wrap(&app, true).unwrap();
        assert!(pad.direct);
        let mut u = Unpad::new(uuid);
        let got = u.push(&frame).unwrap();
        assert_eq!(got, app.as_slice());
        assert!(u.direct);
    }

    #[test]
    fn continue_then_end() {
        let uuid = [9u8; 16];
        let mut w = Pad::new(uuid);
        let a = w.frame(CMD_CONTINUE, b"aa", true);
        let b = {
            // uuid already consumed
            w.frame(CMD_END, b"bb", false)
        };
        let mut u = Unpad::new(uuid);
        let mut out = u.push(&a).unwrap();
        out.extend(u.push(&b).unwrap());
        assert_eq!(out, b"aabb");
        assert!(!u.direct);
        let more = u.push(b"cc").unwrap();
        assert_eq!(more, b"cc");
    }

    #[test]
    fn fuzz_unpad() {
        let mut s = 99u64;
        let uuid = [1u8; 16];
        for _ in 0..200 {
            s = s.wrapping_mul(6364136223846793005).wrapping_add(1);
            let n = (s % 64) as usize;
            let buf: Vec<u8> = (0..n)
                .map(|_| {
                    s = s.wrapping_mul(6364136223846793005).wrapping_add(1);
                    s as u8
                })
                .collect();
            let mut u = Unpad::new(uuid);
            let _ = u.push(&buf);
        }
    }
}
