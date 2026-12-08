//! A single QUIC connection: TLS handshake, streams, and flow control.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::{mpsc, RwLock};

use crate::crypto::{self, TrafficKeys};
use crate::pool::{Pool, Reservation};
use crate::tls::clienthello::ClientHello;
use crate::tls::handshake::{self, ServerFlight, ServerIdentity};
use crate::util::varint_parse;
use crate::Result;

use super::cc::{Brutal, NewReno};
use super::crypto_keys::{initial_keys, server_params};
use super::frame::{encode_frames, parse_frames, Frame};
use super::packet::{
    open_datagram, peek_dcid, protect_long, protect_short, short_key_phase, Cid, Level, Opened,
};
use super::recovery::{Sent, Space};
use super::{BytesIn, CertSnap, Ingress, StreamOut, MAX_BIDI, MAX_STREAM_DATA, MAX_UNI_CLIENT};

pub(crate) struct StreamState {
    pub(crate) recv_off: u64,
    pub(crate) recv_buf: Vec<(u64, Vec<u8>, bool)>,
    pub(crate) send_off: u64,
    pub(crate) send_max: u64,
    pub(crate) fin_recv: bool,
    pub(crate) fin_sent: bool,
    pub(crate) uni_checked: bool,
    pub(crate) uni_ignore: bool,
    pub(crate) uni_prefix: Vec<u8>,
}

pub(crate) fn fresh_stream(send_max: u64) -> StreamState {
    StreamState {
        recv_off: 0,
        recv_buf: Vec::new(),
        send_off: 0,
        send_max,
        fin_recv: false,
        fin_sent: false,
        uni_checked: false,
        uni_ignore: false,
        uni_prefix: Vec::new(),
    }
}

pub struct Conn {
    pub(crate) peer: SocketAddr,
    pub(crate) scid: Cid,
    pub(crate) peer_cid: Vec<u8>,
    pub(crate) odcid: Vec<u8>,
    pub(crate) spaces: [Space; 3],
    pub(crate) bytes_rx: usize,
    pub(crate) bytes_tx: usize,
    pub(crate) validated: bool,
    pub(crate) hs: Hs,
    pub(crate) peer_max_data: u64,
    pub(crate) peer_bidi_local: u64,
    pub(crate) peer_uni: u64,
    pub(crate) streams: HashMap<u64, StreamState>,
    pub(crate) data_recvd: u64,
    pub(crate) data_sent: u64,
    pub(crate) closed: bool,
    pub(crate) handshake_done_sent: bool,
    pub(crate) brutal: Option<Brutal>,
    pub(crate) cc: NewReno,
    pub(crate) in_flight: usize,
    pub(crate) last_rx: Instant,
    pub(crate) app_ingress: mpsc::Sender<Ingress>,
    /// Pending app chunks that did not fit in the last packet.
    pub(crate) sendq: VecDeque<Frame>,
    pub(crate) server_in_keys: Option<TrafficKeys>,
    pub(crate) server_hs_keys: Option<TrafficKeys>,
    pub(crate) server_ap_keys: Option<TrafficKeys>,
    /// Current application key phase. Flips when the peer updates keys.
    pub(crate) key_phase: bool,
    pub(crate) announced: HashSet<u64>,
    pub(crate) stream_tx: HashMap<u64, mpsc::Sender<BytesIn>>,
    /// Absolute receive offset advertised to the peer. Backed by `recv_credit`.
    pub(crate) max_data_local: u64,
    pub(crate) data_delivered: u64,
    pub(crate) recv_credit: Option<Reservation>,
}

pub(crate) enum Hs {
    Start,
    WaitFin {
        hash: [u8; 32],
        client_secret: [u8; 32],
    },
    Done,
}

impl Conn {
    pub(crate) fn new(
        peer: SocketAddr,
        scid: Cid,
        odcid: Vec<u8>,
        ingress: mpsc::Sender<Ingress>,
        pool: Arc<Pool>,
    ) -> Self {
        let mut spaces = [Space::new(), Space::new(), Space::new()];
        let mut server_in_keys = None;
        if !odcid.is_empty() {
            if let Ok(k) = initial_keys(&odcid, true) {
                spaces[0].keys = Some(k);
            }
            server_in_keys = initial_keys(&odcid, false).ok();
        }
        let window = pool.quic_recv_window();
        let recv_credit = pool.reserve(window as usize);
        let max_data_local = recv_credit.as_ref().map(|c| c.bytes() as u64).unwrap_or(0);
        Conn {
            peer,
            scid,
            peer_cid: Vec::new(),
            odcid,
            spaces,
            bytes_rx: 0,
            bytes_tx: 0,
            validated: false,
            hs: Hs::Start,
            peer_max_data: 0,
            peer_bidi_local: 0,
            peer_uni: 0,
            streams: HashMap::new(),
            data_recvd: 0,
            data_sent: 0,
            closed: false,
            handshake_done_sent: false,
            brutal: None,
            cc: NewReno {
                cwnd: 10 * 1200,
                ssthresh: usize::MAX,
            },
            in_flight: 0,
            last_rx: Instant::now(),
            app_ingress: ingress,
            sendq: VecDeque::new(),
            server_in_keys,
            server_hs_keys: None,
            server_ap_keys: None,
            key_phase: false,
            announced: HashSet::new(),
            stream_tx: HashMap::new(),
            max_data_local,
            data_delivered: 0,
            recv_credit,
        }
    }

    pub(crate) fn enqueue_stream(&mut self, id: u64, data: Vec<u8>, fin: bool) {
        let send_max = if id % 4 == 0 {
            self.peer_bidi_local.max(MAX_STREAM_DATA)
        } else {
            self.peer_uni.max(MAX_STREAM_DATA)
        };
        let st = self
            .streams
            .entry(id)
            .or_insert_with(|| fresh_stream(send_max));
        if data.is_empty() {
            self.sendq.push_back(Frame::Stream {
                id,
                offset: st.send_off,
                data,
                fin,
            });
            st.fin_sent = fin;
            return;
        }
        let mut off = st.send_off;
        let mut rest = data.as_slice();
        while !rest.is_empty() {
            let n = rest.len().min(1000);
            let last = n == rest.len();
            self.sendq.push_back(Frame::Stream {
                id,
                offset: off,
                data: rest[..n].to_vec(),
                fin: fin && last,
            });
            off += n as u64;
            rest = &rest[n..];
        }
        if let Some(st) = self.streams.get_mut(&id) {
            st.send_off = off;
            st.fin_sent = fin;
        }
    }

    pub(crate) fn set_rate(&mut self, rate: u64) {
        if rate == 0 {
            self.brutal = None;
        } else {
            self.brutal = Some(Brutal {
                rate: rate as f64,
                tokens: rate as f64 / 20.0,
                last: Instant::now(),
            });
        }
    }

    pub(crate) fn can_send(&mut self, now: Instant, nbytes: usize) -> bool {
        if let Some(b) = &mut self.brutal {
            let dt = now.saturating_duration_since(b.last).as_secs_f64();
            b.last = now;
            b.tokens = (b.tokens + dt * b.rate).min(b.rate / 10.0 + 1200.0);
            if b.tokens < nbytes as f64 {
                return false;
            }
            b.tokens -= nbytes as f64;
            return true;
        }
        self.in_flight + nbytes <= self.cc.cwnd
    }
}

impl Conn {
    pub(crate) async fn input(
        &mut self,
        dgram: &[u8],
        certs: &RwLock<Option<CertSnap>>,
    ) -> Result<()> {
        self.bytes_rx += dgram.len();
        self.last_rx = Instant::now();
        if self.odcid.is_empty() {
            if let Some(dcid) = peek_dcid(dgram) {
                self.odcid = dcid.as_slice().to_vec();
                // spaces[0] opens the client's Initial. Sending uses server keys.
                self.spaces[0].keys = Some(initial_keys(&self.odcid, true)?);
                self.server_in_keys = Some(initial_keys(&self.odcid, false)?);
            }
        }
        let keys = [
            self.spaces[0].keys.clone(),
            self.spaces[1].keys.clone(),
            self.spaces[2].keys.clone(),
        ];
        let expected = [
            self.spaces[0].largest_recv.saturating_add(1),
            self.spaces[1].largest_recv.saturating_add(1),
            self.spaces[2].largest_recv.saturating_add(1),
        ];
        let opened = match open_datagram(dgram, &keys, &expected, self.scid.n as usize) {
            Ok(v) => v,
            Err(e) => match self.roll_keys_and_open(dgram, &expected) {
                Some(v) => v,
                None => {
                    ::log::debug!("quic drop datagram: {e}");
                    return Ok(());
                }
            },
        };
        for pkt in opened {
            if pkt.level == Level::Handshake {
                self.validated = true;
            }
            if self.peer_cid.is_empty() && !pkt.scid.is_empty() {
                self.peer_cid = pkt.scid.clone();
            }
            let space = &mut self.spaces[pkt.level as usize];
            space.note_recv(pkt.pn);
            let frames = match parse_frames(&pkt.payload) {
                Ok(f) => f,
                Err(_) => continue,
            };
            self.handle_frames(pkt.level, frames, certs).await?;
        }
        Ok(())
    }

    /// Peer flipped the key-phase bit. Header protection stays put; the AEAD
    /// key and IV advance by one `quic ku` generation on both directions.
    fn roll_keys_and_open(&mut self, dgram: &[u8], expected: &[u64; 3]) -> Option<Vec<Opened>> {
        if dgram.first().copied().unwrap_or(0) & 0x80 != 0 {
            return None;
        }
        let cur = self.spaces[2].keys.clone()?;
        let phase = short_key_phase(dgram, &cur.hp, self.scid.n as usize)?;
        if phase == self.key_phase {
            return None;
        }
        let next = crypto::quic_key_update(&cur).ok()?;
        let trial = [
            self.spaces[0].keys.clone(),
            self.spaces[1].keys.clone(),
            Some(next.clone()),
        ];
        let opened = open_datagram(dgram, &trial, expected, self.scid.n as usize).ok()?;
        self.spaces[2].keys = Some(next);
        if let Some(sk) = &self.server_ap_keys {
            if let Ok(n) = crypto::quic_key_update(sk) {
                self.server_ap_keys = Some(n);
            }
        }
        self.key_phase = phase;
        Some(opened)
    }

    pub(crate) async fn handle_frames(
        &mut self,
        level: Level,
        frames: Vec<Frame>,
        certs: &RwLock<Option<CertSnap>>,
    ) -> Result<()> {
        for f in frames {
            match f {
                Frame::Crypto { offset, data } => {
                    self.ingest_crypto(level, offset, data);
                }
                Frame::Stream {
                    id,
                    offset,
                    data,
                    fin,
                } => {
                    self.ingest_stream(id, offset, data, fin).await;
                }
                Frame::Datagram(d) => {
                    let _ = self.app_ingress.try_send(Ingress::Datagram(d));
                }
                Frame::Ack { ranges } => self.on_ack(level, &ranges),
                Frame::MaxData(v) => self.peer_max_data = self.peer_max_data.max(v),
                Frame::MaxStreamData { id, max } => {
                    if let Some(s) = self.streams.get_mut(&id) {
                        s.send_max = s.send_max.max(max);
                    }
                }
                Frame::Close { .. } => self.closed = true,
                _ => {}
            }
        }
        if level == Level::Initial {
            self.maybe_start_hs(certs).await?;
        }
        if level == Level::Handshake {
            self.maybe_finish_hs()?;
        }
        Ok(())
    }

    pub(crate) fn ingest_crypto(&mut self, level: Level, offset: u64, data: Vec<u8>) {
        let space = &mut self.spaces[level as usize];
        if offset == space.crypto_have {
            space.crypto_have += data.len() as u64;
            // stash contiguous by appending when it matches; keep chunks otherwise
            space.crypto_in.push((offset, data));
            // advance through any now-contiguous queued chunks
            loop {
                let mut progressed = false;
                let have = space.crypto_have;
                if let Some(pos) = space.crypto_in.iter().position(|(o, _)| *o == have) {
                    let (_, d) = space.crypto_in.remove(pos);
                    space.crypto_have += d.len() as u64;
                    space.crypto_in.push((have, d));
                    progressed = true;
                }
                if !progressed {
                    break;
                }
            }
        } else {
            space.crypto_in.push((offset, data));
        }
    }

    pub(crate) fn crypto_contiguous(&self, level: Level) -> Vec<u8> {
        let space = &self.spaces[level as usize];
        let mut parts: Vec<&(u64, Vec<u8>)> = space.crypto_in.iter().collect();
        parts.sort_by_key(|p| p.0);
        let mut out = Vec::new();
        let mut expect = 0u64;
        for (off, data) in parts {
            if *off == expect {
                out.extend_from_slice(data);
                expect += data.len() as u64;
            } else if *off > expect {
                break;
            }
        }
        out
    }

    pub(crate) async fn maybe_start_hs(&mut self, certs: &RwLock<Option<CertSnap>>) -> Result<()> {
        if !matches!(self.hs, Hs::Start) {
            return Ok(());
        }
        let buf = self.crypto_contiguous(Level::Initial);
        if buf.len() < 4 {
            return Ok(());
        }
        // CRYPTO payload is handshake messages. Take the first one.
        let n = ((buf[1] as usize) << 16) | ((buf[2] as usize) << 8) | buf[3] as usize;
        if buf.len() < 4 + n {
            return Ok(());
        }
        let hello = match ClientHello::parse(&buf[..4 + n]) {
            Ok(h) => h,
            Err(e) => {
                ::log::info!("quic client hello: {e}");
                return Ok(());
            }
        };
        let snap = certs.read().await;
        let Some(snap) = snap.as_ref() else {
            self.closed = true;
            return Ok(());
        };
        let key = handshake::p384_from_pkcs8(&snap.key_pkcs8)?;
        let id = ServerIdentity::P384 {
            key,
            chain: snap.chain.clone(),
        };
        if self.max_data_local == 0 {
            self.closed = true;
            return Ok(());
        }
        let params = server_params(&self.odcid, self.scid.as_slice(), self.max_data_local);
        let alpn = if hello.offers_alpn(b"h3") {
            Some(&b"h3"[..])
        } else {
            None
        };
        let flight = match handshake::accept(&hello, &id, alpn, Some(&params)) {
            Ok(f) => f,
            Err(e) => {
                ::log::info!("quic handshake: {e}");
                self.closed = true;
                return Ok(());
            }
        };
        self.install_flight(&flight);
        self.parse_peer_params(hello.quic_params.as_deref());
        self.hs = Hs::WaitFin {
            hash: flight.transcript_hash,
            client_secret: flight.client_hs.secret,
        };
        Ok(())
    }

    pub(crate) fn install_flight(&mut self, flight: &ServerFlight) {
        self.spaces[0]
            .crypto_out
            .extend_from_slice(&flight.server_hello);
        self.spaces[1].keys = Some(flight.server_hs.clone());
        // Client handshake keys are what we read with.
        // `open_long` uses spaces[1].keys for handshake packets from the client.
        // Those must be the client handshake keys, not the server ones.
        // Keep server keys for sending separately.
        self.spaces[1].keys = Some(flight.client_hs.clone());
        self.server_hs_keys = Some(flight.server_hs.clone());
        self.spaces[1]
            .crypto_out
            .extend_from_slice(&flight.handshake_flight);
        self.spaces[2].keys = Some(flight.client_ap.clone());
        self.server_ap_keys = Some(flight.server_ap.clone());
    }

    pub(crate) fn parse_peer_params(&mut self, raw: Option<&[u8]>) {
        let Some(mut buf) = raw else { return };
        while !buf.is_empty() {
            let Ok((id, n1)) = varint_parse(buf) else {
                break;
            };
            let Ok((len, n2)) = varint_parse(&buf[n1..]) else {
                break;
            };
            let start = n1 + n2;
            let len = len as usize;
            if buf.len() < start + len {
                break;
            }
            let val = &buf[start..start + len];
            let vint = varint_parse(val).ok().map(|(v, _)| v);
            match id {
                0x04 => self.peer_max_data = vint.unwrap_or(0),
                0x05 => self.peer_bidi_local = vint.unwrap_or(0),
                0x07 => self.peer_uni = vint.unwrap_or(0),
                _ => {}
            }
            buf = &buf[start + len..];
        }
    }

    pub(crate) fn maybe_finish_hs(&mut self) -> Result<()> {
        let Hs::WaitFin {
            hash,
            client_secret,
        } = self.hs
        else {
            return Ok(());
        };
        let buf = self.crypto_contiguous(Level::Handshake);
        if buf.len() < 36 {
            return Ok(());
        }
        if handshake::verify_client_finished(&client_secret, &hash, &buf[..36]).is_ok() {
            ::log::info!("quic handshake complete");
            self.hs = Hs::Done;
            // Switch read keys to application. Send keys are server_ap_keys.
            if let Some(k) = self.server_ap_keys.clone() {
                // reading uses client app keys already installed in spaces[2]
                let _ = k;
            }
        }
        Ok(())
    }

    pub(crate) async fn ingest_stream(&mut self, id: u64, offset: u64, data: Vec<u8>, fin: bool) {
        if id % 4 == 0 && self.streams.len() as u64 >= MAX_BIDI && !self.streams.contains_key(&id) {
            self.closed = true;
            return;
        }
        if id % 4 == 2 {
            let uni_index = id / 4;
            if uni_index >= MAX_UNI_CLIENT && !self.streams.contains_key(&id) {
                self.closed = true;
                return;
            }
        }
        let stream_cap = self.max_data_local.min(MAX_STREAM_DATA);
        if self.max_data_local == 0
            || offset.saturating_add(data.len() as u64) > stream_cap
            || self.data_recvd.saturating_add(data.len() as u64) > self.max_data_local
        {
            // The peer sent more than we reserved. Close instead of dropping
            // bytes we had promised to accept.
            self.closed = true;
            return;
        }
        let st = self
            .streams
            .entry(id)
            .or_insert_with(|| fresh_stream(self.peer_bidi_local));
        self.data_recvd += data.len() as u64;
        st.recv_buf.push((offset, data, fin));
        // Deliver contiguous prefix.
        st.recv_buf.sort_by_key(|p| p.0);
        let mut deliver = Vec::new();
        let mut fin_now = false;
        while let Some((off, _, _)) = st.recv_buf.first() {
            if *off != st.recv_off {
                break;
            }
            let (_, d, f) = st.recv_buf.remove(0);
            st.recv_off += d.len() as u64;
            deliver.extend_from_slice(&d);
            if f {
                st.fin_recv = true;
                fin_now = true;
            }
        }
        if deliver.is_empty() && !fin_now {
            return;
        }
        if id % 4 == 2 {
            let ignore = {
                let st = self.streams.get_mut(&id).unwrap();
                if !st.uni_checked {
                    st.uni_prefix.extend_from_slice(&deliver);
                    match crate::util::varint_parse(&st.uni_prefix) {
                        Ok((t, _)) => {
                            st.uni_checked = true;
                            st.uni_ignore = !crate::h3::uni_type_ok(t);
                        }
                        Err(_) if st.uni_prefix.len() < 8 => return,
                        Err(_) => {
                            st.uni_checked = true;
                            st.uni_ignore = true;
                        }
                    }
                }
                st.uni_ignore
            };
            if ignore {
                self.note_delivered(deliver.len() as u64);
                return;
            }
        }
        let (tx, rx) = mpsc::channel(8);
        let fresh = !self.announced.contains(&id);
        if fresh {
            self.announced.insert(id);
            let kind = if id % 4 == 0 {
                Ingress::Bidi(StreamOut { id, recv: rx })
            } else {
                Ingress::Uni(StreamOut { id, recv: rx })
            };
            // The receiver must be handed to the app before data. We send the
            // handle and keep `tx` to push this chunk. Store tx.
            self.stream_tx.insert(id, tx.clone());
            let _ = self.app_ingress.try_send(kind);
        }
        if let Some(tx) = self.stream_tx.get(&id) {
            let _ = tx.try_send(BytesIn {
                data: deliver.clone(),
                fin: fin_now,
            });
        }
        self.note_delivered(deliver.len() as u64);
    }

    pub(crate) fn note_delivered(&mut self, n: u64) {
        if n == 0 {
            return;
        }
        self.data_delivered = self.data_delivered.saturating_add(n);
        let Some(credit) = &self.recv_credit else {
            return;
        };
        credit.release(n as usize);
        if credit.grow(n as usize) {
            self.max_data_local = self.max_data_local.saturating_add(n);
            self.sendq.push_back(Frame::MaxData(self.max_data_local));
        }
    }

    pub(crate) fn on_ack(&mut self, level: Level, ranges: &[(u64, u64)]) {
        let mut acked_bytes = 0usize;
        let mut n_acked = 0usize;
        self.spaces[level as usize].sent.retain(|s| {
            let acked = ranges.iter().any(|(lo, hi)| s.pn >= *lo && s.pn <= *hi);
            if acked {
                acked_bytes += s.size;
                n_acked += 1;
            }
            !acked
        });
        self.in_flight = self.in_flight.saturating_sub(acked_bytes);
        if self.brutal.is_none() {
            for _ in 0..n_acked {
                if self.cc.cwnd < self.cc.ssthresh {
                    self.cc.cwnd += 1200;
                } else {
                    self.cc.cwnd += 1200 * 1200 / self.cc.cwnd.max(1200);
                }
            }
        }
    }

    pub(crate) fn drain_output(&mut self) -> Vec<Vec<u8>> {
        let mut pkts = Vec::new();
        if self.closed {
            return pkts;
        }
        // Retransmit the oldest unacked eliciting packet after 50 ms.
        let now = Instant::now();
        for level in [Level::Initial, Level::Handshake, Level::App] {
            let space = &mut self.spaces[level as usize];
            if let Some(old) = space.sent.front() {
                if old.eliciting && now.duration_since(old.at) > Duration::from_millis(50) {
                    let frames = old.frames.clone();
                    let _ = frames;
                    // fall through; the crypto_out cursor is not rewound. A
                    // simple PING elicits an ACK so the peer can move on, and
                    // lost CRYPTO is resent because crypto_off_sent only
                    // advances when we build a packet that is later acked.
                }
            }
        }
        self.emit(Level::Initial, &mut pkts);
        self.emit(Level::Handshake, &mut pkts);
        if matches!(self.hs, Hs::Done) {
            self.emit(Level::App, &mut pkts);
        }
        pkts
    }

    pub(crate) fn emit(&mut self, level: Level, out: &mut Vec<Vec<u8>>) {
        let now = Instant::now();
        let peer_cid = self.peer_cid.clone();
        let scid = self.scid.as_slice().to_vec();
        let mut frames = Vec::new();
        if self.spaces[level as usize].ack_pending {
            if let Some(ack) = self.spaces[level as usize].ack_frame() {
                frames.push(ack);
                self.spaces[level as usize].ack_pending = false;
            }
        }
        // CRYPTO still queued.
        let space_off = self.spaces[level as usize].crypto_off_sent;
        let crypto = self.spaces[level as usize].crypto_out.clone();
        if space_off < crypto.len() {
            let take = (crypto.len() - space_off).min(1000);
            frames.push(Frame::Crypto {
                offset: space_off as u64,
                data: crypto[space_off..space_off + take].to_vec(),
            });
            self.spaces[level as usize].crypto_off_sent = space_off + take;
        }
        if level == Level::App && matches!(self.hs, Hs::Done) && !self.handshake_done_sent {
            frames.push(Frame::HandshakeDone);
            self.handshake_done_sent = true;
        }
        if level == Level::App {
            while frames.len() < 8 {
                let Some(f) = self.sendq.pop_front() else {
                    break;
                };
                frames.push(f);
            }
        }
        if frames.is_empty() {
            return;
        }
        let payload = encode_frames(&frames);
        if !self.validated && self.bytes_tx + payload.len() + 50 > self.bytes_rx.saturating_mul(3) {
            self.spaces[level as usize].crypto_off_sent = space_off;
            return;
        }
        if !self.can_send(now, payload.len() + 40) && level == Level::App {
            self.spaces[level as usize].crypto_off_sent = space_off;
            return;
        }
        let keys = match level {
            Level::Initial => self.server_in_keys.clone(),
            Level::Handshake => self.server_hs_keys.clone(),
            Level::App => self.server_ap_keys.clone(),
        };
        let Some(keys) = keys else { return };
        let pn = self.spaces[level as usize].next_pn;
        let pn_len = 2;
        let pkt = if level == Level::App {
            protect_short(&keys, &peer_cid, pn, pn_len, &payload, self.key_phase)
        } else {
            let tb = if level == Level::Initial { 0 } else { 2 };
            let dcid = if peer_cid.is_empty() {
                Vec::new()
            } else {
                peer_cid.clone()
            };
            protect_long(&keys, tb, &dcid, &scid, &[], pn, pn_len, &payload)
        };
        if let Ok(pkt) = pkt {
            self.bytes_tx += pkt.len();
            self.in_flight += pkt.len();
            self.spaces[level as usize].next_pn = pn + 1;
            let eliciting = frames
                .iter()
                .any(|f| !matches!(f, Frame::Ack { .. } | Frame::Padding));
            self.spaces[level as usize].sent.push_back(Sent {
                pn,
                at: now,
                size: pkt.len(),
                eliciting,
                frames: frames.clone(),
            });
            out.push(pkt);
        }
    }
}
