//! A single QUIC connection: TLS handshake, streams, and flow control.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::{mpsc, RwLock};

use crate::bw::{Bandwidth, Pacer};
use crate::crypto::{self, TrafficKeys};
use crate::pool::{Pool, Reservation};
use crate::tls::clienthello::ClientHello;
use crate::tls::handshake::{self, ServerFlight, ServerIdentity};
use crate::util::varint_parse;
use crate::Result;

use super::cc::{Bbr, Brutal};
use super::crypto_keys::{initial_keys, server_params};
use super::frame::{encode_frames, parse_frames, Frame};
use super::packet::{
    open_datagram, peek_dcid, protect_long, protect_short, short_key_phase, Cid, Level, Opened,
};
use super::recovery::{
    detect_lost, is_persistent_congestion, loss_delay, pto_duration, RttEstimate, Sent, Space,
};
use super::{BytesIn, CertSnap, Ingress, StreamOut, MAX_BIDI, MAX_UNI_CLIENT};

pub(crate) struct StreamState {
    pub(crate) recv_off: u64,
    pub(crate) recv_buf: Vec<(u64, Vec<u8>, bool)>,
    pub(crate) send_off: u64,
    pub(crate) send_max: u64,
    pub(crate) fin_recv: bool,
    pub(crate) fin_sent: bool,
    /// Highest stream offset handed to the peer, for connection flow control.
    pub(crate) sent_hi: u64,
    /// Absolute receive offset the peer has been told it may send.
    pub(crate) recv_max: u64,
    pub(crate) uni_checked: bool,
    pub(crate) uni_ignore: bool,
    pub(crate) uni_prefix: Vec<u8>,
}

pub(crate) fn fresh_stream(send_max: u64, recv_max: u64) -> StreamState {
    StreamState {
        recv_off: 0,
        recv_buf: Vec::new(),
        send_off: 0,
        send_max,
        fin_recv: false,
        fin_sent: false,
        sent_hi: 0,
        recv_max,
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
    /// `initial_max_stream_data_bidi_remote`: how much we may send on a
    /// client-opened bidirectional stream (the Hysteria TCP stream).
    pub(crate) peer_bidi_remote: u64,
    pub(crate) peer_uni: u64,
    pub(crate) peer_data_sent: u64,
    pub(crate) streams: HashMap<u64, StreamState>,
    pub(crate) data_recvd: u64,
    pub(crate) data_sent: u64,
    pub(crate) closed: bool,
    pub(crate) handshake_done_sent: bool,
    pub(crate) brutal: Option<Brutal>,
    pub(crate) bw: Arc<Bandwidth>,
    /// Set while `sendq` holds application data, so an idle QUIC session
    /// does not keep a slice of the down cap.
    down_hold: Option<crate::bw::Demand>,
    /// Client-declared receive rate from Hysteria-CC-RX. Zero keeps BBR.
    pub(crate) declared: u64,
    pub(crate) egress_pacer: Pacer,
    pub(crate) window_cap: u64,
    pub(crate) stream_cap: u64,
    pub(crate) cc: Bbr,
    pub(crate) rtt: RttEstimate,
    pub(crate) pto_count: u32,
    /// The next application packet is a PTO probe and may exceed the window.
    pub(crate) pto_probe: bool,
    /// Armed when data is pacing-limited. `None` means nothing to wait for.
    pub(crate) pace_wait: Option<Duration>,
    pub(crate) stat_at: Instant,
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
        bw: Arc<Bandwidth>,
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
            peer_bidi_remote: 0,
            peer_uni: 0,
            peer_data_sent: 0,
            streams: HashMap::new(),
            data_recvd: 0,
            data_sent: 0,
            closed: false,
            handshake_done_sent: false,
            brutal: None,
            bw,
            down_hold: None,
            declared: 0,
            egress_pacer: Pacer::new(),
            window_cap: pool.window_cap(),
            stream_cap: pool.stream_cap(),
            cc: Bbr::new(Instant::now()),
            rtt: RttEstimate::new(),
            pto_count: 0,
            pto_probe: false,
            pace_wait: None,
            stat_at: Instant::now(),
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

    fn send_limit(&self, id: u64) -> u64 {
        // 0x06 is the peer's limit on streams it did not open, which is
        // every client-initiated bidirectional stream (id % 4 == 0).
        let advertised = match id % 4 {
            0 => self.peer_bidi_remote,
            1 => self.peer_bidi_local,
            _ => self.peer_uni,
        };
        if advertised == 0 {
            64 * 1024
        } else {
            advertised
        }
    }

    pub(crate) fn enqueue_stream(&mut self, id: u64, data: Vec<u8>, fin: bool) {
        let send_max = self.send_limit(id);
        let st = self
            .streams
            .entry(id)
            .or_insert_with(|| fresh_stream(send_max, self.stream_cap));
        if st.send_max < send_max {
            st.send_max = send_max;
        }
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
        self.declared = rate;
        if rate == 0 {
            self.brutal = None;
            return;
        }
        let share = self.egress_rate();
        if let Some(b) = &mut self.brutal {
            b.rate = share as f64;
        } else {
            self.brutal = Some(Brutal::new(share));
        }
    }

    /// min(fair share of the down cap, client-declared rate). Declared 0 is BBR.
    fn egress_rate(&self) -> u64 {
        let share = self.bw.down_share();
        if self.declared == 0 {
            share
        } else {
            share.min(self.declared)
        }
    }

    pub(crate) fn can_send(&mut self, now: Instant, nbytes: usize) -> bool {
        // The process bucket is the total. Refuse before the per-flow pacer
        // consumes budget for a packet the cap will not allow.
        if !self.bw.down.can_fit_at(nbytes, now) {
            return false;
        }
        let rate = self.egress_rate();
        if self.declared > 0 {
            if self.brutal.is_none() {
                self.brutal = Some(Brutal::new(rate));
            }
            if let Some(b) = &mut self.brutal {
                b.rate = rate as f64;
                // Cap in-flight so a high declared rate cannot dump a megabyte
                // into a socket buffer before the first ACK.
                let cap = if self.rtt.has_sample {
                    let bdp = (b.rate * self.rtt.smoothed.as_secs_f64() * 2.0) as usize;
                    bdp.clamp(64 * super::cc::MSS, 2 * 1024 * 1024)
                } else {
                    64 * super::cc::MSS
                };
                if self.in_flight.saturating_add(nbytes) > cap && !self.pto_probe {
                    return false;
                }
                b.allow(now, nbytes)
            } else {
                false
            }
        } else {
            self.brutal = None;
            if self.in_flight + nbytes > self.cc.cwnd {
                return false;
            }
            // Budget is consulted, not consumed. `on_sent` runs after the
            // packet is actually sealed, matching quic-go's SentPacket.
            self.egress_pacer.can_send(rate, nbytes, now)
        }
    }

    fn arm_pacer(&mut self, now: Instant, nbytes: usize) {
        let rate = self.egress_rate();
        if !self.egress_pacer.can_send(rate, nbytes, now) {
            self.pace_wait = self
                .egress_pacer
                .time_until_send(rate, nbytes, now)
                .map(|wait| wait.min(Duration::from_millis(5)));
        } else {
            // Share or the process bucket will allow the packet shortly.
            // A long sleep here was computed from a denominator that may
            // already be stale.
            self.pace_wait = Some(Duration::from_millis(2));
        }
    }

    fn sync_down_demand(&mut self) {
        let want = self
            .sendq
            .iter()
            .any(|f| matches!(f, Frame::Stream { .. } | Frame::Datagram(_)));
        if want {
            if self.down_hold.is_none() {
                self.down_hold = Some(self.bw.want_down());
            }
        } else {
            self.down_hold = None;
        }
    }
}

impl Conn {
    pub(crate) async fn input(
        &mut self,
        dgram: &[u8],
        certs: &RwLock<Option<CertSnap>>,
    ) -> Result<()> {
        // Ingress is limited by the receive window and by the Hysteria-CC-RX
        // value told to the client. Pacing here would delay ACKs.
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
        let params = server_params(
            &self.odcid,
            self.scid.as_slice(),
            self.max_data_local,
            self.stream_cap,
        );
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
        ::log::debug!(
            "peer windows data {} bidi_remote {} bidi_local {} uni {}",
            self.peer_max_data,
            self.peer_bidi_remote,
            self.peer_bidi_local,
            self.peer_uni
        );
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
                0x06 => self.peer_bidi_remote = vint.unwrap_or(0),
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
        let stream_limit = self
            .streams
            .get(&id)
            .map(|s| s.recv_max)
            .unwrap_or(self.stream_cap);
        if self.max_data_local == 0
            || offset.saturating_add(data.len() as u64) > stream_limit
            || self.data_recvd.saturating_add(data.len() as u64) > self.max_data_local
        {
            // The peer sent more than we reserved. Close instead of dropping
            // bytes we had promised to accept.
            self.closed = true;
            return;
        }
        let send_max = self.send_limit(id);
        let stream_cap = self.stream_cap;
        let st = self
            .streams
            .entry(id)
            .or_insert_with(|| fresh_stream(send_max, stream_cap));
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
                self.slide_stream(id);
                return;
            }
        }
        let (tx, rx) = mpsc::channel(64);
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
            if self.app_ingress.capacity() == 0 {
                ::log::info!("ingress backpressure stream {id}");
            }
            if self.app_ingress.send(kind).await.is_err() {
                self.closed = true;
                return;
            }
        }
        if let Some(tx) = self.stream_tx.get(&id) {
            // Await so a full stream channel backpressures instead of
            // dropping bytes the peer will not retransmit as new data.
            if tx.capacity() == 0 {
                ::log::info!("stream backpressure id {id} bytes {}", deliver.len());
            }
            if tx
                .send(BytesIn {
                    data: deliver.clone(),
                    fin: fin_now,
                })
                .await
                .is_err()
            {
                return;
            }
        }
        self.note_delivered(deliver.len() as u64);
        self.slide_stream(id);
    }

    fn slide_stream(&mut self, id: u64) {
        let Some(st) = self.streams.get_mut(&id) else {
            return;
        };
        let want = st.recv_off.saturating_add(self.stream_cap);
        if want > st.recv_max {
            st.recv_max = want;
            self.sendq.push_back(Frame::MaxStreamData { id, max: want });
        }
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
        // Slide the window, but never reserve more than the derived max.
        let room = (self.window_cap as usize).saturating_sub(credit.bytes());
        let add = (n as usize).min(room);
        if add > 0 && credit.grow(add) {
            self.max_data_local = self.max_data_local.saturating_add(add as u64);
            self.sendq.push_back(Frame::MaxData(self.max_data_local));
        }
    }

    pub(crate) fn on_ack(&mut self, level: Level, ranges: &[(u64, u64)]) {
        let now = Instant::now();
        let mut acked_bytes = 0usize;
        let mut newest: Option<Sent> = None;
        let mut largest = 0u64;
        self.spaces[level as usize].sent.retain(|s| {
            let acked = ranges.iter().any(|(lo, hi)| s.pn >= *lo && s.pn <= *hi);
            if acked {
                // Pure ACKs are not in flight. Subtracting them would drive the
                // counter down for bytes that were never added.
                if s.eliciting {
                    acked_bytes += s.size;
                }
                if newest.as_ref().map(|n| s.pn > n.pn).unwrap_or(true) {
                    newest = Some(s.clone());
                }
                if s.pn > largest {
                    largest = s.pn;
                }
            }
            !acked
        });
        self.in_flight = self.in_flight.saturating_sub(acked_bytes);
        let space = &mut self.spaces[level as usize];
        if acked_bytes > 0 && (largest > space.largest_acked || !space.has_ack) {
            space.largest_acked = largest;
            space.has_ack = true;
        }
        if let Some(s) = newest {
            let latest = now.saturating_duration_since(s.at);
            // A multi-second sample is a stalled ack, not a path RTT. Keeping
            // it would push the PTO out so far that lost data is never resent.
            if !latest.is_zero() && latest < Duration::from_secs(2) {
                self.rtt.update(latest);
            }
        }
        self.pto_count = 0;
        if acked_bytes > 0 && self.brutal.is_none() {
            self.cc.on_ack(acked_bytes, now, self.rtt.latest);
        }
        self.declare_lost(level, now);
    }

    fn declare_lost(&mut self, level: Level, now: Instant) {
        let delay = loss_delay(&self.rtt);
        let baseline = pto_duration(&self.rtt, 0, Duration::ZERO);
        let lost = {
            let space = &mut self.spaces[level as usize];
            if !space.has_ack {
                return;
            }
            detect_lost(&mut space.sent, space.largest_acked, now, delay)
        };
        let persistent = is_persistent_congestion(&lost, baseline);
        for pkt in lost {
            if pkt.eliciting {
                self.in_flight = self.in_flight.saturating_sub(pkt.size);
            }
            self.requeue(level, pkt.frames);
        }
        if persistent && self.brutal.is_none() {
            self.cc.on_persistent_congestion();
        }
    }

    fn requeue(&mut self, level: Level, frames: Vec<Frame>) {
        for f in frames.into_iter().rev() {
            match f {
                Frame::Ack { .. } | Frame::Padding => {}
                Frame::HandshakeDone => self.handshake_done_sent = false,
                // CRYPTO lives in the per-level buffer. Replaying it on the
                // application send queue delivers EncryptedExtensions again
                // after the handshake, which the client rejects.
                Frame::Crypto { offset, .. } => {
                    let space = &mut self.spaces[level as usize];
                    if (offset as usize) < space.crypto_off_sent {
                        space.crypto_off_sent = offset as usize;
                    }
                }
                other => self.sendq.push_front(other),
            }
        }
    }

    /// Tail-loss probe. RFC 9002 §6.2. Every ack-eliciting packet older than
    /// the backed-off PTO is sent again, not only the single oldest one, so a
    /// lost prefix cannot pin the rest of the queue.
    fn maybe_pto(&mut self, now: Instant) {
        let max_ack = if matches!(self.hs, Hs::Done) {
            Duration::from_millis(25)
        } else {
            Duration::ZERO
        };
        let timeout =
            pto_duration(&self.rtt, self.pto_count, max_ack).min(Duration::from_millis(500));
        let mut fired = false;
        for level in [Level::Initial, Level::Handshake, Level::App] {
            let due: Vec<Sent> = {
                let space = &mut self.spaces[level as usize];
                let mut keep = VecDeque::new();
                let mut due = Vec::new();
                while let Some(pkt) = space.sent.pop_front() {
                    if pkt.eliciting
                        && now.saturating_duration_since(pkt.at) >= timeout
                        && due.len() < 8
                    {
                        due.push(pkt);
                    } else {
                        keep.push_back(pkt);
                    }
                }
                space.sent = keep;
                due
            };
            for pkt in due {
                self.in_flight = self.in_flight.saturating_sub(pkt.size);
                self.requeue(level, pkt.frames);
                fired = true;
            }
        }
        if fired {
            self.sendq.push_front(Frame::Ping);
            self.pto_count = self.pto_count.saturating_add(1);
            self.pto_probe = true;
        }
    }

    pub(crate) fn drain_output(&mut self) -> Vec<Vec<u8>> {
        let mut pkts = Vec::new();
        if self.closed {
            return pkts;
        }
        let now = Instant::now();
        self.sync_down_demand();
        if std::env::var_os("NEXUS_POOL_LOG").is_some()
            && now.saturating_duration_since(self.stat_at) >= Duration::from_secs(2)
            && !self.sendq.is_empty()
        {
            self.stat_at = now;
            ::log::info!(
                "sendq {} in_flight {} cwnd {} peer_sent {} pto {}",
                self.sendq.len(),
                self.in_flight,
                self.cc.cwnd,
                self.peer_data_sent,
                self.pto_count
            );
        }
        self.pace_wait = None;
        self.maybe_pto(now);
        self.emit(Level::Initial, &mut pkts);
        self.emit(Level::Handshake, &mut pkts);
        if matches!(self.hs, Hs::Done) {
            // One packet per tick caps throughput at a few hundred KB/s.
            // Keep emitting while the pacer and the window allow it.
            for _ in 0..64 {
                let before = pkts.len();
                self.emit(Level::App, &mut pkts);
                if pkts.len() == before {
                    break;
                }
            }
        }
        self.sync_down_demand();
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
        let mut handshake_done_in_pkt = false;
        if level == Level::App && matches!(self.hs, Hs::Done) && !self.handshake_done_sent {
            frames.push(Frame::HandshakeDone);
            handshake_done_in_pkt = true;
        }
        if level == Level::App {
            // Stay under the 1350-byte max_udp_payload we advertise. A single
            // 8 KiB datagram is dropped by the peer and the stream gaps.
            let mut deferred = Vec::new();
            let mut looked = 0;
            let mut budget = 1100usize;
            while looked < 32 && budget > 32 {
                let Some(f) = self.sendq.pop_front() else {
                    break;
                };
                looked += 1;
                if !self.frame_within_window(&f) {
                    deferred.push(f);
                    continue;
                }
                let need = match &f {
                    Frame::Stream { data, .. } => data.len() + 16,
                    Frame::Datagram(d) => d.len() + 8,
                    _ => 8,
                };
                if need > budget && !frames.is_empty() {
                    deferred.push(f);
                    break;
                }
                budget = budget.saturating_sub(need);
                frames.push(f);
            }
            for f in deferred.into_iter().rev() {
                self.sendq.push_front(f);
            }
        }
        if frames.is_empty() {
            return;
        }
        let mut payload = encode_frames(&frames);
        // Header protection samples 16 bytes starting 4 bytes into the
        // packet. A lone PING is 1 byte and the seal fails, which puts the
        // frame back forever and stops everything queued behind it.
        while payload.len() < 4 {
            payload.push(0x00);
        }
        let probe = level == Level::App && self.pto_probe;
        let had_ack = frames.iter().any(|f| matches!(f, Frame::Ack { .. }));
        let anti_amp =
            !self.validated && self.bytes_tx + payload.len() + 50 > self.bytes_rx.saturating_mul(3);
        let data_limited = level == Level::App && !probe && !self.can_send(now, payload.len() + 40);
        if data_limited {
            // quic-go SendPacingLimited / SendAck: one ACK-only packet still
            // goes out, and the pacer deadline is armed for the data.
            self.arm_pacer(now, payload.len() + 40);
        }
        if anti_amp || data_limited {
            self.spaces[level as usize].crypto_off_sent = space_off;
            if handshake_done_in_pkt {
                self.handshake_done_sent = false;
            }
            let mut ack_only = Vec::new();
            let mut rest = Vec::new();
            for f in frames {
                match f {
                    Frame::Ack { .. } => ack_only.push(f),
                    // Regenerated from crypto_out / the handshake-done flag.
                    Frame::Crypto { .. } | Frame::HandshakeDone => {}
                    other => rest.push(other),
                }
            }
            for f in rest.into_iter().rev() {
                self.sendq.push_front(f);
            }
            if anti_amp || ack_only.is_empty() {
                if had_ack {
                    self.spaces[level as usize].ack_pending = true;
                }
                return;
            }
            frames = ack_only;
            payload = encode_frames(&frames);
            while payload.len() < 4 {
                payload.push(0x00);
            }
            handshake_done_in_pkt = false;
        }
        if handshake_done_in_pkt {
            self.handshake_done_sent = true;
        }
        if probe {
            self.pto_probe = false;
        }
        let keys = match level {
            Level::Initial => self.server_in_keys.clone(),
            Level::Handshake => self.server_hs_keys.clone(),
            Level::App => self.server_ap_keys.clone(),
        };
        let eliciting = frames
            .iter()
            .any(|f| !matches!(f, Frame::Ack { .. } | Frame::Padding));
        let Some(keys) = keys else {
            self.spaces[level as usize].crypto_off_sent = space_off;
            if had_ack {
                self.spaces[level as usize].ack_pending = true;
            }
            self.restore_unsent(frames);
            return;
        };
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
            // RFC 9002: only ack-eliciting packets are bytes in flight.
            // Counting pure ACKs fills cwnd with packets the peer will
            // never acknowledge, and PTO will not clear them.
            if eliciting {
                self.in_flight += pkt.len();
                if level == Level::App && !probe {
                    let rate = self.egress_rate();
                    self.egress_pacer.on_sent(rate, pkt.len(), now);
                    let _ = self.bw.down.try_take_at(pkt.len(), now);
                }
            }
            self.spaces[level as usize].next_pn = pn + 1;
            self.note_stream_progress(&frames);
            self.spaces[level as usize].sent.push_back(Sent {
                pn,
                at: now,
                size: pkt.len(),
                eliciting,
                frames: frames.clone(),
            });
            out.push(pkt);
        } else {
            self.spaces[level as usize].crypto_off_sent = space_off;
            if had_ack {
                self.spaces[level as usize].ack_pending = true;
            }
            self.restore_unsent(frames);
        }
    }

    fn restore_unsent(&mut self, frames: Vec<Frame>) {
        for f in frames.into_iter().rev() {
            match f {
                Frame::Ack { .. } | Frame::Padding | Frame::Crypto { .. } => {}
                Frame::HandshakeDone => self.handshake_done_sent = false,
                other => self.sendq.push_front(other),
            }
        }
    }

    fn frame_within_window(&self, f: &Frame) -> bool {
        let Frame::Stream {
            id, offset, data, ..
        } = f
        else {
            return true;
        };
        let limit = self.streams.get(id).map(|s| s.send_max).unwrap_or(u64::MAX);
        if offset.saturating_add(data.len() as u64) > limit {
            return false;
        }
        if self.peer_max_data == 0 {
            return true;
        }
        let new_end = offset.saturating_add(data.len() as u64);
        let already = self.streams.get(id).map(|s| s.sent_hi).unwrap_or(0);
        let fresh = new_end.saturating_sub(already.max(*offset));
        self.peer_data_sent.saturating_add(fresh) <= self.peer_max_data
    }

    fn note_stream_progress(&mut self, frames: &[Frame]) {
        for f in frames {
            let Frame::Stream {
                id, offset, data, ..
            } = f
            else {
                continue;
            };
            let new_end = offset.saturating_add(data.len() as u64);
            if let Some(st) = self.streams.get_mut(id) {
                if new_end > st.sent_hi {
                    let fresh = new_end - st.sent_hi;
                    st.sent_hi = new_end;
                    self.peer_data_sent = self.peer_data_sent.saturating_add(fresh);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::sync::mpsc;

    use super::super::frame::Frame;
    use super::super::packet::Cid;
    use super::{Conn, Hs};
    use crate::bw::Bandwidth;
    use crate::crypto::TrafficKeys;
    use crate::pool::Pool;
    use std::time::{Duration, Instant};

    fn app_conn() -> Conn {
        let (ingress, _rx) = mpsc::channel(4);
        let pool = Pool::new(1024 * 1024);
        let bw = Bandwidth::new(1_000_000, 1_000_000);
        let mut conn = Conn::new(
            "127.0.0.1:1".parse().unwrap(),
            Cid::new(&[9, 9, 9, 9, 9, 9, 9, 9]).unwrap(),
            Vec::new(),
            ingress,
            pool,
            bw,
        );
        let keys = TrafficKeys::from_secret([7u8; 32], true).unwrap();
        conn.hs = Hs::Done;
        conn.validated = true;
        conn.peer_cid = vec![1, 2, 3, 4, 5, 6, 7, 8];
        conn.peer_max_data = 1_000_000;
        conn.peer_bidi_remote = 1_000_000;
        conn.server_ap_keys = Some(keys.clone());
        conn.spaces[2].keys = Some(keys);
        conn
    }

    #[test]
    fn ack_only_packets_do_not_fill_the_window() {
        let mut conn = app_conn();
        for i in 0..200 {
            conn.spaces[2].note_recv(i);
            let _ = conn.drain_output();
        }
        assert!(
            conn.in_flight < conn.cc.cwnd / 2,
            "pure ACKs filled the window: in_flight {} cwnd {}",
            conn.in_flight,
            conn.cc.cwnd
        );
        conn.enqueue_stream(0, b"response".to_vec(), false);
        let pkts = conn.drain_output();
        assert!(
            !pkts.is_empty(),
            "stream frame stayed queued, in_flight {} cwnd {}",
            conn.in_flight,
            conn.cc.cwnd
        );
        assert!(conn.in_flight > 0);
        assert!(conn.in_flight <= conn.cc.cwnd);
    }

    #[test]
    fn a_lone_ping_is_sent_instead_of_stuck_on_the_queue() {
        let mut conn = app_conn();
        conn.sendq.push_back(Frame::Ping);
        let pkts = conn.drain_output();
        assert!(!pkts.is_empty());
        assert!(conn.sendq.is_empty());
    }

    #[test]
    fn acks_go_out_when_the_congestion_window_is_full() {
        let mut conn = app_conn();
        conn.cc.cwnd = 100;
        conn.in_flight = 10_000;
        conn.enqueue_stream(0, b"response-body-that-must-wait".to_vec(), false);
        conn.spaces[2].note_recv(1);
        let before = conn.in_flight;
        let pkts = conn.drain_output();
        assert!(
            !pkts.is_empty(),
            "congestion-limited connection sent no ACK"
        );
        assert!(
            conn.sendq.iter().any(|f| matches!(f, Frame::Stream { .. })),
            "data frame was dropped instead of held"
        );
        assert_eq!(conn.in_flight, before);
    }

    #[test]
    fn pacer_deadline_rearms_after_the_bucket_is_empty() {
        use crate::bw::Pacer;
        let mut p = Pacer::new();
        let t0 = Instant::now();
        let burst = p.budget(1_000, t0) as usize;
        assert!(p.allow(1_000, burst, t0));
        assert!(!p.allow(1_000, 1_000, t0));
        let wait = p.time_until_send(1_000, 1_000, t0).expect("deadline");
        assert!(wait > Duration::from_millis(10));
        assert!(
            !p.allow(1_000, 1_000, t0),
            "a refused send must not consume the clock"
        );
        assert!(p.allow(1_000, 1_000, t0 + wait));
    }
}
