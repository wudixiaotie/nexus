//! A single QUIC connection: TLS handshake, streams, and flow control.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::mpsc::error::TrySendError;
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
use super::{Backlog, BytesIn, CertSnap, Ingress, StreamOut, MAX_BIDI, MAX_UNI_CLIENT};

/// RFC 9000 20.1 transport error codes sent in CONNECTION_CLOSE.
pub(crate) mod code {
    pub(crate) const NO_ERROR: u64 = 0x00;
    pub(crate) const INTERNAL: u64 = 0x01;
    pub(crate) const REFUSED: u64 = 0x02;
    pub(crate) const FLOW_CONTROL: u64 = 0x03;
    pub(crate) const STREAM_LIMIT: u64 = 0x04;
    pub(crate) const STREAM_STATE: u64 = 0x05;
    pub(crate) const FINAL_SIZE: u64 = 0x06;
    pub(crate) const FRAME_ENCODING: u64 = 0x07;
    pub(crate) const PROTOCOL: u64 = 0x0a;
    pub(crate) const CRYPTO_BUFFER: u64 = 0x0d;
    /// CRYPTO_ERROR carrying TLS alert 40 (handshake_failure).
    pub(crate) const HANDSHAKE_FAILURE: u64 = 0x128;
    /// CRYPTO_ERROR carrying TLS alert 51 (decrypt_error).
    pub(crate) const DECRYPT_ERROR: u64 = 0x133;
}

/// Out-of-order CRYPTO bytes buffered past the contiguous prefix. quic-go
/// allows 16 KiB per level (protocol.MaxCryptoStreamOffset) before it closes
/// with CRYPTO_BUFFER_EXCEEDED.
const CRYPTO_REORDER_MAX: u64 = 16 * 1024;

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
    /// Highest received offset. Flow control charges new bytes past it
    /// only, so a retransmitted range is never counted twice (RFC 9000 4.1).
    pub(crate) recv_hi: u64,
    /// The peer sent STOP_SENDING; further writes are discarded.
    pub(crate) stopped: bool,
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
        recv_hi: 0,
        stopped: false,
        recv_max,
        uni_checked: false,
        uni_ignore: false,
        uni_prefix: Vec::new(),
    }
}

/// Drop the prefix of `data` that we have already delivered.
fn trim_recv(st: &StreamState, offset: u64, data: Vec<u8>) -> (u64, Vec<u8>) {
    if offset >= st.recv_off {
        return (offset, data);
    }
    let skip = (st.recv_off - offset) as usize;
    if skip >= data.len() {
        return (st.recv_off, Vec::new());
    }
    (st.recv_off, data[skip..].to_vec())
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
    /// Done: the run loop exits. Set on draining (peer closed), idle
    /// timeout, or when the closing period after our own close ends.
    pub(crate) closed: bool,
    /// Our CONNECTION_CLOSE error code once we decided to close.
    pub(crate) close_code: Option<u64>,
    /// Sealed CONNECTION_CLOSE packets, resent while closing (RFC 9000 10.2.1).
    close_pkts: Vec<Vec<u8>>,
    close_until: Option<Instant>,
    close_resend: bool,
    close_seen: u32,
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
    pub(crate) backlogs: HashMap<u64, Arc<Backlog>>,
    /// Next client bidi stream index never seen. Lower indexes that are not
    /// in `streams` were finished and reaped.
    pub(crate) bidi_next: u64,
    /// Cumulative bidi streams the client may open (MAX_STREAMS).
    pub(crate) bidi_limit: u64,
    pub(crate) bidi_reaped: u64,
    /// Absolute receive offset advertised to the peer. Backed by `recv_credit`.
    pub(crate) max_data_local: u64,
    pub(crate) data_delivered: u64,
    pub(crate) recv_credit: Option<Reservation>,
    pool: Arc<Pool>,
    /// Held while the handshake is in progress (endpoint half-open limits).
    pub(crate) half_open: Option<super::retry::HalfOpenSlot>,
    /// After a Retry: (original DCID, Retry source CID) for the transport
    /// parameters (RFC 9000 7.3).
    pub(crate) retry: Option<(Vec<u8>, Vec<u8>)>,
    win_sample_at: Instant,
    win_sample_bytes: u64,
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
        // The window is advertised in the handshake but reserved only when
        // the handshake completes: no 1-RTT data is accepted before that,
        // so a half-open connection holds no pool memory.
        let max_data_local = pool.quic_recv_window();
        let recv_credit = None;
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
            close_code: None,
            close_pkts: Vec::new(),
            close_until: None,
            close_resend: false,
            close_seen: 0,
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
            backlogs: HashMap::new(),
            bidi_next: 0,
            bidi_limit: MAX_BIDI,
            bidi_reaped: 0,
            max_data_local,
            data_delivered: 0,
            recv_credit,
            pool: Arc::clone(&pool),
            half_open: None,
            retry: None,
            win_sample_at: Instant::now(),
            win_sample_bytes: 0,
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
        let gone = id % 4 == 0 && id / 4 < self.bidi_next && !self.streams.contains_key(&id);
        if gone || self.streams.get(&id).map(|s| s.stopped).unwrap_or(false) {
            if let Some(b) = self.backlogs.get(&id) {
                b.sent(data.len());
            }
            return;
        }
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
    /// The result is at least two packets per second, so a zero share or a
    /// zero CC-RX cannot make `time_until_send` infinite.
    fn egress_rate(&self) -> u64 {
        let share = self.bw.down_share().max(2 * super::cc::MSS as u64);
        if self.declared == 0 {
            share
        } else {
            share.min(self.declared.max(1))
        }
    }

    pub(crate) fn can_send(&mut self, now: Instant, nbytes: usize) -> bool {
        // quic-go: an empty pipe may always send. The pacer's burst is
        // replenished by that first packet's `on_sent`; refusing here is how
        // a TCPResponse sits queued forever after an app-limited handshake.
        if self.in_flight == 0 {
            return true;
        }
        // The process bucket is the total. Refuse before the per-flow pacer
        // consumes budget for a packet the cap will not allow.
        if !self.bw.down.can_fit_at(nbytes, now) {
            return false;
        }
        let rate = self.egress_rate();
        let cwnd = self.cc.cwnd.max(2 * super::cc::MSS);
        if self.declared > 0 {
            if self.brutal.is_none() {
                self.brutal = Some(Brutal::new(rate));
            }
            if let Some(b) = &mut self.brutal {
                b.rate = rate as f64;
                // Cap in-flight so a high declared rate cannot dump a megabyte
                // into a socket buffer before the first ACK. A zero RTT does
                // not shrink this below 64 packets.
                let cap = super::cc::brutal_window(b.rate, self.rtt.smoothed, self.rtt.has_sample);
                if self.in_flight.saturating_add(nbytes) > cap && !self.pto_probe {
                    return false;
                }
                b.allow(now, nbytes)
            } else {
                false
            }
        } else {
            self.brutal = None;
            if self.in_flight + nbytes > cwnd {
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
        if self.close_code.is_some() {
            // Closing state: answer with the CONNECTION_CLOSE again, backing
            // off to every 2^n-th packet like quic-go's closedLocalConn.
            self.close_seen = self.close_seen.saturating_add(1);
            if self.close_seen.is_power_of_two() {
                self.close_resend = true;
            }
            return Ok(());
        }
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
            if self.close_code.is_some() || self.closed {
                break;
            }
            // RFC 9001 5.7: the server must not process 1-RTT packets before
            // the handshake completes. A Finished in the same datagram was
            // handled first, so only a 1-RTT packet that overtook it is
            // dropped (unacknowledged, the client sends it again).
            if pkt.level == Level::App && !matches!(self.hs, Hs::Done) {
                continue;
            }
            let frames = match parse_frames(&pkt.payload) {
                Ok(f) => f,
                Err(e) => {
                    ::log::debug!("quic frame: {e}");
                    self.fail(code::FRAME_ENCODING);
                    break;
                }
            };
            let space = &mut self.spaces[pkt.level as usize];
            space.note_recv(pkt.pn);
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
            if self.close_code.is_some() || self.closed {
                return Ok(());
            }
            // RFC 9000 12.4: Initial and Handshake packets carry only
            // PADDING, PING, ACK, CRYPTO and CONNECTION_CLOSE.
            if level != Level::App && !f.allowed_in_long() {
                self.fail(code::PROTOCOL);
                return Ok(());
            }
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
                    self.ingest_stream(id, offset, data, fin);
                }
                Frame::Datagram(d) => {
                    let _ = self.app_ingress.try_send(Ingress::Datagram(d));
                }
                Frame::Ack { ranges } => self.on_ack(level, &ranges),
                Frame::MaxData(v) => self.peer_max_data = self.peer_max_data.max(v),
                Frame::MaxStreamData { id, max } => {
                    if id % 4 == 2 || (id % 4 == 1 && !self.streams.contains_key(&id)) {
                        // Receive-only, or a server stream never opened.
                        self.fail(code::STREAM_STATE);
                    } else if let Some(s) = self.streams.get_mut(&id) {
                        s.send_max = s.send_max.max(max);
                    }
                }
                Frame::ResetStream { id, final_size } => self.on_reset_stream(id, final_size),
                Frame::StopSending { id } => self.on_stop_sending(id),
                // Draining: the peer is gone, send nothing more.
                Frame::Close { code, app } => {
                    ::log::debug!("quic peer close {code:#x} app {app}");
                    self.closed = true;
                }
                Frame::PathChallenge(d) => self.sendq.push_front(Frame::PathResponse(d)),
                // Only a server sends these.
                Frame::HandshakeDone | Frame::Other(0x07) => self.fail(code::PROTOCOL),
                _ => {}
            }
        }
        if self.close_code.is_some() || self.closed {
            return Ok(());
        }
        if level == Level::Initial {
            self.maybe_start_hs(certs).await?;
        }
        if level == Level::Handshake {
            self.maybe_finish_hs()?;
        }
        Ok(())
    }

    /// Reassemble CRYPTO into a contiguous buffer. Retransmits that overlap
    /// what we have are trimmed, duplicates of buffered chunks are dropped,
    /// and data past `CRYPTO_REORDER_MAX` closes the connection.
    pub(crate) fn ingest_crypto(&mut self, level: Level, offset: u64, data: Vec<u8>) {
        let space = &mut self.spaces[level as usize];
        let have = space.crypto_buf.len() as u64;
        let end = offset.saturating_add(data.len() as u64);
        if end <= have {
            return;
        }
        if end > have + CRYPTO_REORDER_MAX {
            self.fail(code::CRYPTO_BUFFER);
            return;
        }
        if offset > have {
            let dup = space
                .crypto_pending
                .iter()
                .any(|(o, d)| *o <= offset && *o + d.len() as u64 >= end);
            if !dup {
                space.crypto_pending.push((offset, data));
            }
            return;
        }
        space
            .crypto_buf
            .extend_from_slice(&data[(have - offset) as usize..]);
        // Pull in queued chunks that are now contiguous.
        loop {
            let have = space.crypto_buf.len() as u64;
            let Some(pos) = space.crypto_pending.iter().position(|(o, _)| *o <= have) else {
                break;
            };
            let (o, d) = space.crypto_pending.swap_remove(pos);
            let e = o + d.len() as u64;
            if e > have {
                space.crypto_buf.extend_from_slice(&d[(have - o) as usize..]);
            }
        }
    }

    pub(crate) fn crypto_contiguous(&self, level: Level) -> Vec<u8> {
        self.spaces[level as usize].crypto_buf.clone()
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
                self.fail(code::HANDSHAKE_FAILURE);
                return Ok(());
            }
        };
        let snap = certs.read().await;
        let Some(snap) = snap.as_ref() else {
            self.fail(code::REFUSED);
            return Ok(());
        };
        let key = snap.signing_key()?;
        let id = ServerIdentity::P384 {
            key,
            chain: snap.chain.clone(),
        };
        if self.max_data_local == 0 {
            self.fail(code::REFUSED);
            return Ok(());
        }
        let (odcid, retry_scid) = match &self.retry {
            Some((o, r)) => (o.as_slice(), Some(r.as_slice())),
            None => (self.odcid.as_slice(), None),
        };
        let params = server_params(
            odcid,
            retry_scid,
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
                self.fail(code::HANDSHAKE_FAILURE);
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
            // Reading already uses the client app keys in spaces[2];
            // sending uses server_ap_keys.
            self.hs = Hs::Done;
            self.on_established();
        } else {
            self.fail(code::DECRYPT_ERROR);
        }
        Ok(())
    }

    /// Buffer stream bytes and hand a contiguous prefix to the application.
    /// Never waits on the application: a full channel leaves the bytes in
    /// `recv_buf` so the connection loop can still send and run loss recovery.
    pub(crate) fn ingest_stream(&mut self, id: u64, offset: u64, data: Vec<u8>, fin: bool) {
        // Server-initiated IDs: a bidi one we never opened, or any of our
        // send-only uni streams (RFC 9000 19.8: STREAM_STATE_ERROR).
        if id % 4 == 3 || (id % 4 == 1 && !self.streams.contains_key(&id)) {
            self.fail(code::STREAM_STATE);
            return;
        }
        if id % 4 == 0 && !self.streams.contains_key(&id) {
            let idx = id / 4;
            if idx < self.bidi_next {
                // A late retransmit for a stream we already finished.
                return;
            }
            if idx >= self.bidi_limit {
                // Past the MAX_STREAMS we granted.
                self.fail(code::STREAM_LIMIT);
                return;
            }
            // Opening stream N implicitly opens the lower ones (RFC 9000 3.2).
            let send_max = self.send_limit(id);
            for g in self.bidi_next..idx {
                self.streams.insert(g * 4, fresh_stream(send_max, self.stream_cap));
            }
            self.bidi_next = idx + 1;
        }
        if id % 4 == 2 {
            let uni_index = id / 4;
            if uni_index >= MAX_UNI_CLIENT && !self.streams.contains_key(&id) {
                self.fail(code::STREAM_LIMIT);
                return;
            }
        }
        if self.max_data_local == 0 {
            self.fail(code::INTERNAL);
            return;
        }
        let send_max = self.send_limit(id);
        let stream_cap = self.stream_cap;
        let stream_limit = self
            .streams
            .get(&id)
            .map(|s| s.recv_max)
            .unwrap_or(stream_cap);
        let st = self
            .streams
            .entry(id)
            .or_insert_with(|| fresh_stream(send_max, stream_cap));
        // Retransmits (our ACK was dropped) overlap bytes we already have.
        // A duplicate left at the front of recv_buf blocks every later
        // offset, and charging it twice closes the connection. Trim to the
        // bytes strictly past recv_off, and drop anything already buffered.
        let (offset, data) = trim_recv(st, offset, data);
        if data.is_empty() && !fin {
            return;
        }
        let end = offset.saturating_add(data.len() as u64);
        let fresh = end.saturating_sub(st.recv_hi);
        if end > stream_limit || self.data_recvd.saturating_add(fresh) > self.max_data_local {
            self.fail(code::FLOW_CONTROL);
            return;
        }
        if !data.is_empty()
            && st
                .recv_buf
                .iter()
                .any(|(o, d, _)| *o <= offset && *o + d.len() as u64 >= offset + data.len() as u64)
        {
            return;
        }
        self.data_recvd += fresh;
        st.recv_hi = st.recv_hi.max(end);
        st.recv_buf.push((offset, data, fin));
        // Deliver contiguous prefix. Drop leftovers that a retransmit left behind.
        st.recv_buf.sort_by_key(|p| p.0);
        let mut deliver = Vec::new();
        let mut fin_now = false;
        while let Some((off, data, _)) = st.recv_buf.first() {
            let end = *off + data.len() as u64;
            // Already delivered. An empty FIN exactly at recv_off is not:
            // dropping it left the relay waiting for the client's FIN forever.
            if end < st.recv_off || (end == st.recv_off && !data.is_empty()) {
                st.recv_buf.remove(0);
                continue;
            }
            if *off < st.recv_off {
                let skip = (st.recv_off - *off) as usize;
                let (_, data, fin) = st.recv_buf.remove(0);
                st.recv_buf
                    .insert(0, (st.recv_off, data[skip..].to_vec(), fin));
                continue;
            }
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
        let fresh = !self.announced.contains(&id);
        if fresh {
            let (tx, rx) = mpsc::channel(64);
            let backlog = Arc::new(Backlog::default());
            let kind = if id % 4 == 0 {
                Ingress::Bidi(StreamOut { id, recv: rx, backlog: Arc::clone(&backlog) })
            } else {
                Ingress::Uni(StreamOut { id, recv: rx, backlog: Arc::clone(&backlog) })
            };
            // The receiver must be handed to the app before data.
            if self.app_ingress.try_send(kind).is_err() {
                self.rewind_deliver(id, &deliver, fin_now);
                return;
            }
            self.announced.insert(id);
            self.stream_tx.insert(id, tx);
            self.backlogs.insert(id, backlog);
        }
        let sent = match self.stream_tx.get(&id) {
            Some(tx) => tx.try_send(BytesIn {
                data: deliver.clone(),
                fin: fin_now,
            }),
            None => return,
        };
        match sent {
            Ok(()) => {
                self.note_delivered(deliver.len() as u64);
                self.slide_stream(id);
            }
            Err(TrySendError::Full(_)) | Err(TrySendError::Closed(_)) => {
                // Closed: the application dropped the stream. Full: try again
                // on the next tick. Either way the bytes stay in recv_buf.
                self.rewind_deliver(id, &deliver, fin_now);
            }
        }
    }

    fn rewind_deliver(&mut self, id: u64, data: &[u8], fin: bool) {
        let Some(st) = self.streams.get_mut(&id) else {
            return;
        };
        let n = data.len() as u64;
        st.recv_off = st.recv_off.saturating_sub(n);
        if fin {
            st.fin_recv = false;
        }
        if !data.is_empty() || fin {
            st.recv_buf.insert(0, (st.recv_off, data.to_vec(), fin));
        }
    }

    /// Retry deliveries that lost the race with a full application channel.
    pub(crate) fn flush_inbound(&mut self) {
        let ids: Vec<u64> = self.streams.keys().copied().collect();
        for id in ids {
            let ready = self
                .streams
                .get(&id)
                .and_then(|st| st.recv_buf.first().map(|(off, _, _)| *off == st.recv_off))
                .unwrap_or(false);
            if !ready {
                continue;
            }
            // Re-enter the deliver path by pulling the contiguous prefix the
            // same way ingest does, without counting the bytes as newly received.
            self.pump_buffered(id);
        }
    }

    fn pump_buffered(&mut self, id: u64) {
        let (deliver, fin_now) = {
            let Some(st) = self.streams.get_mut(&id) else {
                return;
            };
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
            (deliver, fin_now)
        };
        if deliver.is_empty() && !fin_now {
            return;
        }
        let fresh = !self.announced.contains(&id);
        if fresh {
            let (tx, rx) = mpsc::channel(64);
            let backlog = Arc::new(Backlog::default());
            let kind = if id % 4 == 0 {
                Ingress::Bidi(StreamOut { id, recv: rx, backlog: Arc::clone(&backlog) })
            } else {
                Ingress::Uni(StreamOut { id, recv: rx, backlog: Arc::clone(&backlog) })
            };
            if self.app_ingress.try_send(kind).is_err() {
                self.rewind_deliver(id, &deliver, fin_now);
                return;
            }
            self.announced.insert(id);
            self.stream_tx.insert(id, tx);
            self.backlogs.insert(id, backlog);
        }
        let sent = match self.stream_tx.get(&id) {
            Some(tx) => tx.try_send(BytesIn {
                data: deliver.clone(),
                fin: fin_now,
            }),
            None => return,
        };
        match sent {
            Ok(()) => {
                self.note_delivered(deliver.len() as u64);
                self.slide_stream(id);
            }
            Err(TrySendError::Full(_)) | Err(TrySendError::Closed(_)) => {
                self.rewind_deliver(id, &deliver, fin_now);
            }
        }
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

    /// The peer abandoned its side. Count the final size against flow
    /// control, end the application's read side, and let the stream be reaped.
    fn on_reset_stream(&mut self, id: u64, final_size: u64) {
        if id % 4 == 3 || (id % 4 == 1 && !self.streams.contains_key(&id)) {
            self.fail(code::STREAM_STATE);
            return;
        }
        let Some(st) = self.streams.get_mut(&id) else {
            return;
        };
        if final_size < st.recv_hi || (st.fin_recv && final_size != st.recv_hi) {
            self.fail(code::FINAL_SIZE);
            return;
        }
        if final_size > st.recv_hi {
            self.data_recvd = self.data_recvd.saturating_add(final_size - st.recv_hi);
            st.recv_hi = final_size;
        }
        st.recv_buf.clear();
        st.fin_recv = true;
        self.stream_tx.remove(&id);
    }

    /// quic-go and hysteria answer STOP_SENDING with RESET_STREAM and stop
    /// writing. Queued data for the stream is dropped and the relay stops.
    fn on_stop_sending(&mut self, id: u64) {
        if id % 4 == 2 || (id % 4 == 1 && !self.streams.contains_key(&id)) {
            self.fail(code::STREAM_STATE);
            return;
        }
        self.reset_send(id);
    }

    /// The relay gave up (origin error or idle timeout): reset our side and
    /// ask the client to stop sending, like quic-go's CancelWrite+CancelRead.
    pub(crate) fn abort_stream(&mut self, id: u64) {
        self.reset_send(id);
        let Some(st) = self.streams.get_mut(&id) else {
            return;
        };
        if !st.fin_recv {
            st.fin_recv = true;
            st.recv_buf.clear();
            self.sendq.push_back(Frame::StopSending { id });
        }
        self.stream_tx.remove(&id);
    }

    fn reset_send(&mut self, id: u64) {
        let Some(st) = self.streams.get_mut(&id) else {
            return;
        };
        if st.stopped {
            return;
        }
        st.stopped = true;
        let final_size = st.sent_hi;
        let reset_needed = !st.fin_sent || st.sent_hi < st.send_off;
        st.fin_sent = true;
        let mut dropped = 0usize;
        self.sendq.retain(|f| match f {
            Frame::Stream { id: i, data, .. } if *i == id => {
                dropped += data.len();
                false
            }
            _ => true,
        });
        if let Some(b) = self.backlogs.get(&id) {
            b.sent(dropped);
            b.stop();
        }
        if reset_needed {
            self.sendq.push_back(Frame::ResetStream { id, final_size });
        }
    }

    /// Forget client bidi streams that are finished both ways and have
    /// nothing queued, and raise MAX_STREAMS so the client can keep opening
    /// streams for the life of the connection (quic-go incomingStreamsMap).
    fn reap_streams(&mut self) {
        let done: Vec<u64> = self
            .streams
            .iter()
            .filter(|(id, st)| **id % 4 == 0 && st.fin_recv && st.recv_buf.is_empty() && st.fin_sent)
            .map(|(id, _)| *id)
            .collect();
        if done.is_empty() {
            return;
        }
        for id in done {
            let queued = self
                .sendq
                .iter()
                .any(|f| matches!(f, Frame::Stream { id: i, .. } if *i == id));
            if queued {
                continue;
            }
            self.streams.remove(&id);
            self.stream_tx.remove(&id);
            self.announced.remove(&id);
            if let Some(b) = self.backlogs.remove(&id) {
                b.stop();
            }
            self.bidi_reaped += 1;
        }
        let limit = self.bidi_reaped + MAX_BIDI;
        if limit > self.bidi_limit {
            self.bidi_limit = limit;
            self.sendq.push_back(Frame::MaxStreamsBidi(limit));
        }
    }

    /// Handshake done: leave the half-open table and reserve the receive
    /// window that was advertised.
    pub(crate) fn on_established(&mut self) {
        self.half_open = None;
        if self.recv_credit.is_none() {
            match self.pool.reserve(self.max_data_local as usize) {
                Some(c) => self.recv_credit = Some(c),
                None => self.fail(code::REFUSED),
            }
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
        let now = Instant::now();
        let dt = now
            .saturating_duration_since(self.win_sample_at)
            .as_secs_f64();
        let rate = if dt > 0.01 {
            ((self.data_delivered.saturating_sub(self.win_sample_bytes)) as f64 / dt) as u64
        } else {
            0
        };
        if dt > 0.05 {
            self.win_sample_at = now;
            self.win_sample_bytes = self.data_delivered;
        }
        let rtt = if self.rtt.has_sample {
            self.rtt.smoothed
        } else {
            Duration::from_millis(250)
        };
        let desired = Pool::next_recv_window(credit.bytes() as u64, rate, rtt, self.window_cap);
        let held = credit.bytes() as u64;
        if desired > held {
            let add = (desired - held) as usize;
            if credit.grow(add) {
                self.max_data_local = self.max_data_local.saturating_add(add as u64);
                self.sendq.push_back(Frame::MaxData(self.max_data_local));
            }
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
                // PATH_RESPONSE is never retransmitted (RFC 9000 13.3).
                Frame::Ack { .. } | Frame::Padding | Frame::PathResponse(_) => {}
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
        if let Some(code) = self.close_code {
            self.closing_output(code, now, &mut pkts);
            return pkts;
        }
        self.sync_down_demand();
        if std::env::var_os("NEXUS_POOL_LOG").is_some()
            && now.saturating_duration_since(self.stat_at) >= Duration::from_secs(2)
            && !self.sendq.is_empty()
        {
            self.stat_at = now;
            let rate = self.egress_rate();
            let wait = self
                .egress_pacer
                .time_until_send(rate, 1200, now)
                .map(|d| d.as_millis())
                .unwrap_or(0);
            ::log::info!(
                "sendq {} in_flight {} cwnd {} peer_sent {} pto {} share {} brutal {} bbr_bw {:.0} tokens {:.0} wait_ms {}",
                self.sendq.len(),
                self.in_flight,
                self.cc.cwnd.max(2 * super::cc::MSS),
                self.peer_data_sent,
                self.pto_count,
                rate,
                self.brutal.as_ref().map(|b| b.rate).unwrap_or(0.0),
                self.cc.pace_bw(),
                self.egress_pacer.budget(rate, now),
                wait
            );
        }
        self.pace_wait = None;
        self.reap_streams();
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

    /// Decide to close with a transport error. The next `drain_output`
    /// sends CONNECTION_CLOSE and the connection stays in the closing state
    /// for three PTOs (RFC 9000 10.2), as quic-go's closedLocalConn does.
    pub(crate) fn fail(&mut self, code: u64) {
        if self.close_code.is_none() && !self.closed {
            ::log::info!("quic close {code:#x} to {}", self.peer);
            self.close_code = Some(code);
        }
    }

    fn closing_output(&mut self, code: u64, now: Instant, out: &mut Vec<Vec<u8>>) {
        if self.close_until.is_none() {
            let frames = [Frame::Close { code, app: false }];
            // Before the handshake completes the client may hold only the
            // Initial or only the Handshake keys: send both (RFC 9000 10.2.3).
            let levels: &[Level] = if matches!(self.hs, Hs::Done) {
                &[Level::App]
            } else {
                &[Level::Initial, Level::Handshake]
            };
            for &level in levels {
                if let Some(p) = self.seal(level, &frames) {
                    self.close_pkts.push(p);
                }
            }
            let pto = pto_duration(&self.rtt, 0, Duration::ZERO);
            let hold = (pto * 3).clamp(Duration::from_millis(100), Duration::from_secs(3));
            self.close_until = Some(now + hold);
            self.close_resend = true;
            // Nothing queued for the peer any more.
            self.sendq.clear();
            for s in &mut self.spaces {
                s.sent.clear();
            }
            self.in_flight = 0;
            self.stream_tx.clear();
            for b in self.backlogs.values() {
                b.stop();
            }
        }
        if self.close_resend {
            self.close_resend = false;
            out.extend(self.close_pkts.iter().cloned());
        }
        if self.close_pkts.is_empty() || self.close_until.map(|t| now >= t).unwrap_or(true) {
            self.closed = true;
        }
    }

    /// Seal one packet outside the loss-recovery path (CONNECTION_CLOSE).
    fn seal(&mut self, level: Level, frames: &[Frame]) -> Option<Vec<u8>> {
        let keys = match level {
            Level::Initial => self.server_in_keys.clone(),
            Level::Handshake => self.server_hs_keys.clone(),
            Level::App => self.server_ap_keys.clone(),
        }?;
        let mut payload = encode_frames(frames);
        while payload.len() < 4 {
            payload.push(0);
        }
        let pn = self.spaces[level as usize].next_pn;
        let pkt = if level == Level::App {
            protect_short(&keys, &self.peer_cid, pn, 2, &payload, self.key_phase)
        } else {
            let tb = if level == Level::Initial { 0 } else { 2 };
            protect_long(&keys, tb, &self.peer_cid, self.scid.as_slice(), &[], pn, 2, &payload)
        }
        .ok()?;
        self.spaces[level as usize].next_pn = pn + 1;
        self.bytes_tx += pkt.len();
        Some(pkt)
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
                    if let Some(b) = self.backlogs.get(id) {
                        b.sent(fresh as usize);
                    }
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
        let (conn, _rx) = app_conn_held();
        conn
    }

    fn app_conn_held() -> (Conn, mpsc::Receiver<crate::quic::Ingress>) {
        let (ingress, rx) = mpsc::channel(4);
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
        conn.on_established();
        (conn, rx)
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

    #[test]
    fn an_empty_pipe_sends_the_queued_response() {
        let mut conn = app_conn();
        // App-limited handshake: the pacer budget is empty and the rate the
        // pacer last saw is one byte per second. Nothing is in flight.
        conn.egress_pacer.on_sent(1, 1_000_000, Instant::now());
        conn.in_flight = 0;
        conn.cc.cwnd = 0;
        conn.declared = 1;
        conn.brutal = Some(super::super::cc::Brutal::new(0));
        conn.enqueue_stream(4, b"tcp-response".to_vec(), false);
        let pkts = conn.drain_output();
        assert!(
            !pkts.is_empty(),
            "TCPResponse stayed queued with an empty pipe"
        );
    }

    #[test]
    fn retransmit_does_not_block_the_stream_or_double_charge() {
        let (mut conn, _rx) = app_conn_held();
        conn.max_data_local = 10_000;
        conn.ingest_stream(0, 0, b"hello".to_vec(), false);
        let charged = conn.data_recvd;
        assert!(charged >= 5, "first chunk was not accepted");
        conn.ingest_stream(0, 0, b"hello".to_vec(), false);
        assert_eq!(conn.data_recvd, charged);
        assert!(!conn.closed);
        conn.ingest_stream(0, 10, b"abc".to_vec(), false);
        let with_gap = conn.data_recvd;
        conn.ingest_stream(0, 10, b"abc".to_vec(), false);
        assert_eq!(conn.data_recvd, with_gap);
        conn.ingest_stream(0, 5, b"HELLO".to_vec(), false);
        conn.ingest_stream(0, 3, b"loHELLO!".to_vec(), false);
        assert!(!conn.closed);
        let st = conn.streams.get(&0).unwrap();
        assert_eq!(
            st.recv_off, 13,
            "duplicate sat at the head and the stream stuck"
        );
        assert!(
            st.recv_buf
                .iter()
                .all(|(off, data, _)| *off + data.len() as u64 > st.recv_off),
            "a delivered range is still buffered"
        );
        assert!(
            conn.data_recvd <= 13,
            "retransmitted bytes were charged twice"
        );
    }

    #[tokio::test]
    async fn silent_peer_app_message_is_taken_within_one_tick() {
        use std::sync::Arc;
        use tokio::sync::RwLock;

        let mut conn = app_conn();
        // Window full, so the send queue stays above the old guard and
        // drain cannot empty it. The peer sends nothing.
        conn.in_flight = 80_000;
        conn.cc.cwnd = 2400;
        for _ in 0..60 {
            conn.enqueue_stream(4, vec![7u8; 80], false);
        }
        assert!(conn.sendq.len() >= 48);
        let (_pkts, pkt_rx) = mpsc::channel(4);
        let (eg_tx, eg_rx) = mpsc::channel(64);
        let (out_tx, _out_rx) = mpsc::channel(1);
        let certs = Arc::new(RwLock::new(None));
        tokio::spawn(async move {
            let _ = crate::quic::endpoint::run_conn(conn, pkt_rx, eg_rx, certs, out_tx).await;
        });
        eg_tx
            .send(crate::quic::Egress::Stream {
                id: 4,
                data: b"tcp-response".to_vec(),
                fin: false,
            })
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(
            eg_tx.capacity(),
            64,
            "TCPResponse still sat in the app channel after one tick"
        );
    }

    #[tokio::test]
    async fn silent_peer_queued_response_reaches_the_socket_within_one_tick() {
        use std::sync::Arc;
        use tokio::sync::RwLock;

        // The peer sends nothing after the request. The response must not
        // wait for an inbound packet or ACK to be packetized and written.
        let conn = app_conn();
        let (_pkts, pkt_rx) = mpsc::channel(4);
        let (eg_tx, eg_rx) = mpsc::channel(64);
        let (out_tx, mut out_rx) = mpsc::channel(16);
        let certs = Arc::new(RwLock::new(None));
        tokio::spawn(async move {
            let _ = crate::quic::endpoint::run_conn(conn, pkt_rx, eg_rx, certs, out_tx).await;
        });
        // Let the loop go idle first so only the app message can wake it.
        tokio::time::sleep(Duration::from_millis(60)).await;
        while out_rx.try_recv().is_ok() {}
        eg_tx
            .send(crate::quic::Egress::Stream {
                id: 4,
                data: b"tcp-response".to_vec(),
                fin: false,
            })
            .await
            .unwrap();
        let got = tokio::time::timeout(Duration::from_millis(30), out_rx.recv()).await;
        assert!(
            matches!(got, Ok(Some(_))),
            "queued TCPResponse was not written within one 25 ms tick"
        );
    }

    #[test]
    fn finished_streams_are_reaped_and_max_streams_raised() {
        let (mut conn, mut rx) = app_conn_held();
        conn.max_data_local = 1 << 30;
        // Twice the initial grant, one stream at a time, like a client
        // making short TCP requests over one long Hy2 connection.
        for i in 0..(2 * super::MAX_BIDI) {
            let id = i * 4;
            conn.ingest_stream(id, 0, b"req".to_vec(), true);
            assert!(!conn.closed, "stream {id} was refused");
            while rx.try_recv().is_ok() {}
            conn.enqueue_stream(id, b"resp".to_vec(), true);
            let _ = conn.drain_output();
            let _ = conn.drain_output();
            conn.in_flight = 0;
        }
        assert!(conn.streams.len() <= 2, "finished streams were kept");
        assert!(conn.bidi_limit >= 2 * super::MAX_BIDI);
        // A late retransmit for a reaped stream is ignored, not reopened.
        conn.ingest_stream(0, 0, b"req".to_vec(), true);
        assert!(!conn.streams.contains_key(&0));
        assert!(!conn.closed);
    }

    #[test]
    fn stop_sending_drops_queued_data_and_resets() {
        let (mut conn, _rx) = app_conn_held();
        conn.max_data_local = 1 << 20;
        conn.ingest_stream(4, 0, b"req".to_vec(), false);
        conn.in_flight = 1_000_000;
        conn.cc.cwnd = 100;
        conn.enqueue_stream(4, vec![1u8; 5000], false);
        conn.on_stop_sending(4);
        assert!(!conn
            .sendq
            .iter()
            .any(|f| matches!(f, Frame::Stream { id: 4, .. })));
        assert!(conn
            .sendq
            .iter()
            .any(|f| matches!(f, Frame::ResetStream { id: 4, .. })));
        conn.enqueue_stream(4, vec![1u8; 100], false);
        assert!(!conn
            .sendq
            .iter()
            .any(|f| matches!(f, Frame::Stream { id: 4, .. })));
    }

    #[test]
    fn an_empty_fin_after_the_data_is_delivered() {
        let (mut conn, mut rx) = app_conn_held();
        conn.max_data_local = 10_000;
        conn.ingest_stream(4, 0, b"GET /".to_vec(), false);
        let Ok(crate::quic::Ingress::Bidi(mut s)) = rx.try_recv() else {
            panic!("stream not announced");
        };
        assert_eq!(s.recv.try_recv().unwrap().data, b"GET /");
        // quic-go closes the write side with a separate, empty STREAM+FIN.
        conn.ingest_stream(4, 5, Vec::new(), true);
        let last = s.recv.try_recv().expect("FIN was dropped");
        assert!(last.fin && last.data.is_empty());
        assert!(conn.streams.get(&4).unwrap().fin_recv);
    }

    fn client_1rtt(conn: &Conn, pn: u64, frames: &[Frame]) -> Vec<u8> {
        let keys = conn.spaces[2].keys.clone().unwrap();
        let mut payload = super::encode_frames(frames);
        while payload.len() < 4 {
            payload.push(0);
        }
        super::protect_short(&keys, conn.scid.as_slice(), pn, 2, &payload, false).unwrap()
    }

    fn no_certs() -> tokio::sync::RwLock<Option<crate::quic::CertSnap>> {
        tokio::sync::RwLock::new(None)
    }

    #[test]
    fn client_frames_on_server_stream_ids_are_a_stream_state_error() {
        for id in [1u64, 3, 7] {
            let mut conn = app_conn();
            conn.ingest_stream(id, 0, b"x".to_vec(), false);
            assert_eq!(conn.close_code, Some(super::code::STREAM_STATE), "id {id}");
            assert!(conn.streams.is_empty());
        }
        let mut conn = app_conn();
        conn.on_stop_sending(2);
        assert_eq!(conn.close_code, Some(super::code::STREAM_STATE));
    }

    #[tokio::test]
    async fn stream_frames_in_handshake_packets_are_a_protocol_violation() {
        let mut conn = app_conn();
        let certs = no_certs();
        let f = Frame::Stream {
            id: 0,
            offset: 0,
            data: b"x".to_vec(),
            fin: false,
        };
        conn.handle_frames(super::Level::Handshake, vec![f], &certs)
            .await
            .unwrap();
        assert_eq!(conn.close_code, Some(super::code::PROTOCOL));
        assert!(conn.streams.is_empty());
    }

    #[tokio::test]
    async fn one_rtt_before_the_handshake_completes_is_dropped_unacked() {
        let mut conn = app_conn();
        conn.hs = Hs::Start;
        let certs = no_certs();
        let f = Frame::Stream {
            id: 0,
            offset: 0,
            data: b"early".to_vec(),
            fin: false,
        };
        let pkt = client_1rtt(&conn, 0, &[f]);
        conn.input(&pkt, &certs).await.unwrap();
        assert!(conn.streams.is_empty());
        assert!(!conn.spaces[2].ack_pending);
    }

    #[tokio::test]
    async fn local_close_sends_connection_close_and_holds_the_closing_state() {
        let mut conn = app_conn();
        let certs = no_certs();
        conn.enqueue_stream(0, b"queued".to_vec(), false);
        conn.fail(super::code::PROTOCOL);
        let pkts = conn.drain_output();
        assert_eq!(pkts.len(), 1, "one CONNECTION_CLOSE at the 1-RTT level");
        let keys = [None, None, conn.server_ap_keys.clone()];
        let opened = super::open_datagram(&pkts[0], &keys, &[0, 0, 0], 8).unwrap();
        let frames = super::parse_frames(&opened[0].payload).unwrap();
        assert!(matches!(frames[0], Frame::Close { code: 0x0a, app: false }));
        assert!(conn.sendq.is_empty(), "nothing else goes out once closing");
        assert!(conn.drain_output().is_empty());
        assert!(!conn.closed);
        // Peer keeps sending: answer on the 1st, 2nd, 4th packet.
        let mut resent = 0;
        for pn in 0..5 {
            let pkt = client_1rtt(&conn, pn, &[Frame::Ping]);
            conn.input(&pkt, &certs).await.unwrap();
            resent += conn.drain_output().len();
        }
        assert_eq!(resent, 3);
        conn.close_until = Some(Instant::now() - Duration::from_millis(1));
        assert!(conn.drain_output().is_empty());
        assert!(conn.closed);
    }

    #[tokio::test]
    async fn peer_close_drains_without_sending() {
        let mut conn = app_conn();
        let certs = no_certs();
        let pkt = client_1rtt(&conn, 0, &[Frame::Close { code: 0, app: true }]);
        conn.input(&pkt, &certs).await.unwrap();
        assert!(conn.closed);
        assert!(conn.drain_output().is_empty());
    }

    #[test]
    fn crypto_reassembly_trims_overlaps_and_caps_reordering() {
        let mut conn = app_conn();
        let lv = super::Level::Initial;
        conn.ingest_crypto(lv, 0, b"abcdef".to_vec());
        conn.ingest_crypto(lv, 10, b"klmn".to_vec());
        conn.ingest_crypto(lv, 10, b"klmn".to_vec());
        assert_eq!(conn.spaces[0].crypto_pending.len(), 1, "duplicate dropped");
        conn.ingest_crypto(lv, 4, b"efghijkl".to_vec());
        assert_eq!(conn.crypto_contiguous(lv), b"abcdefghijklmn".to_vec());
        assert!(conn.spaces[0].crypto_pending.is_empty());
        conn.ingest_crypto(lv, 0, b"abc".to_vec());
        assert_eq!(conn.crypto_contiguous(lv).len(), 14);
        assert!(conn.close_code.is_none());
        conn.ingest_crypto(lv, 14 + 16 * 1024, b"z".to_vec());
        assert_eq!(conn.close_code, Some(super::code::CRYPTO_BUFFER));
    }

    #[test]
    fn aborted_stream_is_reset_both_ways_and_reaped() {
        let (mut conn, _rx) = app_conn_held();
        conn.ingest_stream(0, 0, b"req".to_vec(), false);
        conn.enqueue_stream(0, vec![7u8; 4000], false);
        conn.abort_stream(0);
        assert!(conn
            .sendq
            .iter()
            .any(|f| matches!(f, Frame::StopSending { id: 0 })));
        assert!(conn
            .sendq
            .iter()
            .any(|f| matches!(f, Frame::ResetStream { id: 0, .. })));
        assert!(!conn
            .sendq
            .iter()
            .any(|f| matches!(f, Frame::Stream { id: 0, .. })));
        let _ = conn.drain_output();
        assert!(!conn.streams.contains_key(&0), "stream not reaped");
        assert!(conn.bidi_limit > super::MAX_BIDI);
    }

    #[tokio::test]
    async fn path_challenge_is_answered() {
        let mut conn = app_conn();
        let certs = no_certs();
        let pkt = client_1rtt(&conn, 0, &[Frame::PathChallenge([5; 8])]);
        conn.input(&pkt, &certs).await.unwrap();
        assert!(conn
            .sendq
            .iter()
            .any(|f| matches!(f, Frame::PathResponse(d) if *d == [5; 8])));
    }
}
