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

use super::bbr::Bbr;
use super::cc::Brutal;
use super::crypto_keys::{initial_keys, server_params};
use super::frame::{encode_frames, parse_frames, Frame};
use super::packet::{
    open_datagram, peek_dcid, protect_long, protect_short, short_key_phase, Cid, Level, Opened,
};
use super::recovery::{
    detect_lost, pto_duration, Reordering, RttEstimate, Sent, Space, MAX_ACK_DELAY,
};
use super::{
    Backlog, BytesIn, CertSnap, Ingress, StreamOut, MAX_BIDI, MAX_BIDI_PREAUTH, MAX_UNI_CLIENT,
};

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
    pub(crate) const TRANSPORT_PARAMETER: u64 = 0x08;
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
    /// The FIN was handed to the application.
    pub(crate) fin_recv: bool,
    pub(crate) fin_sent: bool,
    /// The stream's final size, known once the peer sent a FIN or a
    /// RESET_STREAM (RFC 9000 4.5). Nothing else establishes it.
    pub(crate) final_size: Option<u64>,
    /// Nobody reads this stream any more (we aborted it, the application
    /// dropped it, or the peer reset it). Bytes are counted and their
    /// flow-control credit given back as they arrive, never buffered.
    pub(crate) discard: bool,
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

/// Most disjoint out-of-order ranges kept per stream before Hy2 /auth.
/// Adjacent and overlapping ranges are merged, so normal reordering stays
/// far below this; one more closes the connection (FLOW_CONTROL_ERROR)
/// instead of dropping a range whose packet was already acknowledged.
pub(crate) const MAX_OOO_CHUNKS_PREAUTH: usize = 8;
/// The same after /auth: a lossy long-fat path can leave many holes open
/// at once in a 1 MiB stream window.
pub(crate) const MAX_OOO_CHUNKS_AUTHED: usize = 128;
/// Disjoint out-of-order CRYPTO ranges kept per level.
pub(crate) const MAX_CRYPTO_CHUNKS: usize = 16;

/// A buffered range: offset, bytes, and whether a FIN ends it.
pub(crate) type Chunk = (u64, Vec<u8>, bool);

/// What [insert_range] did with a range.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Insert {
    /// Already fully buffered; nothing changed.
    Dup,
    /// Buffered (merged with its neighbours, or a new disjoint range).
    Added,
    /// A new disjoint range past the cap; nothing changed.
    Overflow,
}

/// Add [offset, offset + data.len()) to buf, which is kept sorted by offset
/// with ranges that neither overlap nor touch. A range that touches or
/// overlaps buffered ones is merged into one: the left neighbour grows in
/// place (amortized, no copy of what it already holds), so in-order data
/// arriving behind a hole costs only its own bytes. A FIN belongs to the end
/// of the range that carried it. Overlapping bytes are the same by RFC 9000
/// 2.2; the ones already buffered are kept.
pub(crate) fn insert_range(
    buf: &mut Vec<Chunk>,
    offset: u64,
    data: Vec<u8>,
    fin: bool,
    cap: usize,
) -> Insert {
    let end = offset + data.len() as u64;
    // First range ending at or after offset, then every range starting at
    // or before end: those touch or overlap the new one.
    let i = buf.partition_point(|(o, d, _)| *o + (d.len() as u64) < offset);
    let j = i + buf[i..].partition_point(|(o, _, _)| *o <= end);
    if i == j {
        if buf.len() >= cap {
            return Insert::Overflow;
        }
        buf.insert(i, (offset, data, fin));
        return Insert::Added;
    }
    {
        let (o, d, f) = &mut buf[i];
        let e = *o + d.len() as u64;
        if *o <= offset && e >= end {
            // Inside one range. A FIN for exactly its end is news; a FIN
            // before buffered bytes is a peer error and is ignored.
            if fin && e == end && !*f {
                *f = true;
                return Insert::Added;
            }
            return Insert::Dup;
        }
    }
    let mut parts = buf.drain(i..j);
    let mut fin_at = if fin { Some(end) } else { None };
    let first = parts.next().expect("i < j");
    let (start, mut acc, mut stop, mut rest_first) = if first.0 <= offset {
        // Grow the left neighbour in place.
        let (o, mut d, f) = first;
        let e = o + d.len() as u64;
        if f {
            fin_at = Some(fin_at.map_or(e, |x| x.max(e)));
        }
        if end > e {
            d.extend_from_slice(&data[(e - offset) as usize..]);
        }
        (o, d, e.max(end), None)
    } else {
        (offset, data, end, Some(first))
    };
    let mut absorb = |p: Chunk, acc: &mut Vec<u8>, stop: &mut u64| {
        let (o, d, f) = p;
        let e = o + d.len() as u64;
        if f {
            fin_at = Some(fin_at.map_or(e, |x| x.max(e)));
        }
        if e > *stop {
            acc.extend_from_slice(&d[(*stop - o) as usize..]);
            *stop = e;
        }
    };
    if let Some(p) = rest_first.take() {
        absorb(p, &mut acc, &mut stop);
    }
    for p in parts.by_ref() {
        absorb(p, &mut acc, &mut stop);
    }
    drop(parts);
    let merged_fin = fin_at == Some(stop);
    buf.insert(i, (start, acc, merged_fin));
    Insert::Added
}

pub(crate) fn fresh_stream(send_max: u64, recv_max: u64) -> StreamState {
    StreamState {
        recv_off: 0,
        recv_buf: Vec::new(),
        send_off: 0,
        send_max,
        fin_recv: false,
        fin_sent: false,
        final_size: None,
        discard: false,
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

/// How many declared-lost packet numbers are remembered to detect
/// spurious losses.
const RECENT_LOST: usize = 1024;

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
    /// Same instant as `last_rx`, as [`crate::util::mono_ms`], for readers
    /// outside the connection task (the per-user device limit).
    pub(crate) rx_stamp: Arc<std::sync::atomic::AtomicU64>,
    /// `close_code` is an application error (CONNECTION_CLOSE 0x1d).
    pub(crate) close_app: bool,
    pub(crate) app_ingress: mpsc::Sender<Ingress>,
    /// Pending app chunks that did not fit in the last packet.
    pub(crate) sendq: VecDeque<Frame>,
    /// DATAGRAMs refused by [`Conn::enqueue_datagram`] because the queue
    /// was full.
    pub(crate) dropped_datagrams: u64,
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
    /// Where the connection's memory moves once Hy2 /auth succeeds (see
    /// [`Conn::promote`]). `None`: `pool` is already the final one.
    pub(crate) auth_pool: Option<Arc<Pool>>,
    /// Hy2 /auth succeeded (set by promote): the larger reassembly cap applies.
    pub(crate) authed: bool,
    /// Held while the handshake is in progress (endpoint half-open limits).
    pub(crate) half_open: Option<super::retry::HalfOpenSlot>,
    /// After a Retry: (original DCID, Retry source CID) for the transport
    /// parameters (RFC 9000 7.3).
    pub(crate) retry: Option<(Vec<u8>, Vec<u8>)>,
    win_sample_at: Instant,
    win_sample_bytes: u64,
    /// Peer transport parameters 0x0a and 0x0b.
    pub(crate) peer_ack_exp: u32,
    pub(crate) peer_max_ack_delay: Duration,
    /// Pool charge for STREAM and DATAGRAM bytes held in `sent` until they
    /// are acknowledged or declared lost (M11).
    tx_credit: Reservation,
    /// Test hook: an upper bound on the congestion window.
    pub(crate) cwnd_cap: Option<usize>,
    /// min(ours, the client's max_idle_timeout).
    pub(crate) idle_timeout: Duration,
    /// 1-RTT packets declared lost, and how many of those the peer later
    /// acknowledged (spurious: reordering, not loss).
    pub(crate) lost_pkts: u64,
    pub(crate) spurious_pkts: u64,
    /// Recently declared-lost 1-RTT packets (pn, largest acked then), to
    /// spot spurious losses.
    recent_lost: VecDeque<(u64, u64, Instant)>,
    pub(crate) reordering: Reordering,
}

/// Bytes of application payload a packet holds for retransmission.
/// Server -> client DATAGRAMs (Hy2 UDP replies) that may wait in `sendq`
/// at once, about 300 KB at the 1100-byte packet budget.
pub(crate) const MAX_QUEUED_DATAGRAMS: usize = 256;

fn held_bytes(frames: &[Frame]) -> usize {
    frames
        .iter()
        .map(|f| match f {
            Frame::Stream { data, .. } => data.len(),
            Frame::Datagram(d) => d.len(),
            _ => 0,
        })
        .sum()
}

pub(crate) enum Hs {
    Start,
    WaitFin {
        hash: [u8; 32],
        client_secret: [u8; 32],
        /// Negotiated key exchange group, for the handshake log line.
        group: u16,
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
            rx_stamp: Arc::new(std::sync::atomic::AtomicU64::new(crate::util::mono_ms())),
            close_app: false,
            app_ingress: ingress,
            sendq: VecDeque::new(),
            dropped_datagrams: 0,
            server_in_keys,
            server_hs_keys: None,
            server_ap_keys: None,
            key_phase: false,
            announced: HashSet::new(),
            stream_tx: HashMap::new(),
            backlogs: HashMap::new(),
            bidi_next: 0,
            bidi_limit: MAX_BIDI_PREAUTH,
            bidi_reaped: 0,
            max_data_local,
            data_delivered: 0,
            recv_credit,
            pool: Arc::clone(&pool),
            auth_pool: None,
            authed: false,
            half_open: None,
            retry: None,
            win_sample_at: Instant::now(),
            win_sample_bytes: 0,
            peer_ack_exp: 3,
            peer_max_ack_delay: MAX_ACK_DELAY,
            tx_credit: pool.reservation(),
            cwnd_cap: None,
            idle_timeout: crate::timer::QUIC_IDLE,
            lost_pkts: 0,
            spurious_pkts: 0,
            recent_lost: VecDeque::new(),
            reordering: Reordering::new(),
        }
    }

    pub(crate) fn cwnd(&self) -> usize {
        let w = self.cc.cwnd().max(2 * super::cc::MSS);
        match self.cwnd_cap {
            Some(c) => w.min(c),
            None => w,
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

    /// Queue one server -> client DATAGRAM. Returns false (and drops it)
    /// when [`MAX_QUEUED_DATAGRAMS`] are already waiting: the application
    /// always drains its egress channel into `sendq`, so without a cap a
    /// remote UDP source faster than the client's path would grow it without
    /// bound. Dropping the newest is what a full router queue does to UDP.
    /// The datagrams are only counted when the queue is long, so the common
    /// case is O(1).
    pub(crate) fn enqueue_datagram(&mut self, d: Vec<u8>) -> bool {
        if self.sendq.len() >= MAX_QUEUED_DATAGRAMS {
            let queued = self
                .sendq
                .iter()
                .filter(|f| matches!(f, Frame::Datagram(_)))
                .count();
            if queued >= MAX_QUEUED_DATAGRAMS {
                self.dropped_datagrams = self.dropped_datagrams.saturating_add(1);
                return false;
            }
        }
        self.sendq.push_back(Frame::Datagram(d));
        true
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

    /// min(fair share of the down cap, client-declared rate) for Brutal, or
    /// min(fair share, BBR pacing rate) when the client declared nothing.
    /// The result is at least two packets per second, so a zero share or a
    /// zero CC-RX cannot make `time_until_send` infinite.
    fn egress_rate(&self) -> u64 {
        let share = self.bw.down_share().max(2 * super::cc::MSS as u64);
        if self.declared == 0 {
            share.min(self.cc.pacing_rate())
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
        let cwnd = self.cwnd();
        if self.declared > 0 {
            if self.brutal.is_none() {
                self.brutal = Some(Brutal::new(rate));
            }
            if let Some(b) = &mut self.brutal {
                b.rate = rate as f64;
                // Cap in-flight so a high declared rate cannot dump a megabyte
                // into a socket buffer before the first ACK. A zero RTT does
                // not shrink this below 64 packets.
                // On a reordering path the smoothed RTT follows the fast
                // packets; size the window for the slow ones as well.
                let rtt = self.rtt.smoothed.max(self.reordering.slow_rtt);
                let cap = super::cc::brutal_window(b.rate, rtt, self.rtt.has_sample);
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
        if self.in_flight.saturating_add(nbytes) > self.cwnd() && self.declared == 0 {
            // Window-limited: an ACK, not a timer, opens it.
            self.pace_wait = None;
            return;
        }
        // Wait for whichever is later: our own pacer or the process-wide
        // bucket's deficit. Capped at 5 ms so a changed share is noticed.
        let own = self
            .egress_pacer
            .time_until_send(rate, nbytes, now)
            .unwrap_or(Duration::ZERO);
        let bucket = self.bw.down.time_until(nbytes, now);
        let wait = own
            .max(bucket)
            .clamp(Duration::from_millis(1), Duration::from_millis(5));
        self.pace_wait = Some(wait);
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
        let from = self.peer;
        self.input_from(dgram, from, certs).await
    }

    pub(crate) async fn input_from(
        &mut self,
        dgram: &[u8],
        from: SocketAddr,
        certs: &RwLock<Option<CertSnap>>,
    ) -> Result<()> {
        // Ingress is limited by the receive window and by the Hysteria-CC-RX
        // value told to the client. Pacing here would delay ACKs.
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
        // Only an authenticated datagram counts as activity or toward the
        // anti-amplification budget (L4): garbage sprayed at the
        // connection ID must not keep it alive or raise our send limit.
        if !opened.is_empty() {
            self.bytes_rx += dgram.len();
            self.last_rx = Instant::now();
            self.rx_stamp
                .store(crate::util::mono_ms(), std::sync::atomic::Ordering::Relaxed);
        }
        let now = Instant::now();
        for pkt in opened {
            if pkt.level == Level::Handshake {
                self.validated = true;
                // RFC 9001 4.9.1: the server stops sending Initial packets
                // once it receives a Handshake packet.
                self.discard_space(Level::Initial);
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
            let eliciting = frames
                .iter()
                .any(|f| !matches!(f, Frame::Ack { .. } | Frame::Padding | Frame::Close { .. }));
            let newest = {
                let sp = &self.spaces[pkt.level as usize];
                sp.recvd.is_empty() || pkt.pn > sp.largest_recv
            };
            let space = &mut self.spaces[pkt.level as usize];
            if !space.note_recv(pkt.pn, eliciting, pkt.level != Level::App, now) {
                // Duplicate (replayed or retransmitted by the network).
                continue;
            }
            // RFC 9000 9.3: the peer moved (NAT rebinding or a new network).
            // Follow the newest authenticated 1-RTT packet only.
            if pkt.level == Level::App && newest && from != self.peer {
                self.migrate(from);
            }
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
                Frame::Ack { ranges, delay } => self.on_ack(level, &ranges, delay),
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
                Frame::PathChallenge(d) => {
                    // At most one PATH_RESPONSE waits in the queue: a peer
                    // flooding PATH_CHALLENGE frames would otherwise grow
                    // sendq without bound (each is answered, only the latest
                    // matters). Overwrite the pending one in place.
                    let pending = self.sendq.iter_mut().find_map(|f| match f {
                        Frame::PathResponse(old) => Some(old),
                        _ => None,
                    });
                    match pending {
                        Some(old) => *old = d,
                        None => self.sendq.push_front(Frame::PathResponse(d)),
                    }
                }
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
            // Merged and capped: 1-byte frames at distinct offsets (or one
            // offset with growing lengths) used to pile up without bound,
            // each insert scanning every entry.
            if insert_range(
                &mut space.crypto_pending,
                offset,
                data,
                false,
                MAX_CRYPTO_CHUNKS,
            ) == Insert::Overflow
            {
                self.fail(code::CRYPTO_BUFFER);
            }
            return;
        }
        space
            .crypto_buf
            .extend_from_slice(&data[(have - offset) as usize..]);
        // Pull in queued ranges that are now contiguous (sorted, disjoint).
        while let Some((o, _, _)) = space.crypto_pending.first() {
            let have = space.crypto_buf.len() as u64;
            if *o > have {
                break;
            }
            let (o, d, _) = space.crypto_pending.remove(0);
            let e = o + d.len() as u64;
            if e > have {
                space
                    .crypto_buf
                    .extend_from_slice(&d[(have - o) as usize..]);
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
        if let Err(e) = self.parse_peer_params(hello.quic_params.as_deref()) {
            ::log::debug!("quic transport parameters: {e}");
            self.fail(code::TRANSPORT_PARAMETER);
            return Ok(());
        }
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
            group: flight.group,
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

    /// Read the client's transport parameters. Values that RFC 9000 18.2
    /// forbids, or an initial_source_connection_id that does not match the
    /// client's Initial (7.3), are a TRANSPORT_PARAMETER_ERROR (L7).
    pub(crate) fn parse_peer_params(&mut self, raw: Option<&[u8]>) -> Result<()> {
        let Some(mut buf) = raw else { return Ok(()) };
        let mut isrc: Option<Vec<u8>> = None;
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
                0x01 => {
                    // max_idle_timeout: the smaller nonzero value wins.
                    let ms = vint.unwrap_or(0);
                    if ms > 0 {
                        self.idle_timeout = self.idle_timeout.min(Duration::from_millis(ms));
                    }
                }
                0x03 => {
                    if vint.unwrap_or(65527) < 1200 {
                        return Err(err!("max_udp_payload_size below 1200"));
                    }
                }
                0x0a => {
                    let v = vint.unwrap_or(3);
                    if v > 20 {
                        return Err(err!("ack_delay_exponent {v}"));
                    }
                    self.peer_ack_exp = v as u32;
                }
                0x0b => {
                    let v = vint.unwrap_or(25);
                    if v >= 1 << 14 {
                        return Err(err!("max_ack_delay {v}"));
                    }
                    self.peer_max_ack_delay = Duration::from_millis(v);
                }
                0x0f => isrc = Some(val.to_vec()),
                // Only a server may send these.
                0x00 | 0x02 | 0x10 => return Err(err!("server-only parameter {id:#x}")),
                _ => {}
            }
            buf = &buf[start + len..];
        }
        match isrc {
            Some(id) if id == self.peer_cid => Ok(()),
            Some(_) => Err(err!("initial_source_connection_id mismatch")),
            None => Err(err!("initial_source_connection_id missing")),
        }
    }

    pub(crate) fn maybe_finish_hs(&mut self) -> Result<()> {
        let Hs::WaitFin {
            hash,
            client_secret,
            group,
        } = self.hs
        else {
            return Ok(());
        };
        let buf = self.crypto_contiguous(Level::Handshake);
        if buf.len() < 36 {
            return Ok(());
        }
        if handshake::verify_client_finished(&client_secret, &hash, &buf[..36]).is_ok() {
            ::log::info!(
                "quic handshake complete kex={}",
                handshake::group_name(group)
            );
            // Reading already uses the client app keys in spaces[2];
            // sending uses server_ap_keys.
            self.hs = Hs::Done;
            self.on_established();
            // The server's handshake is confirmed here (RFC 9001 4.1.2):
            // stop retransmitting Initial and Handshake data.
            self.discard_space(Level::Initial);
            self.discard_space(Level::Handshake);
        } else {
            self.fail(code::DECRYPT_ERROR);
        }
        Ok(())
    }

    /// Buffer stream bytes and hand a contiguous prefix to the application.
    /// Never waits on the application: a full channel leaves the bytes in
    /// `recv_buf` so the connection loop can still send and run loss recovery.
    /// Open the client stream a frame refers to, and the lower ones it
    /// implies (RFC 9000 3.2). False when the frame is to be ignored (a
    /// stream already finished and forgotten) or the connection failed.
    fn open_peer_stream(&mut self, id: u64) -> bool {
        // Server-initiated IDs: a bidi one we never opened, or any of our
        // send-only uni streams (RFC 9000 19.8: STREAM_STATE_ERROR).
        if id % 4 == 3 || (id % 4 == 1 && !self.streams.contains_key(&id)) {
            self.fail(code::STREAM_STATE);
            return false;
        }
        if id % 4 == 0 && !self.streams.contains_key(&id) {
            let idx = id / 4;
            if idx < self.bidi_next {
                // A late retransmit for a stream we already finished.
                return false;
            }
            if idx >= self.bidi_limit {
                // Past the MAX_STREAMS we granted.
                self.fail(code::STREAM_LIMIT);
                return false;
            }
            let send_max = self.send_limit(id);
            for g in self.bidi_next..idx {
                self.streams
                    .insert(g * 4, fresh_stream(send_max, self.stream_cap));
            }
            self.bidi_next = idx + 1;
        }
        if id % 4 == 2 && id / 4 >= MAX_UNI_CLIENT && !self.streams.contains_key(&id) {
            self.fail(code::STREAM_LIMIT);
            return false;
        }
        true
    }

    /// Buffer stream bytes and hand a contiguous prefix to the application.
    /// Never waits on the application: a full channel leaves the bytes in
    /// `recv_buf` so the connection loop can still send and run loss recovery.
    pub(crate) fn ingest_stream(&mut self, id: u64, offset: u64, data: Vec<u8>, fin: bool) {
        if !self.open_peer_stream(id) {
            return;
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
        // RFC 9000 4.5: no data past a known final size, a FIN may not move
        // it, and it may not end below bytes already received.
        let raw_end = offset.saturating_add(data.len() as u64);
        let bad_final = match st.final_size {
            Some(f) => raw_end > f || (fin && raw_end != f),
            None => fin && raw_end < st.recv_hi,
        };
        if bad_final {
            self.fail(code::FINAL_SIZE);
            return;
        }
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
        if fin {
            st.final_size = Some(raw_end);
        }
        if st.discard {
            // Nobody reads it: count the new bytes and give their credit
            // back at once. recv_off follows recv_hi, so a later retransmit
            // of anything up to here is trimmed and never counted again.
            self.data_recvd += fresh;
            st.recv_hi = st.recv_hi.max(end);
            let n = st.recv_hi - st.recv_off;
            st.recv_off = st.recv_hi;
            self.note_delivered(n);
            return;
        }
        // Ranges not yet delivered are kept merged and disjoint, so ordinary
        // reordering leaves only a few. In-order data is always taken.
        let cap = if offset > st.recv_off {
            if self.authed {
                MAX_OOO_CHUNKS_AUTHED
            } else {
                MAX_OOO_CHUNKS_PREAUTH
            }
        } else {
            usize::MAX
        };
        match insert_range(&mut st.recv_buf, offset, data, fin, cap) {
            Insert::Dup => return,
            Insert::Added => {}
            Insert::Overflow => {
                // More holes than any sane path: close instead of dropping
                // a range whose packet is already acknowledged, which the
                // peer would never resend (the stream would stall forever).
                self.fail(code::FLOW_CONTROL);
                return;
            }
        }
        self.data_recvd += fresh;
        st.recv_hi = st.recv_hi.max(end);
        self.deliver_ready(id);
    }

    /// Hand the contiguous prefix of a stream to the application. Room in
    /// the channel is checked first, so a full channel leaves recv_buf as
    /// it is: no bytes are moved or copied until they can go.
    fn deliver_ready(&mut self, id: u64) {
        let ready = self
            .streams
            .get(&id)
            .and_then(|st| st.recv_buf.first().map(|c| c.0 == st.recv_off))
            .unwrap_or(false);
        if !ready {
            return;
        }
        let announced = self.announced.contains(&id);
        if announced {
            if let Some(tx) = self.stream_tx.get(&id) {
                if tx.capacity() == 0 && !tx.is_closed() {
                    return;
                }
            }
        } else if self.app_ingress.capacity() == 0 {
            return;
        }
        let (deliver, fin_now) = {
            let st = self.streams.get_mut(&id).unwrap();
            let mut deliver: Vec<u8> = Vec::new();
            let mut fin_now = false;
            while st.recv_buf.first().map(|c| c.0 == st.recv_off) == Some(true) {
                let (_, d, f) = st.recv_buf.remove(0);
                st.recv_off += d.len() as u64;
                if deliver.is_empty() {
                    deliver = d;
                } else {
                    deliver.extend_from_slice(&d);
                }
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
        if !announced {
            let (tx, rx) = mpsc::channel(64);
            let backlog = Arc::new(Backlog::default());
            let out = StreamOut {
                id,
                recv: rx,
                backlog: Arc::clone(&backlog),
            };
            let kind = if id % 4 == 0 {
                Ingress::Bidi(out)
            } else {
                Ingress::Uni(out)
            };
            // The receiver must be handed to the app before data.
            if self.app_ingress.try_send(kind).is_err() {
                self.rewind_deliver(id, deliver, fin_now);
                return;
            }
            self.announced.insert(id);
            self.stream_tx.insert(id, tx);
            self.backlogs.insert(id, backlog);
        }
        let n = deliver.len() as u64;
        let sent = match self.stream_tx.get(&id) {
            Some(tx) => tx.try_send(BytesIn {
                data: deliver,
                fin: fin_now,
            }),
            None => {
                // Read side already given up (abort or reset): discard, but
                // give the flow-control credit back.
                self.note_delivered(n);
                return;
            }
        };
        match sent {
            Ok(()) => {
                self.note_delivered(n);
                self.slide_stream(id);
            }
            Err(TrySendError::Full(b)) => {
                self.rewind_deliver(id, b.data, b.fin);
            }
            // The application dropped the stream: nobody will read it again.
            // Keeping the bytes would hold their credit (and the stream)
            // forever and retry them on every loop. Discard instead; a bidi
            // stream also asks the peer to stop. A uni one (an HTTP/3
            // control stream) must not be stopped, so it is only drained.
            Err(TrySendError::Closed(_)) => {
                self.note_delivered(n);
                self.discard_recv(id, id % 4 == 0);
            }
        }
    }

    fn rewind_deliver(&mut self, id: u64, data: Vec<u8>, fin: bool) {
        let Some(st) = self.streams.get_mut(&id) else {
            return;
        };
        let n = data.len() as u64;
        st.recv_off = st.recv_off.saturating_sub(n);
        if fin {
            st.fin_recv = false;
        }
        if !data.is_empty() || fin {
            st.recv_buf.insert(0, (st.recv_off, data, fin));
        }
    }

    /// Retry deliveries that lost the race with a full application channel.
    pub(crate) fn flush_inbound(&mut self) {
        let ids: Vec<u64> = self
            .streams
            .iter()
            .filter(|(_, st)| st.recv_buf.first().map(|c| c.0 == st.recv_off) == Some(true))
            .map(|(id, _)| *id)
            .collect();
        for id in ids {
            self.deliver_ready(id);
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
        // RESET_STREAM opens a stream like STREAM does (RFC 9000 3.2): its
        // final size counts against flow control even if no data arrived.
        if !self.open_peer_stream(id) {
            return;
        }
        let send_max = self.send_limit(id);
        let stream_cap = self.stream_cap;
        let st = self
            .streams
            .entry(id)
            .or_insert_with(|| fresh_stream(send_max, stream_cap));
        if final_size < st.recv_hi || st.final_size.is_some_and(|f| f != final_size) {
            self.fail(code::FINAL_SIZE);
            return;
        }
        let extra = final_size - st.recv_hi;
        if final_size > st.recv_max || self.data_recvd.saturating_add(extra) > self.max_data_local {
            self.fail(code::FLOW_CONTROL);
            return;
        }
        st.final_size = Some(final_size);
        st.recv_hi = final_size;
        self.data_recvd += extra;
        let announced = self.announced.contains(&id);
        // Everything up to the final size is given back: buffered bytes,
        // holes, and bytes that never arrived (the peer counts them sent).
        self.discard_recv(id, false);
        if id % 4 == 0 && !announced {
            // The application never saw it, so nothing would ever end our
            // side and the stream could not be reaped.
            self.reset_send(id);
        }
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
    /// Abandon a stream both ways. The receive side waits for the peer's
    /// RESET_STREAM (or FIN) to learn the final size; until then late bytes
    /// are counted and credited as they arrive.
    pub(crate) fn abort_stream(&mut self, id: u64) {
        self.reset_send(id);
        self.discard_recv(id, true);
    }

    /// The application is done with a stream. A send side it never ended
    /// is reset; data and a FIN it already handed over are kept. Anything
    /// still to be read is discarded.
    pub(crate) fn finish_stream(&mut self, id: u64) {
        if self.streams.get(&id).is_some_and(|s| !s.fin_sent) {
            self.reset_send(id);
        }
        self.discard_recv(id, id % 4 == 0);
    }

    /// Stop reading a stream: drop what is buffered and give back the
    /// credit of every byte counted so far (recv_hi), holes included, so
    /// the connection window does not shrink. Idempotent: recv_off is moved
    /// to recv_hi, so nothing is ever credited twice.
    fn discard_recv(&mut self, id: u64, stop_sending: bool) {
        let Some(st) = self.streams.get_mut(&id) else {
            return;
        };
        if !st.discard {
            st.discard = true;
            if stop_sending && st.final_size.is_none() {
                self.sendq.push_back(Frame::StopSending { id });
            }
        }
        st.recv_buf.clear();
        let n = st.recv_hi.saturating_sub(st.recv_off);
        st.recv_off = st.recv_hi;
        self.stream_tx.remove(&id);
        self.note_delivered(n);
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
            .filter(|(id, st)| {
                // Read side done: the final size is known (FIN or
                // RESET_STREAM) and every byte up to it delivered or
                // credited. An aborted stream waits for the peer's reset.
                **id % 4 == 0
                    && st.final_size == Some(st.recv_off)
                    && st.recv_buf.is_empty()
                    && st.fin_sent
            })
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
        // Before /auth the budget is the small pre-auth one, so reaping
        // cannot lift it.
        let budget = if self.authed {
            MAX_BIDI
        } else {
            MAX_BIDI_PREAUTH
        };
        let limit = self.bidi_reaped + budget;
        if limit > self.bidi_limit {
            self.bidi_limit = limit;
            self.sendq.push_back(Frame::MaxStreamsBidi(limit));
        }
    }

    /// Hy2 /auth succeeded: charge everything the connection holds to its
    /// final pool and give the pre-auth pool back what it was charged. The
    /// new charge is made first, so a failure leaves the old one intact and
    /// the connection is closed (the final pool has no room for it).
    pub(crate) fn promote(&mut self) {
        let Some(pool) = self.auth_pool.take() else {
            return;
        };
        let recv = match &self.recv_credit {
            Some(c) if c.bytes() > 0 => match pool.reserve(c.bytes()) {
                Some(r) => Some(r),
                None => return self.fail(code::REFUSED),
            },
            Some(_) => Some(pool.reservation()),
            None => None,
        };
        let tx = pool.reservation();
        if !tx.grow(self.tx_credit.bytes()) {
            return self.fail(code::REFUSED);
        }
        // Replacing drops the old reservations, which uncharge the old pool.
        self.recv_credit = recv;
        self.tx_credit = tx;
        self.window_cap = pool.window_cap();
        self.stream_cap = pool.stream_cap();
        self.pool = pool;
        self.authed = true;
        // The handshake advertised only MAX_BIDI_PREAUTH streams; an
        // authenticated client gets the full budget now.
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

    /// Process one ACK frame. `ranges` are (low, high), highest first.
    /// Sent packets and ranges are both ordered, so matching them is one
    /// pass (two pointers) instead of every packet against every range.
    pub(crate) fn on_ack(&mut self, level: Level, ranges: &[(u64, u64)], delay: u64) {
        let now = Instant::now();
        let Some(&(_, largest)) = ranges.first() else {
            return;
        };
        // RFC 9000 13.1: acknowledging a packet we never sent.
        if largest >= self.spaces[level as usize].next_pn {
            self.fail(code::PROTOCOL);
            return;
        }
        let mut asc: Vec<(u64, u64)> = ranges.to_vec();
        asc.sort_unstable_by_key(|r| r.0);
        if level == Level::App && !self.recent_lost.is_empty() {
            let mut distance = 0u64;
            let mut took = Duration::ZERO;
            let mut spurious = 0u64;
            self.recent_lost.retain(|&(pn, at_largest, sent_at)| {
                let acked = asc.iter().any(|&(lo, hi)| pn >= lo && pn <= hi);
                if acked {
                    spurious += 1;
                    distance = distance.max(at_largest.saturating_sub(pn));
                    took = took.max(now.saturating_duration_since(sent_at));
                }
                !acked
            });
            if spurious > 0 {
                self.spurious_pkts += spurious;
                self.reordering
                    .on_spurious(distance, took, now, self.rtt.smoothed);
            }
        }
        let prior_in_flight = self.in_flight;
        let mut acked: Vec<(u64, u64)> = Vec::new();
        let mut released = 0usize;
        let mut largest_newly: Option<(u64, Instant, bool)> = None;
        let mut any_eliciting = false;
        let mut k = 0usize;
        let space = &mut self.spaces[level as usize];
        let mut keep = VecDeque::with_capacity(space.sent.len());
        for s in space.sent.drain(..) {
            while k < asc.len() && asc[k].1 < s.pn {
                k += 1;
            }
            let hit = k < asc.len() && s.pn >= asc[k].0 && s.pn <= asc[k].1;
            if !hit {
                keep.push_back(s);
                continue;
            }
            if s.eliciting {
                self.in_flight = self.in_flight.saturating_sub(s.size);
                acked.push((s.pn, s.size as u64));
                any_eliciting = true;
            }
            released += held_bytes(&s.frames);
            if s.pn == largest {
                largest_newly = Some((s.pn, s.at, s.eliciting));
            }
        }
        space.sent = keep;
        self.tx_credit.release(released);
        if largest_newly.is_none() && acked.is_empty() {
            return;
        }
        if !space.has_ack || largest > space.largest_acked {
            space.largest_acked = largest;
            space.has_ack = true;
        }
        // RFC 9002 5.1: sample RTT only when the largest acknowledged is
        // newly acknowledged and something ack-eliciting was acked.
        if let Some((_, at, _)) = largest_newly {
            if any_eliciting {
                let latest = now.saturating_duration_since(at);
                let ack_delay = if level == Level::App {
                    Duration::from_micros(delay.saturating_mul(1u64 << self.peer_ack_exp.min(20)))
                } else {
                    Duration::ZERO
                };
                let cap = matches!(self.hs, Hs::Done).then_some(self.peer_max_ack_delay);
                if !latest.is_zero() {
                    self.rtt.update(latest, ack_delay, cap);
                }
            }
        }
        // RFC 9002 6.2.1: an ACK resets the backoff (the server has no
        // address-validation exception to apply here).
        self.pto_count = 0;
        let lost = self.declare_lost(level, now);
        if level == Level::App {
            let min_rtt = self.rtt.has_sample.then_some(self.rtt.min);
            // Reordering seen: size the window for the slow packets (3/4 of
            // the slowest late-acked one), not the ones that overtook.
            self.cc
                .set_rtt_floor(self.reordering.slow_rtt.mul_f64(0.75));
            self.cc
                .on_congestion_event(prior_in_flight, now, &acked, &lost, min_rtt);
        }
    }

    /// Declare packets lost by the packet or time threshold and requeue
    /// their frames. Returns (pn, size) of lost ack-eliciting packets.
    fn declare_lost(&mut self, level: Level, now: Instant) -> Vec<(u64, u64)> {
        let delay = self.reordering.loss_delay(&self.rtt);
        let threshold = self.reordering.packets;
        let (lost, loss_time) = {
            let space = &mut self.spaces[level as usize];
            if !space.has_ack {
                return Vec::new();
            }
            detect_lost(&mut space.sent, space.largest_acked, now, delay, threshold)
        };
        self.spaces[level as usize].loss_time = loss_time;
        let mut out = Vec::new();
        for pkt in lost {
            if pkt.eliciting {
                self.in_flight = self.in_flight.saturating_sub(pkt.size);
                out.push((pkt.pn, pkt.size as u64));
                if level == Level::App {
                    self.lost_pkts += 1;
                    if self.recent_lost.len() >= RECENT_LOST {
                        self.recent_lost.pop_front();
                    }
                    let largest = self.spaces[2].largest_acked;
                    self.recent_lost.push_back((pkt.pn, largest, pkt.at));
                }
            }
            self.tx_credit.release(held_bytes(&pkt.frames));
            self.requeue(level, pkt.frames);
        }
        out
    }

    /// Stop all loss recovery in a packet number space (keys discarded).
    pub(crate) fn discard_space(&mut self, level: Level) {
        let space = &mut self.spaces[level as usize];
        let mut gone = 0usize;
        for s in space.sent.drain(..) {
            if s.eliciting {
                gone += s.size;
            }
        }
        space.loss_time = None;
        space.last_eliciting_at = None;
        space.probe_ping = false;
        space.crypto_off_sent = space.crypto_out.len();
        // RFC 9001 4.9: the keys go too (L3). Later packets at this level
        // are skipped without stopping the rest of their datagram.
        space.keys = None;
        space.ack_pending = false;
        space.ack_deadline = None;
        match level {
            Level::Initial => self.server_in_keys = None,
            Level::Handshake => self.server_hs_keys = None,
            Level::App => {}
        }
        self.in_flight = self.in_flight.saturating_sub(gone);
        // RFC 9002 6.2.1: discarding keys resets the PTO backoff.
        self.pto_count = 0;
    }

    /// Follow the peer to a new address. A new IP is a new path: the
    /// congestion and RTT state of the old one do not apply (RFC 9000 9.4).
    fn migrate(&mut self, to: SocketAddr) {
        ::log::debug!("quic peer moved {} -> {to}", self.peer);
        let new_ip = to.ip() != self.peer.ip();
        self.peer = to;
        if new_ip {
            let now = Instant::now();
            self.cc = Bbr::new(now);
            self.rtt = RttEstimate::new();
            self.reordering = Reordering::new();
            self.egress_pacer = Pacer::new();
            self.pto_count = 0;
            // Probe the new path; its PATH_RESPONSE is not required, but it
            // gives an RTT sample and keeps a NAT binding open.
            let mut d = [0u8; 8];
            d.copy_from_slice(&crate::util::random::<8>());
            self.sendq.push_front(Frame::PathChallenge(d));
        }
    }

    /// Earliest PTO deadline and its space (RFC 9002 A.8
    /// GetPtoTimeAndSpace). The App space waits for the handshake.
    fn pto_deadline(&self) -> Option<(Instant, Level)> {
        let mut best: Option<(Instant, Level)> = None;
        for level in [Level::Initial, Level::Handshake, Level::App] {
            let space = &self.spaces[level as usize];
            if level == Level::App && !matches!(self.hs, Hs::Done) {
                continue;
            }
            if !space.has_eliciting_in_flight() {
                continue;
            }
            let Some(at) = space.last_eliciting_at else {
                continue;
            };
            let max_ack = if level == Level::App {
                self.peer_max_ack_delay
            } else {
                Duration::ZERO
            };
            let t = at + pto_duration(&self.rtt, self.pto_count, max_ack);
            if best.map(|b| t < b.0).unwrap_or(true) {
                best = Some((t, level));
            }
        }
        best
    }

    fn loss_deadline(&self) -> Option<(Instant, Level)> {
        let mut best: Option<(Instant, Level)> = None;
        for level in [Level::Initial, Level::Handshake, Level::App] {
            if let Some(t) = self.spaces[level as usize].loss_time {
                if best.map(|b| t < b.0).unwrap_or(true) {
                    best = Some((t, level));
                }
            }
        }
        best
    }

    /// When the connection next needs to run without input: a loss timer,
    /// a PTO, a delayed ACK, or the end of the closing period.
    pub(crate) fn next_timeout(&self) -> Option<Instant> {
        if self.close_code.is_some() {
            return self.close_until;
        }
        let mut t = self
            .loss_deadline()
            .map(|l| l.0)
            .or_else(|| self.pto_deadline().map(|p| p.0));
        for s in &self.spaces {
            if let Some(d) = s.ack_deadline {
                t = Some(t.map_or(d, |x| x.min(d)));
            }
        }
        t
    }

    /// RFC 9002 6.1.2 / 6.2: run an expired loss timer, else an expired PTO.
    /// A PTO sends one or two probes carrying the oldest unacknowledged data
    /// (quic-go QueueProbePacket); the packets stay counted as sent but not
    /// as lost, so the congestion controller does not react.
    pub(crate) fn on_timers(&mut self, now: Instant) {
        for s in &mut self.spaces {
            s.ack_timer(now);
        }
        if let Some((t, level)) = self.loss_deadline() {
            if now >= t {
                let prior = self.in_flight;
                let lost = self.declare_lost(level, now);
                if level == Level::App && !lost.is_empty() {
                    let min_rtt = self.rtt.has_sample.then_some(self.rtt.min);
                    self.cc.on_congestion_event(prior, now, &[], &lost, min_rtt);
                }
            }
            return;
        }
        let Some((t, level)) = self.pto_deadline() else {
            return;
        };
        if now < t {
            return;
        }
        self.pto_count = self.pto_count.saturating_add(1);
        let mut probes = 0;
        let mut frames_out = Vec::new();
        {
            let space = &mut self.spaces[level as usize];
            let mut keep = VecDeque::with_capacity(space.sent.len());
            while let Some(pkt) = space.sent.pop_front() {
                if probes < 2 && pkt.eliciting {
                    probes += 1;
                    frames_out.push(pkt);
                } else {
                    keep.push_back(pkt);
                }
            }
            space.sent = keep;
        }
        for pkt in frames_out {
            self.in_flight = self.in_flight.saturating_sub(pkt.size);
            self.tx_credit.release(held_bytes(&pkt.frames));
            self.requeue(level, pkt.frames);
        }
        if level == Level::App {
            self.sendq.push_front(Frame::Ping);
            self.pto_probe = true;
        } else {
            self.spaces[level as usize].probe_ping = true;
        }
        // The deadline restarts from the probe's send time.
        self.spaces[level as usize].last_eliciting_at = Some(now);
    }

    fn requeue(&mut self, level: Level, frames: Vec<Frame>) {
        for f in frames.into_iter().rev() {
            match f {
                // PATH_RESPONSE is never retransmitted (RFC 9000 13.3).
                Frame::Ack { .. } | Frame::Padding | Frame::PathResponse(_) => {}
                Frame::HandshakeDone => self.handshake_done_sent = false,
                // Data of a stream we reset is not sent again (RFC 9000 3.1).
                Frame::Stream { id, .. } if self.streams.get(&id).is_some_and(|s| s.stopped) => {}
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
        if crate::util::pool_log()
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
                "sendq {} in_flight {} cwnd {} peer_sent {} pto {} share {} brutal {} bbr_bw {:.0} tokens {:.0} wait_ms {} lost {} spurious {} reorder_thr {}/{}e/{}ms srtt_ms {} min_ms {} latest_ms {}",
                self.sendq.len(),
                self.in_flight,
                self.cwnd(),
                self.peer_data_sent,
                self.pto_count,
                rate,
                self.brutal.as_ref().map(|b| b.rate).unwrap_or(0.0),
                self.cc.bandwidth() as f64,
                self.egress_pacer.budget(rate, now),
                wait,
                self.lost_pkts,
                self.spurious_pkts,
                self.reordering.packets,
                self.reordering.time_eighths,
                self.reordering.slow_rtt.as_millis(),
                self.rtt.smoothed.as_millis(),
                self.rtt.min.as_millis(),
                self.rtt.latest.as_millis()
            );
        }
        self.pace_wait = None;
        self.reap_streams();
        self.on_timers(now);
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

    /// Close with an application error code. The client sees the code as the
    /// peer's, not a transport error (hysteria clients log it verbatim).
    pub(crate) fn fail_app(&mut self, code: u64) {
        if self.close_code.is_none() && !self.closed {
            ::log::info!("quic close app {code:#x} to {}", self.peer);
            self.close_code = Some(code);
            self.close_app = true;
        }
    }

    fn closing_output(&mut self, code: u64, now: Instant, out: &mut Vec<Vec<u8>>) {
        if self.close_until.is_none() {
            let frames = [Frame::Close {
                code,
                app: self.close_app,
            }];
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
            protect_long(
                &keys,
                tb,
                &self.peer_cid,
                self.scid.as_slice(),
                &[],
                pn,
                2,
                &payload,
            )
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
            if let Some(ack) = self.spaces[level as usize].ack_frame(now) {
                frames.push(ack);
                self.spaces[level as usize].ack_sent();
            }
        } else if level == Level::App
            && self.spaces[2].ack_deadline.is_some()
            && !self.sendq.is_empty()
        {
            // Data is going out anyway: piggyback the delayed ACK.
            if let Some(ack) = self.spaces[2].ack_frame(now) {
                frames.push(ack);
                self.spaces[2].ack_sent();
            }
        }
        if level != Level::App && std::mem::take(&mut self.spaces[level as usize].probe_ping) {
            frames.push(Frame::Ping);
        }
        // CRYPTO still queued.
        let space_off = self.spaces[level as usize].crypto_off_sent;
        // Copy only the slice going into this packet (L3), not the buffer.
        let crypto_len = self.spaces[level as usize].crypto_out.len();
        if space_off < crypto_len {
            let take = (crypto_len - space_off).min(1000);
            frames.push(Frame::Crypto {
                offset: space_off as u64,
                data: self.spaces[level as usize].crypto_out[space_off..space_off + take].to_vec(),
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
            // New connection-level bytes already in this packet.
            let mut pkt_fresh = 0u64;
            while looked < 32 && budget > 32 {
                let Some(f) = self.sendq.pop_front() else {
                    break;
                };
                looked += 1;
                if !self.frame_within_window(&f, pkt_fresh) {
                    deferred.push(f);
                    continue;
                }

                let need = match &f {
                    Frame::Stream { data, .. } => data.len() + 16,
                    Frame::Datagram(d) => d.len() + 8,
                    _ => 8,
                };
                // A DATAGRAM cannot be split. One that can never fit the
                // packet budget is dropped (M8) instead of sealing a packet
                // larger than the 1350-byte max_udp_payload we advertise.
                if matches!(f, Frame::Datagram(_)) && need > 1100 {
                    ::log::debug!("quic drop oversize datagram ({need} bytes)");
                    continue;
                }
                if need > budget && !frames.is_empty() {
                    deferred.push(f);
                    break;
                }
                // M11: bytes kept for retransmission are charged to the
                // pool. Without budget, new data waits (ACKs and control
                // frames still go) unless nothing is in flight: an empty
                // pipe always makes progress, uncharged.
                let hold = held_bytes(std::slice::from_ref(&f));
                if hold > 0 && !self.tx_credit.grow(hold) && self.in_flight > 0 {
                    deferred.push(f);
                    break;
                }
                budget = budget.saturating_sub(need);
                pkt_fresh += self.fresh_bytes(&f);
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
            self.tx_credit.release(held_bytes(&rest));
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
            if level == Level::App {
                self.cc
                    .on_sent(now, self.in_flight, pn, pkt.len(), eliciting);
            }
            if eliciting {
                self.spaces[level as usize].last_eliciting_at = Some(now);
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
                // Moved, not cloned: every sent byte used to be copied once
                // more here just to be kept for retransmission.
                frames,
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
        self.tx_credit.release(held_bytes(&frames));
        for f in frames.into_iter().rev() {
            match f {
                Frame::Ack { .. } | Frame::Padding | Frame::Crypto { .. } => {}
                Frame::HandshakeDone => self.handshake_done_sent = false,
                other => self.sendq.push_front(other),
            }
        }
    }

    /// Connection flow-control bytes this frame adds. The peer counts the
    /// highest offset per stream, so a frame past a gap charges the gap too
    /// (counting from `offset` let a later frame overtake a deferred one
    /// and overrun MAX_DATA: hysteria's FLOW_CONTROL_ERROR).
    fn fresh_bytes(&self, f: &Frame) -> u64 {
        let Frame::Stream {
            id, offset, data, ..
        } = f
        else {
            return 0;
        };
        let new_end = offset.saturating_add(data.len() as u64);
        let already = self.streams.get(id).map(|s| s.sent_hi).unwrap_or(0);
        new_end.saturating_sub(already)
    }

    fn frame_within_window(&self, f: &Frame, pkt_fresh: u64) -> bool {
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
        let fresh = self.fresh_bytes(f);
        self.peer_data_sent
            .saturating_add(pkt_fresh)
            .saturating_add(fresh)
            <= self.peer_max_data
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
            conn.spaces[2].note_recv(i, true, false, Instant::now());
            let _ = conn.drain_output();
        }
        assert!(
            conn.in_flight < conn.cwnd() / 2,
            "pure ACKs filled the window: in_flight {} cwnd {}",
            conn.in_flight,
            conn.cwnd()
        );
        conn.enqueue_stream(0, b"response".to_vec(), false);
        let pkts = conn.drain_output();
        assert!(
            !pkts.is_empty(),
            "stream frame stayed queued, in_flight {} cwnd {}",
            conn.in_flight,
            conn.cwnd()
        );
        assert!(conn.in_flight > 0);
        assert!(conn.in_flight <= conn.cwnd());
    }

    #[test]
    fn queued_datagrams_are_capped_and_drop_the_newest() {
        let mut conn = app_conn();
        for i in 0..super::MAX_QUEUED_DATAGRAMS {
            assert!(conn.enqueue_datagram(vec![i as u8; 100]));
        }
        assert!(!conn.enqueue_datagram(vec![0xee; 100]));
        assert!(!conn.enqueue_datagram(vec![0xef; 100]));
        assert_eq!(conn.dropped_datagrams, 2);
        let queued = conn
            .sendq
            .iter()
            .filter(|f| matches!(f, Frame::Datagram(_)))
            .count();
        assert_eq!(queued, super::MAX_QUEUED_DATAGRAMS);
        // The oldest are kept: the head is still the first one queued.
        assert!(matches!(conn.sendq.front(), Some(Frame::Datagram(d)) if d[0] == 0));
        // Once the connection drains, datagrams are accepted again.
        let _ = conn.drain_output();
        assert!(conn.sendq.len() < super::MAX_QUEUED_DATAGRAMS);
        assert!(conn.enqueue_datagram(vec![1; 100]));
    }

    #[test]
    fn stream_frames_alone_never_refuse_a_datagram() {
        let mut conn = app_conn();
        for i in 0..(super::MAX_QUEUED_DATAGRAMS as u64 * 2) {
            conn.sendq.push_back(Frame::Stream {
                id: 0,
                offset: i * 10,
                data: vec![0; 10],
                fin: false,
            });
        }
        assert!(conn.enqueue_datagram(vec![1; 100]));
        assert_eq!(conn.dropped_datagrams, 0);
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
        conn.cwnd_cap = Some(100);
        conn.in_flight = 10_000;
        conn.enqueue_stream(0, b"response-body-that-must-wait".to_vec(), false);
        conn.spaces[2].note_recv(1, true, true, Instant::now());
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
        conn.cwnd_cap = Some(0);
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
        conn.cwnd_cap = Some(2400);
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
        // These cover the authenticated budget (MAX_BIDI).
        let (mut conn, mut rx) = app_conn_held();
        conn.authed = true;
        conn.bidi_limit = super::MAX_BIDI;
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
    fn reset_streams_are_reaped_and_credit_keeps_flowing() {
        // These cover the authenticated budget (MAX_BIDI).
        let (mut conn, _rx) = app_conn_held();
        conn.authed = true;
        conn.bidi_limit = super::MAX_BIDI;
        conn.max_data_local = 1 << 30;
        // Client resets every stream (browser tab closed / dial aborted) well
        // past the initial grant; the server never sends a FIN of its own
        // except through abort_stream.
        for i in 0..(3 * super::MAX_BIDI) {
            let id = i * 4;
            conn.ingest_stream(id, 0, b"req".to_vec(), false);
            assert!(!conn.closed, "stream {id} was refused");
            conn.on_reset_stream(id, 3);
            conn.abort_stream(id);
            let _ = conn.drain_output();
            let _ = conn.drain_output();
            conn.in_flight = 0;
        }
        assert!(conn.streams.len() <= 2, "reset streams were kept");
        assert!(conn.bidi_limit >= 3 * super::MAX_BIDI);
    }

    #[test]
    fn more_than_max_bidi_open_at_once_is_refused() {
        // These cover the authenticated budget (MAX_BIDI).
        let (mut conn, _rx) = app_conn_held();
        conn.authed = true;
        conn.bidi_limit = super::MAX_BIDI;
        conn.max_data_local = 1 << 30;
        conn.ingest_stream(super::MAX_BIDI * 4, 0, b"x".to_vec(), false);
        assert_eq!(conn.close_code, Some(super::code::STREAM_LIMIT));
    }

    #[test]
    fn fail_app_closes_with_an_application_error_and_rx_stamp_follows_input() {
        let (mut conn, _rx) = app_conn_held();
        assert!(!conn.close_app);
        conn.fail_app(0x107);
        assert_eq!(conn.close_code, Some(0x107));
        assert!(conn.close_app);
        // The first close wins; a later transport error does not rewrite it.
        conn.fail(super::code::PROTOCOL);
        assert_eq!(conn.close_code, Some(0x107));
        let out = conn.drain_output();
        assert!(!out.is_empty(), "no CONNECTION_CLOSE was emitted");
        let (mut conn, _rx) = app_conn_held();
        conn.fail(super::code::NO_ERROR);
        assert!(!conn.close_app);
    }

    #[test]
    fn stop_sending_drops_queued_data_and_resets() {
        let (mut conn, _rx) = app_conn_held();
        conn.max_data_local = 1 << 20;
        conn.ingest_stream(4, 0, b"req".to_vec(), false);
        conn.in_flight = 1_000_000;
        conn.cwnd_cap = Some(100);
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
        assert!(matches!(
            frames[0],
            Frame::Close {
                code: 0x0a,
                app: false
            }
        ));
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
        conn.authed = true;
        conn.bidi_limit = super::MAX_BIDI;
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
        // The final size is not known until the client answers.
        assert!(conn.streams.contains_key(&0), "reaped before the reset");
        conn.on_reset_stream(0, 3);
        assert!(!conn.closed);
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

    #[test]
    fn connection_flow_control_counts_the_highest_offset() {
        let mut conn = app_conn();
        conn.peer_max_data = 1500;
        // Stream 0: 1000 bytes then 82. The first does not fit after
        // stream 4 takes 1000; the small one behind it must not overtake it.
        conn.enqueue_stream(4, vec![1u8; 1000], false);
        conn.enqueue_stream(0, vec![2u8; 1000], false);
        conn.enqueue_stream(0, vec![3u8; 82], false);
        for _ in 0..4 {
            let _ = conn.drain_output();
        }
        assert!(
            conn.peer_data_sent <= conn.peer_max_data,
            "sent {} past MAX_DATA {}",
            conn.peer_data_sent,
            conn.peer_max_data
        );
    }

    #[test]
    fn pto_requeues_the_oldest_and_backs_off_without_a_cap_at_500ms() {
        let mut conn = app_conn();
        conn.enqueue_stream(4, vec![1u8; 3000], false);
        let pkts = conn.drain_output();
        assert!(pkts.len() >= 3);
        let deadline = conn.next_timeout().expect("PTO armed");
        // Initial RTT 333 ms: PTO is about 1 s, not clamped to 500 ms.
        assert!(deadline > Instant::now() + Duration::from_millis(600));
        conn.on_timers(deadline);
        assert_eq!(conn.pto_count, 1);
        assert!(conn.pto_probe);
        let n = conn
            .sendq
            .iter()
            .filter(|f| matches!(f, Frame::Stream { .. }))
            .count();
        assert_eq!(n, 2, "a PTO resends the two oldest packets");
        let d2 = conn.next_timeout().unwrap();
        assert!(
            d2 >= deadline + Duration::from_millis(1500),
            "backoff doubles"
        );
    }

    #[test]
    fn ack_of_an_unsent_packet_closes_the_connection() {
        let mut conn = app_conn();
        conn.on_ack(super::Level::App, &[(5, 9)], 0);
        assert_eq!(conn.close_code, Some(super::code::PROTOCOL));
    }

    fn promotable() -> (Conn, std::sync::Arc<Pool>, std::sync::Arc<Pool>) {
        let (ingress, _rx) = mpsc::channel(4);
        let pre = Pool::new(1024 * 1024);
        let fin = Pool::new(1024 * 1024);
        let mut conn = Conn::new(
            "127.0.0.1:1".parse().unwrap(),
            Cid::new(&[9, 9, 9, 9, 9, 9, 9, 9]).unwrap(),
            Vec::new(),
            ingress,
            std::sync::Arc::clone(&pre),
            Bandwidth::new(1_000_000, 1_000_000),
        );
        conn.auth_pool = Some(std::sync::Arc::clone(&fin));
        conn.on_established();
        (conn, pre, fin)
    }

    #[test]
    fn preauth_bidi_streams_are_capped_at_16_and_promote_raises_them_to_1024() {
        let (mut conn, _pre, _fin) = promotable();
        conn.max_data_local = 1 << 30;
        assert_eq!(conn.bidi_limit, super::MAX_BIDI_PREAUTH);
        assert_eq!(super::MAX_BIDI_PREAUTH, 16);
        // Stream index 15 (id 60) is the last one allowed before /auth.
        conn.ingest_stream(15 * 4, 0, b"auth".to_vec(), false);
        assert!(conn.close_code.is_none());
        assert!(
            !conn
                .sendq
                .iter()
                .any(|f| matches!(f, Frame::MaxStreamsBidi(_))),
            "nothing raised the pre-auth limit"
        );
        // Finishing streams before /auth must not lift it to MAX_BIDI either.
        conn.ingest_stream(0, 0, b"".to_vec(), true);
        conn.enqueue_stream(0, b"".to_vec(), true);
        conn.reap_streams();
        assert!(
            conn.bidi_limit <= super::MAX_BIDI_PREAUTH + 1,
            "{}",
            conn.bidi_limit
        );
        conn.promote();
        assert!(conn.authed);
        assert_eq!(conn.bidi_limit, super::MAX_BIDI);
        assert!(conn
            .sendq
            .iter()
            .any(|f| matches!(f, Frame::MaxStreamsBidi(n) if *n == super::MAX_BIDI)));
        // After /auth stream index 1023 is accepted ...
        conn.ingest_stream(1023 * 4, 0, b"x".to_vec(), false);
        assert!(conn.close_code.is_none());
        // ... and 1024 is not.
        conn.ingest_stream(1024 * 4, 0, b"x".to_vec(), false);
        assert_eq!(conn.close_code, Some(super::code::STREAM_LIMIT));

        // Before /auth, stream index 16 is refused.
        let (mut conn, _pre, _fin) = promotable();
        conn.max_data_local = 1 << 30;
        conn.ingest_stream(16 * 4, 0, b"x".to_vec(), false);
        assert_eq!(conn.close_code, Some(super::code::STREAM_LIMIT));
    }

    #[test]
    fn handshake_advertises_the_preauth_bidi_limit() {
        let tp =
            crate::quic::crypto_keys::server_params(&[1u8; 8], None, &[2u8; 8], 1 << 20, 1 << 16);
        let mut buf = &tp[..];
        let mut bidi = None;
        while !buf.is_empty() {
            let (id, n1) = crate::util::varint_parse(buf).unwrap();
            let (len, n2) = crate::util::varint_parse(&buf[n1..]).unwrap();
            let start = n1 + n2;
            if id == 0x08 {
                bidi = Some(crate::util::varint_parse(&buf[start..]).unwrap().0);
            }
            buf = &buf[start + len as usize..];
        }
        assert_eq!(bidi, Some(super::MAX_BIDI_PREAUTH));
    }

    #[test]
    fn promote_moves_every_charge_from_the_preauth_pool_to_the_final_pool() {
        let (mut conn, pre, fin) = promotable();
        assert!(conn.tx_credit.grow(3000));
        let recv = conn.recv_credit.as_ref().unwrap().bytes();
        assert!(recv > 0);
        assert_eq!(pre.used(), recv + 3000);
        assert_eq!(fin.used(), 0);
        conn.promote();
        assert_eq!(pre.used(), 0, "the pre-auth pool is given everything back");
        assert_eq!(fin.used(), recv + 3000);
        assert!(std::sync::Arc::ptr_eq(&conn.pool, &fin));
        assert!(conn.auth_pool.is_none());
        assert!(conn.close_code.is_none());
        // Later releases go to the new pool, once.
        conn.tx_credit.release(3000);
        assert_eq!(fin.used(), recv);
        conn.promote();
        assert_eq!(fin.used(), recv, "a second promote changes nothing");
        drop(conn);
        assert_eq!(fin.used(), 0);
        assert_eq!(pre.used(), 0);
    }

    #[test]
    fn promote_into_a_full_pool_closes_and_leaves_the_old_charge_to_be_released() {
        let (mut conn, pre, _fin) = promotable();
        let tiny = Pool::new(100);
        conn.auth_pool = Some(std::sync::Arc::clone(&tiny));
        let recv = conn.recv_credit.as_ref().unwrap().bytes();
        conn.promote();
        assert_eq!(conn.close_code, Some(super::code::REFUSED));
        assert_eq!(tiny.used(), 0, "nothing is half-charged");
        assert_eq!(pre.used(), recv);
        drop(conn);
        assert_eq!(pre.used(), 0, "the connection's end releases it");
    }

    #[test]
    fn held_retransmission_bytes_are_charged_to_the_pool_and_released_on_ack() {
        let mut conn = app_conn();
        let base = conn.pool.used();
        conn.enqueue_stream(4, vec![1u8; 2000], false);
        let _ = conn.drain_output();
        assert!(
            conn.pool.used() >= base + 2000,
            "held bytes are not charged"
        );
        let hi = conn.spaces[2].next_pn - 1;
        conn.on_ack(super::Level::App, &[(0, hi)], 0);
        assert_eq!(conn.pool.used(), base, "acked bytes were not released");
    }

    #[tokio::test]
    async fn a_new_source_address_moves_the_peer_and_resets_the_path() {
        let mut conn = app_conn();
        let certs = no_certs();
        let pkt = client_1rtt(&conn, 5, &[Frame::Ping]);
        let to: std::net::SocketAddr = "10.0.0.9:4444".parse().unwrap();
        conn.rtt
            .update(Duration::from_millis(5), Duration::ZERO, None);
        conn.input_from(&pkt, to, &certs).await.unwrap();
        assert_eq!(conn.peer, to);
        assert!(!conn.rtt.has_sample, "RTT of the old path was kept");
        assert!(conn
            .sendq
            .iter()
            .any(|f| matches!(f, Frame::PathChallenge(_))));
        // An older packet from yet another address does not move it back.
        let old = client_1rtt(&conn, 2, &[Frame::Ping]);
        let other: std::net::SocketAddr = "10.0.0.7:1".parse().unwrap();
        conn.input_from(&old, other, &certs).await.unwrap();
        assert_eq!(conn.peer, to);
    }

    fn tp(id: u64, val: &[u8]) -> Vec<u8> {
        let mut v = vec![id as u8, val.len() as u8];
        v.extend_from_slice(val);
        v
    }

    #[test]
    fn peer_transport_parameters_are_validated() {
        let mut conn = app_conn();
        let isrc = tp(0x0f, &[1, 2, 3, 4, 5, 6, 7, 8]);
        // Matching initial_source_connection_id, idle timeout 5 s applied.
        let mut ok = isrc.clone();
        ok.extend(tp(0x01, &[0x53, 0x88]));
        conn.parse_peer_params(Some(&ok)).unwrap();
        assert_eq!(conn.idle_timeout, Duration::from_millis(5000));
        assert!(
            conn.parse_peer_params(Some(&tp(0x0f, &[9; 8]))).is_err(),
            "isrc mismatch"
        );
        assert!(
            conn.parse_peer_params(Some(&tp(0x01, &[1]))).is_err(),
            "isrc missing"
        );
        for bad in [
            tp(0x03, &[0x44, 0x00]),
            tp(0x0a, &[21]),
            tp(0x0b, &[0x80, 0, 0x40, 0]),
            tp(0x00, &[1]),
        ] {
            let mut b = isrc.clone();
            b.extend(bad);
            assert!(conn.parse_peer_params(Some(&b)).is_err());
        }
    }

    #[test]
    fn a_reordering_path_raises_the_loss_thresholds_instead_of_resending_everything() {
        let mut conn = app_conn();
        conn.enqueue_stream(0, vec![7u8; 40 * 1200], false);
        let pkts = conn.drain_output();
        let sent = conn.spaces[2].next_pn;
        assert!(pkts.len() >= 8 && sent >= 8, "sent {sent}");
        // The newest packet overtakes the rest: by RFC 9002's packet
        // threshold the older ones are lost.
        conn.on_ack(super::Level::App, &[(sent - 1, sent - 1)], 0);
        let lost = conn.lost_pkts;
        assert!(lost >= sent - 4, "lost {lost} of {sent}");
        // Then they all arrive.
        conn.on_ack(super::Level::App, &[(0, sent - 1)], 0);
        assert_eq!(conn.spurious_pkts, lost);
        assert!(conn.reordering.packets >= sent - 1);
        assert!(conn.reordering.time_eighths > 9);
        // The same pattern again costs nothing.
        conn.enqueue_stream(0, vec![8u8; 20 * 1200], false);
        let _ = conn.drain_output();
        let top = conn.spaces[2].next_pn - 1;
        conn.on_ack(super::Level::App, &[(top, top)], 0);
        assert_eq!(
            conn.lost_pkts, lost,
            "no new losses within the learned reordering"
        );
    }

    fn drain_bidi(s: &mut crate::quic::StreamOut) -> (Vec<u8>, bool) {
        let mut data = Vec::new();
        let mut fin = false;
        while let Ok(c) = s.recv.try_recv() {
            data.extend_from_slice(&c.data);
            fin |= c.fin;
        }
        (data, fin)
    }

    #[test]
    fn out_of_order_ranges_that_touch_or_overlap_are_merged() {
        let (mut conn, mut rx) = app_conn_held();
        conn.max_data_local = 1 << 20;
        // Gap at the start: three ranges arrive backwards, overlapping.
        conn.ingest_stream(0, 6, b"gh".to_vec(), false);
        conn.ingest_stream(0, 4, b"efg".to_vec(), false);
        conn.ingest_stream(0, 2, b"cde".to_vec(), false);
        {
            let st = conn.streams.get(&0).unwrap();
            assert_eq!(st.recv_buf.len(), 1, "{:?}", st.recv_buf);
            assert_eq!(st.recv_buf[0].0, 2);
            assert_eq!(st.recv_buf[0].1, b"cdefgh");
        }
        // A separate range further on stays separate.
        conn.ingest_stream(0, 10, b"k".to_vec(), false);
        assert_eq!(conn.streams.get(&0).unwrap().recv_buf.len(), 2);
        // Bridging range joins both.
        conn.ingest_stream(0, 8, b"ijk".to_vec(), false);
        assert_eq!(conn.streams.get(&0).unwrap().recv_buf.len(), 1);
        // Fill the gap: everything is delivered in order.
        conn.ingest_stream(0, 0, b"ab".to_vec(), false);
        let Ok(crate::quic::Ingress::Bidi(mut s)) = rx.try_recv() else {
            panic!("stream not announced");
        };
        assert_eq!(drain_bidi(&mut s).0, b"abcdefghijk");
        assert!(conn.streams.get(&0).unwrap().recv_buf.is_empty());
        assert!(!conn.closed);
    }

    #[test]
    fn a_fin_on_a_merged_range_is_kept_at_the_stream_end() {
        let (mut conn, mut rx) = app_conn_held();
        conn.max_data_local = 1 << 20;
        // Tail with FIN arrives first, then the piece before it, then a
        // retransmit of the tail without FIN.
        conn.ingest_stream(0, 4, b"ef".to_vec(), true);
        conn.ingest_stream(0, 2, b"cd".to_vec(), false);
        conn.ingest_stream(0, 4, b"ef".to_vec(), false);
        {
            let st = conn.streams.get(&0).unwrap();
            assert_eq!(st.recv_buf.len(), 1);
            assert!(st.recv_buf[0].2, "FIN lost by merge");
        }
        // The same tail again, now with the FIN, is not lost either.
        conn.ingest_stream(0, 0, b"ab".to_vec(), false);
        let Ok(crate::quic::Ingress::Bidi(mut s)) = rx.try_recv() else {
            panic!("stream not announced");
        };
        let (data, fin) = drain_bidi(&mut s);
        assert_eq!(data, b"abcdef");
        assert!(fin, "FIN not delivered");
    }

    #[test]
    fn one_disjoint_range_past_the_preauth_cap_closes_the_connection() {
        let (mut conn, _rx) = app_conn_held();
        conn.max_data_local = 1 << 20;
        assert!(!conn.authed);
        // 1-byte ranges at odd offsets 1, 3, 5, ... each separated by a gap.
        for i in 0..super::MAX_OOO_CHUNKS_PREAUTH as u64 {
            conn.ingest_stream(0, 2 * i + 1, vec![b'x'], false);
        }
        assert_eq!(
            conn.streams.get(&0).unwrap().recv_buf.len(),
            super::MAX_OOO_CHUNKS_PREAUTH
        );
        assert!(conn.close_code.is_none());
        // Touching the last range merges, so it is not one more.
        conn.ingest_stream(
            0,
            2 * super::MAX_OOO_CHUNKS_PREAUTH as u64,
            vec![b'x'],
            false,
        );
        assert_eq!(
            conn.streams.get(&0).unwrap().recv_buf.len(),
            super::MAX_OOO_CHUNKS_PREAUTH
        );
        assert!(conn.close_code.is_none());
        // A new hole past the cap: closed, never silently dropped.
        conn.ingest_stream(0, 1000, vec![b'x'], false);
        assert_eq!(conn.close_code, Some(super::code::FLOW_CONTROL));
    }

    #[test]
    fn authenticated_connections_get_the_larger_cap() {
        let (mut conn, _rx) = app_conn_held();
        conn.max_data_local = 1 << 20;
        conn.stream_cap = 1 << 20;
        conn.authed = true;
        for i in 0..super::MAX_OOO_CHUNKS_AUTHED as u64 {
            conn.ingest_stream(0, 2 * i + 1, vec![b'x'], false);
        }
        assert!(conn.close_code.is_none());
        assert_eq!(
            conn.streams.get(&0).unwrap().recv_buf.len(),
            super::MAX_OOO_CHUNKS_AUTHED
        );
        conn.ingest_stream(0, 100_000, vec![b'x'], false);
        assert_eq!(conn.close_code, Some(super::code::FLOW_CONTROL));
    }

    #[test]
    fn in_order_data_is_accepted_even_when_the_out_of_order_buffer_is_full() {
        let (mut conn, mut rx) = app_conn_held();
        conn.max_data_local = 1 << 20;
        for i in 0..super::MAX_OOO_CHUNKS_PREAUTH as u64 {
            conn.ingest_stream(0, 2 * i + 2, vec![b'x'], false);
        }
        assert!(conn.close_code.is_none());
        // Offset 0 is deliverable at once, whatever the buffer holds.
        conn.ingest_stream(0, 0, b"a".to_vec(), false);
        let Ok(crate::quic::Ingress::Bidi(mut s)) = rx.try_recv() else {
            panic!("stream not announced");
        };
        assert_eq!(drain_bidi(&mut s).0, b"a");
        // Now offset 1 continues it and pulls in the buffered byte at 2.
        conn.ingest_stream(0, 1, b"b".to_vec(), false);
        assert_eq!(drain_bidi(&mut s).0, b"bx");
        assert!(conn.close_code.is_none());
    }

    #[test]
    fn data_behind_one_hole_is_appended_in_place() {
        let (mut conn, mut rx) = app_conn_held();
        conn.max_data_local = 1 << 30;
        conn.stream_cap = 1 << 20;
        conn.authed = true;
        // The 60x slowdown of v0.11.5: every packet behind a hole re-copied
        // the whole buffered tail. Now the tail grows in place.
        let t = std::time::Instant::now();
        for i in 1..870u64 {
            conn.ingest_stream(0, i * 1200, vec![(i % 251) as u8; 1200], false);
        }
        let took = t.elapsed();
        {
            let st = conn.streams.get(&0).unwrap();
            assert_eq!(st.recv_buf.len(), 1);
            assert_eq!(st.recv_buf[0].0, 1200);
            assert_eq!(st.recv_buf[0].1.len(), 869 * 1200);
            // One growing allocation, not one per packet of the full size.
            assert!(st.recv_buf[0].1.capacity() < 2 * 870 * 1200);
        }
        assert!(took < std::time::Duration::from_millis(500), "{took:?}");
        conn.ingest_stream(0, 0, vec![0u8; 1200], false);
        let Ok(crate::quic::Ingress::Bidi(mut s)) = rx.try_recv() else {
            panic!("stream not announced");
        };
        let (data, fin) = drain_bidi(&mut s);
        assert_eq!(data.len(), 870 * 1200);
        assert_eq!(data[1200 * 5], 5);
        assert!(!fin);
        // A FIN below bytes already received is a final-size error.
        conn.ingest_stream(0, 0, vec![0u8; 1200], true);
        assert_eq!(conn.close_code, Some(super::code::FINAL_SIZE));
    }

    #[test]
    fn insert_range_merges_bridges_and_keeps_fin() {
        let mut b: Vec<super::Chunk> = Vec::new();
        assert_eq!(
            super::insert_range(&mut b, 10, b"kl".to_vec(), false, 4),
            super::Insert::Added
        );
        assert_eq!(
            super::insert_range(&mut b, 2, b"cd".to_vec(), false, 4),
            super::Insert::Added
        );
        assert_eq!(
            super::insert_range(&mut b, 20, vec![], true, 4),
            super::Insert::Added
        );
        assert_eq!(b.len(), 3);
        // Covered: duplicate.
        assert_eq!(
            super::insert_range(&mut b, 2, b"c".to_vec(), false, 4),
            super::Insert::Dup
        );
        // Appends to [2,4) and bridges to [10,12).
        assert_eq!(
            super::insert_range(&mut b, 3, b"defghij".to_vec(), false, 4),
            super::Insert::Added
        );
        assert_eq!(b.len(), 2);
        assert_eq!(b[0], (2, b"cdefghijkl".to_vec(), false));
        // Range starting before a buffered one takes its tail too.
        assert_eq!(
            super::insert_range(&mut b, 0, b"abc".to_vec(), false, 4),
            super::Insert::Added
        );
        assert_eq!(b[0], (0, b"abcdefghijkl".to_vec(), false));
        // Fills up to the empty FIN at 20: the FIN stays at the end.
        assert_eq!(
            super::insert_range(&mut b, 12, b"mnopqrst".to_vec(), false, 4),
            super::Insert::Added
        );
        assert_eq!(b.len(), 1);
        assert_eq!(b[0].1, b"abcdefghijklmnopqrst".to_vec());
        assert!(b[0].2);
        // A FIN for the exact end of a buffered range without one is news.
        let mut c: Vec<super::Chunk> = vec![(4, b"ef".to_vec(), false)];
        assert_eq!(
            super::insert_range(&mut c, 4, b"ef".to_vec(), true, 4),
            super::Insert::Added
        );
        assert!(c[0].2);
        // Disjoint past the cap.
        let mut d: Vec<super::Chunk> = vec![(0, vec![1], false), (5, vec![1], false)];
        assert_eq!(
            super::insert_range(&mut d, 9, vec![1], false, 2),
            super::Insert::Overflow
        );
        assert_eq!(d.len(), 2);
    }

    #[test]
    fn crypto_flood_of_tiny_frames_closes_with_crypto_buffer_quickly() {
        let mut conn = app_conn();
        let lv = super::Level::Initial;
        let t = std::time::Instant::now();
        let mut n = 0u64;
        'flood: for len in 1..=8u64 {
            for off in (1..(16 * 1024 - len)).step_by(2) {
                conn.ingest_crypto(lv, off, vec![b'x'; len as usize]);
                n += 1;
                if conn.close_code.is_some() {
                    break 'flood;
                }
            }
        }
        assert_eq!(conn.close_code, Some(super::code::CRYPTO_BUFFER));
        assert!(conn.spaces[0].crypto_pending.len() <= super::MAX_CRYPTO_CHUNKS);
        assert_eq!(n, super::MAX_CRYPTO_CHUNKS as u64 + 1);
        assert!(t.elapsed() < std::time::Duration::from_millis(100));
        // Same offset, growing lengths: merged into one entry, no close.
        let mut conn = app_conn();
        for len in 1..2000usize {
            conn.ingest_crypto(lv, 5, vec![b'y'; len]);
        }
        assert!(conn.close_code.is_none());
        assert_eq!(conn.spaces[0].crypto_pending.len(), 1);
    }

    #[test]
    fn a_full_application_channel_leaves_the_buffer_untouched() {
        let (mut conn, mut rx) = app_conn_held();
        conn.max_data_local = 1 << 30;
        conn.stream_cap = 1 << 20;
        conn.ingest_stream(0, 0, vec![1u8; 100], false);
        let Ok(crate::quic::Ingress::Bidi(mut s)) = rx.try_recv() else {
            panic!("stream not announced");
        };
        // Fill the 64-slot channel without reading it.
        for i in 1..=64u64 {
            conn.ingest_stream(0, i * 100, vec![1u8; 100], false);
        }
        assert_eq!(conn.streams.get(&0).unwrap().recv_buf.len(), 1);
        let before = conn.streams.get(&0).unwrap().recv_buf[0].1.as_ptr();
        conn.flush_inbound();
        conn.flush_inbound();
        // Not drained and re-inserted (no copy): the same allocation.
        assert_eq!(conn.streams.get(&0).unwrap().recv_buf[0].1.as_ptr(), before);
        let (data, _) = drain_bidi(&mut s);
        assert_eq!(data.len(), 64 * 100);
        conn.flush_inbound();
        let (data, _) = drain_bidi(&mut s);
        assert_eq!(data.len(), 100);
        assert!(conn.streams.get(&0).unwrap().recv_buf.is_empty());
    }

    #[tokio::test]
    async fn path_challenge_flood_keeps_one_pending_path_response() {
        let mut conn = app_conn();
        let certs = no_certs();
        for i in 0..100u8 {
            conn.handle_frames(
                super::Level::App,
                vec![Frame::PathChallenge([i; 8])],
                &certs,
            )
            .await
            .unwrap();
        }
        let rs: Vec<[u8; 8]> = conn
            .sendq
            .iter()
            .filter_map(|f| match f {
                Frame::PathResponse(d) => Some(*d),
                _ => None,
            })
            .collect();
        assert_eq!(rs, vec![[99u8; 8]]);
        // Once the response went out, the next challenge queues a new one.
        conn.sendq.clear();
        conn.handle_frames(
            super::Level::App,
            vec![Frame::PathChallenge([7; 8])],
            &certs,
        )
        .await
        .unwrap();
        assert!(matches!(conn.sendq.front(), Some(Frame::PathResponse(d)) if *d == [7; 8]));
    }
    /// Bytes counted against the connection window that were neither
    /// delivered nor credited back. Zero whenever nothing is buffered.
    fn uncredited(conn: &Conn) -> u64 {
        conn.data_recvd - conn.data_delivered
    }

    #[test]
    fn reset_after_abort_with_bytes_in_flight_keeps_the_connection() {
        let (mut conn, mut rx) = app_conn_held();
        conn.authed = true;
        conn.bidi_limit = super::MAX_BIDI;
        conn.max_data_local = 1 << 20;
        conn.ingest_stream(0, 0, vec![1u8; 1000], false);
        conn.ingest_stream(4, 0, b"x".to_vec(), false);
        let Ok(crate::quic::Ingress::Bidi(_s0)) = rx.try_recv() else {
            panic!("stream 0 not announced");
        };
        let Ok(crate::quic::Ingress::Bidi(mut s4)) = rx.try_recv() else {
            panic!("stream 4 not announced");
        };
        // The origin failed mid-upload: the relay aborts stream 0.
        conn.abort_stream(0);
        assert!(conn
            .sendq
            .iter()
            .any(|f| matches!(f, Frame::StopSending { id: 0 })));
        // Bytes the client sent before it saw STOP_SENDING, one packet lost.
        conn.ingest_stream(0, 2000, vec![2u8; 500], false);
        let _ = conn.drain_output();
        assert!(
            conn.streams.contains_key(&0),
            "reaped before the peer's reset"
        );
        // quic-go answers with RESET_STREAM at everything it wrote, more
        // than we received. This used to be FINAL_SIZE_ERROR.
        conn.on_reset_stream(0, 4000);
        assert!(!conn.closed, "{:?}", conn.close_code);
        assert_eq!(conn.data_recvd, 4000 + 1);
        assert_eq!(uncredited(&conn), 0);
        let _ = conn.drain_output();
        assert!(
            !conn.streams.contains_key(&0),
            "stream not reaped after reset"
        );
        // The sibling stream keeps working.
        conn.ingest_stream(4, 1, b"yz".to_vec(), true);
        let (data, fin) = drain_bidi(&mut s4);
        assert_eq!(data, b"xyz");
        assert!(fin);
        assert!(!conn.closed);
    }

    #[test]
    fn aborted_and_reset_uploads_do_not_shrink_the_window() {
        let (mut conn, mut rx) = app_conn_held();
        conn.authed = true;
        conn.bidi_limit = super::MAX_BIDI;
        let w = conn.max_data_local;
        let chunk = (w / 2).min(conn.stream_cap / 4);
        let extra = chunk / 2;
        let mut before = conn.max_data_local - conn.data_recvd;
        for i in 0..64u64 {
            let id = i * 4;
            // Buffered behind a hole, so none of it reaches the application.
            conn.ingest_stream(id, 100, vec![3u8; chunk as usize], false);
            assert!(!conn.closed, "upload {i} refused: {:?}", conn.close_code);
            if i % 2 == 0 {
                conn.abort_stream(id);
                conn.ingest_stream(id, 0, vec![3u8; 100], false);
            }
            conn.on_reset_stream(id, 100 + chunk + extra);
            assert!(!conn.closed, "reset {i}: {:?}", conn.close_code);
            assert_eq!(uncredited(&conn), 0, "upload {i} leaked credit");
            let _ = conn.drain_output();
            conn.in_flight = 0;
            while rx.try_recv().is_ok() {}
            let avail = conn.max_data_local - conn.data_recvd;
            assert!(
                avail >= before.min(w),
                "window shrank at {i}: {avail} < {before}"
            );
            before = avail;
            assert!(!conn.streams.contains_key(&id), "stream {id} kept");
        }
        assert!(64 * (100 + chunk + extra) > 4 * w, "test moved too little");
        // A full-window upload still goes through.
        let id = 64 * 4;
        conn.ingest_stream(id, 0, vec![4u8; chunk as usize], false);
        assert!(!conn.closed, "{:?}", conn.close_code);
        assert!(matches!(rx.try_recv(), Ok(crate::quic::Ingress::Bidi(_))));
    }

    #[test]
    fn late_frames_and_duplicate_resets_are_counted_once() {
        let (mut conn, mut rx) = app_conn_held();
        conn.max_data_local = 1 << 20;
        conn.ingest_stream(0, 0, vec![1u8; 1000], false);
        let Ok(crate::quic::Ingress::Bidi(_s)) = rx.try_recv() else {
            panic!("not announced");
        };
        assert_eq!(conn.data_delivered, 1000);
        conn.ingest_stream(0, 2000, vec![2u8; 500], false);
        assert_eq!((conn.data_recvd, conn.data_delivered), (2500, 1000));
        conn.abort_stream(0);
        // Buffered bytes and the hole are credited once.
        assert_eq!((conn.data_recvd, conn.data_delivered), (2500, 2500));
        // The hole arriving late, and a retransmit, change nothing.
        conn.ingest_stream(0, 1000, vec![2u8; 1000], false);
        conn.ingest_stream(0, 2000, vec![2u8; 500], false);
        assert_eq!((conn.data_recvd, conn.data_delivered), (2500, 2500));
        // New bytes are counted and credited at once.
        conn.ingest_stream(0, 2500, vec![2u8; 500], false);
        assert_eq!((conn.data_recvd, conn.data_delivered), (3000, 3000));
        conn.on_reset_stream(0, 3500);
        assert_eq!((conn.data_recvd, conn.data_delivered), (3500, 3500));
        // A retransmitted RESET_STREAM, and a second abort.
        conn.on_reset_stream(0, 3500);
        conn.abort_stream(0);
        assert_eq!((conn.data_recvd, conn.data_delivered), (3500, 3500));
        assert!(!conn.closed);
        // Data past the final size the reset set is an error.
        conn.ingest_stream(0, 3500, vec![9u8; 10], false);
        assert_eq!(conn.close_code, Some(super::code::FINAL_SIZE));
    }

    #[test]
    fn final_size_violations_close_the_connection() {
        // Data past a FIN.
        let (mut conn, _rx) = app_conn_held();
        conn.max_data_local = 1 << 20;
        conn.ingest_stream(0, 0, b"abc".to_vec(), true);
        conn.ingest_stream(0, 3, b"d".to_vec(), false);
        assert_eq!(conn.close_code, Some(super::code::FINAL_SIZE));
        // A second FIN at another size.
        let (mut conn, _rx) = app_conn_held();
        conn.max_data_local = 1 << 20;
        conn.ingest_stream(0, 5, b"f".to_vec(), true);
        conn.ingest_stream(0, 0, b"ab".to_vec(), true);
        assert_eq!(conn.close_code, Some(super::code::FINAL_SIZE));
        // A FIN below bytes already received.
        let (mut conn, _rx) = app_conn_held();
        conn.max_data_local = 1 << 20;
        conn.ingest_stream(0, 10, b"k".to_vec(), false);
        conn.ingest_stream(0, 0, b"ab".to_vec(), true);
        assert_eq!(conn.close_code, Some(super::code::FINAL_SIZE));
        // A RESET_STREAM that moves the FIN's size.
        let (mut conn, _rx) = app_conn_held();
        conn.max_data_local = 1 << 20;
        conn.ingest_stream(0, 0, b"abc".to_vec(), true);
        conn.on_reset_stream(0, 7);
        assert_eq!(conn.close_code, Some(super::code::FINAL_SIZE));
        // A retransmitted FIN at the same size is fine.
        let (mut conn, _rx) = app_conn_held();
        conn.max_data_local = 1 << 20;
        conn.ingest_stream(0, 0, b"abc".to_vec(), true);
        conn.ingest_stream(0, 0, b"abc".to_vec(), true);
        conn.on_reset_stream(0, 3);
        assert!(!conn.closed);
    }

    #[test]
    fn a_reset_past_the_windows_is_a_flow_control_error() {
        let (mut conn, _rx) = app_conn_held();
        conn.max_data_local = 1 << 20;
        let cap = conn.stream_cap;
        conn.on_reset_stream(0, cap + 1);
        assert_eq!(conn.close_code, Some(super::code::FLOW_CONTROL));
    }

    #[test]
    fn a_dropped_stream_is_drained_credited_and_reaped() {
        let (mut conn, mut rx) = app_conn_held();
        conn.max_data_local = 1 << 20;
        conn.ingest_stream(0, 0, b"req".to_vec(), false);
        let Ok(crate::quic::Ingress::Bidi(s)) = rx.try_recv() else {
            panic!("not announced");
        };
        // connect() failed: the handler answered with FIN and dropped the
        // stream; the client then sends its tail and FIN.
        conn.enqueue_stream(0, b"err".to_vec(), true);
        drop(s);
        conn.ingest_stream(0, 3, b"tail".to_vec(), true);
        assert!(
            conn.streams.get(&0).unwrap().recv_buf.is_empty(),
            "bytes kept"
        );
        assert_eq!(uncredited(&conn), 0);
        // The FIN gave the final size: no STOP_SENDING needed.
        assert!(!conn
            .sendq
            .iter()
            .any(|f| matches!(f, Frame::StopSending { .. })));
        let _ = conn.drain_output();
        let _ = conn.drain_output();
        assert!(
            !conn.streams.contains_key(&0),
            "dropped stream never reaped"
        );
    }

    #[test]
    fn a_dropped_uni_stream_is_drained_without_stop_sending() {
        let (mut conn, mut rx) = app_conn_held();
        conn.max_data_local = 1 << 20;
        // HTTP/3 control stream (type 0x00) with SETTINGS.
        conn.ingest_stream(2, 0, vec![0x00, 0x04, 0x00], false);
        let Ok(crate::quic::Ingress::Uni(u)) = rx.try_recv() else {
            panic!("uni not announced");
        };
        drop(u);
        conn.ingest_stream(2, 3, vec![0x07, 0x01, 0x00], false);
        assert!(conn.streams.get(&2).unwrap().recv_buf.is_empty());
        assert_eq!(uncredited(&conn), 0);
        assert!(!conn
            .sendq
            .iter()
            .any(|f| matches!(f, Frame::StopSending { .. })));
        let n = conn.data_delivered;
        conn.flush_inbound();
        assert_eq!(conn.data_delivered, n);
    }

    #[test]
    fn reset_of_an_unopened_stream_opens_counts_and_reaps_it() {
        let (mut conn, _rx) = app_conn_held();
        conn.max_data_local = 1 << 20;
        // Every STREAM frame of stream 8 was lost; only the reset arrived.
        conn.on_reset_stream(8, 1200);
        assert!(!conn.closed, "{:?}", conn.close_code);
        assert_eq!(conn.data_recvd, 1200);
        assert_eq!(uncredited(&conn), 0);
        assert_eq!(conn.bidi_next, 3);
        // The application never saw it, so our side is reset for it.
        assert!(conn
            .sendq
            .iter()
            .any(|f| matches!(f, Frame::ResetStream { id: 8, .. })));
        let _ = conn.drain_output();
        assert!(
            !conn.streams.contains_key(&8),
            "never-seen reset stream kept"
        );
        // Its late data is ignored, not reopened.
        conn.ingest_stream(8, 0, vec![1u8; 10], false);
        assert!(!conn.streams.contains_key(&8));
        assert!(!conn.closed);
    }

    #[test]
    fn finish_stream_resets_only_an_unended_send_side() {
        let (mut conn, mut rx) = app_conn_held();
        conn.max_data_local = 1 << 20;
        conn.ingest_stream(0, 0, b"req".to_vec(), false);
        conn.ingest_stream(4, 0, b"req".to_vec(), false);
        while rx.try_recv().is_ok() {}
        // A handler that returned early ended neither side.
        conn.finish_stream(0);
        assert!(conn
            .sendq
            .iter()
            .any(|f| matches!(f, Frame::ResetStream { id: 0, .. })));
        assert!(conn
            .sendq
            .iter()
            .any(|f| matches!(f, Frame::StopSending { id: 0 })));
        // One that already queued its answer with FIN keeps it.
        conn.enqueue_stream(4, b"resp".to_vec(), true);
        conn.finish_stream(4);
        assert!(conn.sendq.iter().any(|f| matches!(
            f,
            Frame::Stream {
                id: 4,
                fin: true,
                ..
            }
        )));
        assert!(!conn
            .sendq
            .iter()
            .any(|f| matches!(f, Frame::ResetStream { id: 4, .. })));
        assert_eq!(uncredited(&conn), 0);
        // The client resets both in answer to STOP_SENDING: both reaped.
        conn.on_reset_stream(0, 3);
        conn.on_reset_stream(4, 3);
        let _ = conn.drain_output();
        let _ = conn.drain_output();
        assert!(!conn.streams.contains_key(&0));
        assert!(!conn.streams.contains_key(&4));
        assert!(!conn.closed);
    }

    #[test]
    fn lost_data_of_a_reset_stream_is_not_sent_again() {
        let (mut conn, _rx) = app_conn_held();
        conn.max_data_local = 1 << 20;
        conn.ingest_stream(0, 0, b"req".to_vec(), false);
        conn.enqueue_stream(0, vec![5u8; 10], false);
        conn.abort_stream(0);
        let lost = vec![
            Frame::Stream {
                id: 0,
                offset: 0,
                data: vec![5u8; 10],
                fin: false,
            },
            Frame::ResetStream {
                id: 0,
                final_size: 0,
            },
        ];
        conn.sendq.clear();
        conn.requeue(super::Level::App, lost);
        assert!(!conn
            .sendq
            .iter()
            .any(|f| matches!(f, Frame::Stream { id: 0, .. })));
        assert!(conn
            .sendq
            .iter()
            .any(|f| matches!(f, Frame::ResetStream { id: 0, .. })));
    }
}
