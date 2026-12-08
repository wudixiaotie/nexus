//! Sent-packet tracking and ACK range generation.
//!
//! Loss is declared when the oldest eliciting packet is still unacknowledged
//! after 100 ms. The connection requeues that packet's CRYPTO and STREAM
//! frames. This is a simplified RFC 9002 timer, not a full PTO implementation.

use std::collections::VecDeque;
use std::time::Instant;
use super::frame::Frame;
use crate::crypto::TrafficKeys;

pub(crate) struct Sent {
    pub(crate) pn: u64,
    pub(crate) at: Instant,
    pub(crate) size: usize,
    pub(crate) eliciting: bool,
    pub(crate) frames: Vec<Frame>,
}

pub(crate) struct Space {
    pub(crate) keys: Option<TrafficKeys>,
    pub(crate) next_pn: u64,
    pub(crate) largest_recv: u64,
    pub(crate) recvd: Vec<u64>,
    pub(crate) sent: VecDeque<Sent>,
    pub(crate) crypto_out: Vec<u8>,
    pub(crate) crypto_off_sent: usize,
    pub(crate) crypto_in: Vec<(u64, Vec<u8>)>,
    pub(crate) crypto_have: u64,
    /// Set when a packet arrives. Cleared when an ACK covering it is emitted.
    pub(crate) ack_pending: bool,
}

impl Space {
    pub(crate) fn new() -> Self {
        Space {
            keys: None,
            next_pn: 0,
            largest_recv: 0,
            recvd: Vec::new(),
            sent: VecDeque::new(),
            crypto_out: Vec::new(),
            crypto_off_sent: 0,
            crypto_in: Vec::new(),
            crypto_have: 0,
            ack_pending: false,
        }
    }

    pub(crate) fn note_recv(&mut self, pn: u64) {
        if pn > self.largest_recv || self.recvd.is_empty() {
            self.largest_recv = pn;
        }
        self.ack_pending = true;
        if !self.recvd.contains(&pn) {
            self.recvd.push(pn);
            if self.recvd.len() > 64 {
                self.recvd.sort_unstable();
                self.recvd.drain(..self.recvd.len() - 64);
            }
        }
    }

    pub(crate) fn ack_frame(&self) -> Option<Frame> {
        if self.recvd.is_empty() {
            return None;
        }
        let mut pns = self.recvd.clone();
        pns.sort_unstable();
        pns.dedup();
        // One contiguous range ending at the largest, plus up to 4 holes.
        let mut ranges: Vec<(u64, u64)> = Vec::new();
        let mut hi = *pns.last().unwrap();
        let mut lo = hi;
        for &pn in pns.iter().rev().skip(1) {
            if pn + 1 == lo {
                lo = pn;
            } else {
                ranges.push((lo, hi));
                if ranges.len() == 4 {
                    break;
                }
                hi = pn;
                lo = pn;
            }
        }
        if ranges.last().copied() != Some((lo, hi)) {
            ranges.push((lo, hi));
        }
        ranges.sort_by(|a, b| b.1.cmp(&a.1));
        Some(Frame::Ack { ranges })
    }
}
