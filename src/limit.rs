//! Startup memory plan.
//!
//! Available memory is the cgroup limit when one is set (v2 `memory.max`,
//! else v1 `memory.limit_in_bytes`), otherwise `MemAvailable`. The budget is
//! `min(fraction of that, ceiling) - baseline`. The buffer need is the
//! bandwidth-delay product of the fatter direction, times a headroom factor,
//! split 3:1 between QUIC and VLESS. Each pool is `min(need, budget)` and
//! at least a small floor. QUIC windows, session caps, and the per-connection
//! buffer cap come from those two sizes.
//!
//! The function is pure. Startup reads the host once, logs one line, and
//! does not recompute.

use std::fs;

/// Default share of available memory that buffers may use.
pub const DEFAULT_FRACTION_PPM: u32 = 300_000;
/// Hard ceiling, bytes. A 700 MiB host at 30% is above this, so the ceiling binds.
pub const DEFAULT_CEILING: u64 = 200 * 1024 * 1024;
pub const DEFAULT_RTT_MS: u32 = 250;
/// 2.00×, for retransmission and reordering.
pub const DEFAULT_HEADROOM_X100: u32 = 200;
pub const FLOOR_VLESS: u64 = 1024 * 1024;
pub const FLOOR_QUIC: u64 = 2 * 1024 * 1024;
/// Heap, task and kernel socket memory of one idle VLESS session outside the
/// pool (300 idle sessions measured 22 MiB RSS in total).
pub const VLESS_STATE_BYTES: u64 = 32 * 1024;
/// Same for a Hysteria 2 client connection outside the pool: QUIC state,
/// sent-packet history and the UDP session table (192 KiB), plus up to
/// MAX_BIDI (1024) open streams at about 4 KiB each (two relay tasks, the
/// stream record, its channels; socket buffers live in the kernel and data
/// in the pool). Reserved in full for every client the hard cap allows, so
/// the VLESS cap is what remains.
pub const HY2_STATE_BYTES: u64 = 192 * 1024 + 1024 * 4 * 1024;
/// RSS does not yet include the DNS cache or per-connection objects.
pub const STATE_ALLOWANCE: u64 = 8 * 1024 * 1024;

#[derive(Clone, Debug)]
pub struct HostMem {
    pub mem_available: u64,
    pub cgroup_limit: Option<u64>,
}

#[derive(Clone, Debug)]
pub struct Input {
    pub mem_available: u64,
    pub cgroup_limit: Option<u64>,
    pub bw_up: u64,
    pub bw_down: u64,
    pub fraction_ppm: Option<u32>,
    pub ceiling: Option<u64>,
    pub rtt_ms: Option<u32>,
    pub headroom_x100: Option<u32>,
    pub baseline: u64,
    pub vless_pool: Option<u64>,
    pub quic_pool: Option<u64>,
    pub sessions: Option<u32>,
    /// Hy2 client connections the daemon will allow (users x hy2-devices).
    /// Memory for them is reserved before VLESS gets the rest.
    pub hy2_clients: u32,
    pub quic_window: Option<u64>,
    pub stream_window: Option<u64>,
    pub per_conn_cap: Option<u64>,
}

#[derive(Clone, Debug)]
pub struct Plan {
    pub available: u64,
    pub cgroup: bool,
    pub bw_up: u64,
    pub bw_down: u64,
    pub fraction_ppm: u32,
    pub ceiling: u64,
    pub rtt_ms: u32,
    pub headroom_x100: u32,
    pub baseline: u64,
    pub budget: u64,
    pub need: u64,
    /// Shared block budget for both protocols.
    pub pool: u64,
    /// Bytes kept available for each side so the other cannot take them.
    pub vless_floor: u64,
    pub quic_floor: u64,
    /// Most that side may hold at once (`pool` minus the other floor, or an override).
    pub vless_cap: u64,
    pub quic_cap: u64,
    /// Initial and max connection receive window when the pool is free.
    pub quic_window: u64,
    /// Initial and max stream receive window.
    pub stream_window: u64,
    pub vless_sessions: u32,
    /// Hard cap on Hy2 client connections: users x hy2-devices. Not derived
    /// from memory; its state is reserved out of the session budget.
    pub hy2_clients: u32,
    pub per_conn: u64,
}

impl Plan {
    /// One deterministic line: inputs and results, bytes and milliseconds.
    pub fn line(&self) -> String {
        format!(
            "memory available={} cgroup={} bw_up={} bw_down={} fraction_ppm={} ceiling={} baseline={} budget={} need={} pool={} vless_floor={} quic_floor={} vless_cap={} quic_cap={} quic_window={} stream_window={} vless_sessions={} hy2_clients={} per_conn={} rtt_ms={} headroom_x100={}",
            self.available,
            if self.cgroup { 1 } else { 0 },
            self.bw_up,
            self.bw_down,
            self.fraction_ppm,
            self.ceiling,
            self.baseline,
            self.budget,
            self.need,
            self.pool,
            self.vless_floor,
            self.quic_floor,
            self.vless_cap,
            self.quic_cap,
            self.quic_window,
            self.stream_window,
            self.vless_sessions,
            self.hy2_clients,
            self.per_conn,
            self.rtt_ms,
            self.headroom_x100,
        )
    }
}

pub fn size(inp: &Input) -> Plan {
    let cgroup = inp.cgroup_limit.is_some();
    let available = inp.cgroup_limit.unwrap_or(inp.mem_available);
    let fraction_ppm = inp.fraction_ppm.unwrap_or(DEFAULT_FRACTION_PPM).max(1);
    let ceiling = inp.ceiling.unwrap_or(DEFAULT_CEILING).max(1);
    let rtt_ms = inp.rtt_ms.unwrap_or(DEFAULT_RTT_MS).max(1);
    let headroom_x100 = inp.headroom_x100.unwrap_or(DEFAULT_HEADROOM_X100).max(1);
    let fractional = available.saturating_mul(fraction_ppm as u64) / 1_000_000;
    let capped = fractional.min(ceiling);
    let budget = capped.saturating_sub(inp.baseline);
    let bw = inp.bw_up.max(inp.bw_down);
    // bandwidth × RTT × headroom. headroom_x100 of 200 is 2×.
    let need = bw.saturating_mul(rtt_ms as u64) / 1000 * headroom_x100 as u64 / 100;
    let floor_total = FLOOR_VLESS + FLOOR_QUIC;
    let mut total = need.min(budget);
    if total < floor_total {
        total = floor_total;
    }
    // 15% of the shared pool is reserved for each protocol. Either side may
    // use the rest, so a VLESS-heavy load is not stuck with a quarter of it.
    let vless_floor = total * 15 / 100;
    let quic_floor = total * 15 / 100;
    let mut vless_cap = total - quic_floor;
    let mut quic_cap = total - vless_floor;
    if let Some(v) = inp.vless_pool {
        vless_cap = v.min(total);
    }
    if let Some(q) = inp.quic_pool {
        quic_cap = q.min(total);
    }
    // Session caps are sized from the memory left after the pool, not from
    // the pool: an idle relay borrows no blocks, so a session costs its
    // task, TLS or QUIC state and socket. Bandwidth only sizes the pool.
    let state_budget = budget.saturating_sub(total);
    let hy2_clients = inp.hy2_clients.max(1);
    let vless_budget = state_budget.saturating_sub(hy2_clients as u64 * HY2_STATE_BYTES);
    let mut vless_sessions = (vless_budget / VLESS_STATE_BYTES).clamp(64, 4096) as u32;
    if let Some(sessions) = inp.sessions {
        vless_sessions = sessions.max(1);
    }
    // Windows start small and grow with the measured rate (Pool::next_recv_window).
    // The cap is twice the upload BDP, at most half the QUIC side.
    let bdp_up = inp.bw_up.max(1).saturating_mul(rtt_ms as u64) / 1000;
    let mut quic_window = bdp_up
        .saturating_mul(2)
        .min(quic_cap / 2)
        .clamp(64 * 1024, 16 * 1024 * 1024);
    let mut stream_window = (quic_window / 4).clamp(16 * 1024, 1024 * 1024);
    if let Some(w) = inp.quic_window {
        quic_window = w.max(1);
    }
    if let Some(w) = inp.stream_window {
        stream_window = w.min(quic_window).max(1);
    }
    let mut per_conn = (vless_cap / 64).clamp(8 * 1024, 48 * 1024);
    if let Some(c) = inp.per_conn_cap {
        per_conn = c.max(1);
    }
    Plan {
        available,
        cgroup,
        bw_up: inp.bw_up,
        bw_down: inp.bw_down,
        fraction_ppm,
        ceiling,
        rtt_ms,
        headroom_x100,
        baseline: inp.baseline,
        budget,
        need,
        pool: total,
        vless_floor,
        quic_floor,
        vless_cap,
        quic_cap,
        quic_window,
        stream_window,
        vless_sessions,
        hy2_clients,
        per_conn,
    }
}

pub fn host_memory() -> HostMem {
    HostMem {
        mem_available: read_memavailable().unwrap_or(256 * 1024 * 1024),
        cgroup_limit: read_cgroup_limit(),
    }
}

pub fn measure_baseline() -> u64 {
    read_vmrss()
        .unwrap_or(32 * 1024 * 1024)
        .saturating_add(STATE_ALLOWANCE)
}

fn read_memavailable() -> Option<u64> {
    let text = fs::read_to_string("/proc/meminfo").ok()?;
    parse_memavailable(&text)
}

fn read_vmrss() -> Option<u64> {
    let text = fs::read_to_string("/proc/self/status").ok()?;
    parse_vmrss(&text)
}

fn read_cgroup_limit() -> Option<u64> {
    if let Some(v) = read_self_cgroup_v2() {
        return Some(v);
    }
    if let Some(v) = read_cgroup_file("/sys/fs/cgroup/memory.max") {
        return Some(v);
    }
    read_cgroup_file("/sys/fs/cgroup/memory/memory.limit_in_bytes")
}

fn read_self_cgroup_v2() -> Option<u64> {
    let text = fs::read_to_string("/proc/self/cgroup").ok()?;
    for line in text.lines() {
        let Some(rest) = line.strip_prefix("0::") else {
            continue;
        };
        let path = if rest.is_empty() || rest == "/" {
            "/sys/fs/cgroup/memory.max".to_string()
        } else {
            format!("/sys/fs/cgroup{rest}/memory.max")
        };
        if let Some(v) = read_cgroup_file(&path) {
            return Some(v);
        }
    }
    None
}

fn read_cgroup_file(path: &str) -> Option<u64> {
    let text = fs::read_to_string(path).ok()?;
    parse_cgroup_value(&text)
}

/// `max`, empty, and the v1 "no limit" sentinel (near 2^63) mean unset.
pub fn parse_cgroup_value(text: &str) -> Option<u64> {
    let s = text.trim();
    if s.is_empty() || s == "max" {
        return None;
    }
    let n: u64 = s.parse().ok()?;
    if n >= 1 << 62 {
        None
    } else {
        Some(n)
    }
}

pub fn parse_memavailable(text: &str) -> Option<u64> {
    for line in text.lines() {
        let Some(rest) = line.strip_prefix("MemAvailable:") else {
            continue;
        };
        let kb: u64 = rest.split_whitespace().next()?.parse().ok()?;
        return Some(kb.saturating_mul(1024));
    }
    None
}

pub fn parse_vmrss(text: &str) -> Option<u64> {
    for line in text.lines() {
        let Some(rest) = line.strip_prefix("VmRSS:") else {
            continue;
        };
        let kb: u64 = rest.split_whitespace().next()?.parse().ok()?;
        return Some(kb.saturating_mul(1024));
    }
    None
}

/// Bits-per-second suffixes are decimal. A bare integer is bytes per second.
pub fn parse_rate(s: &str) -> crate::Result<u64> {
    let lower = s
        .trim()
        .trim_end_matches("/s")
        .trim_end_matches("/S")
        .to_ascii_lowercase();
    let (num, mul) = if let Some(n) = lower
        .strip_suffix("gbit")
        .or_else(|| lower.strip_suffix("gbps"))
    {
        (n, 1_000_000_000u64)
    } else if let Some(n) = lower
        .strip_suffix("mbit")
        .or_else(|| lower.strip_suffix("mbps"))
    {
        (n, 1_000_000)
    } else if let Some(n) = lower
        .strip_suffix("kbit")
        .or_else(|| lower.strip_suffix("kbps"))
    {
        (n, 1_000)
    } else {
        return parse_u64(s.trim());
    };
    scale(num.trim(), mul, 8, s)
}

pub fn parse_bytes(s: &str) -> crate::Result<u64> {
    let lower = s.trim().to_ascii_lowercase();
    let (num, mul) = if let Some(n) = lower.strip_suffix("gib") {
        (n, 1024u64 * 1024 * 1024)
    } else if let Some(n) = lower.strip_suffix("mib") {
        (n, 1024 * 1024)
    } else if let Some(n) = lower.strip_suffix("kib") {
        (n, 1024)
    } else if let Some(n) = lower.strip_suffix("gb") {
        (n, 1_000_000_000)
    } else if let Some(n) = lower.strip_suffix("mb") {
        (n, 1_000_000)
    } else if let Some(n) = lower.strip_suffix("kb") {
        (n, 1_000)
    } else {
        return parse_u64(s.trim());
    };
    scale(num.trim(), mul, 1, s)
}

/// `30`, `30%`, or `0.30` → parts per million.
pub fn parse_fraction(s: &str) -> crate::Result<u32> {
    let t = s.trim().trim_end_matches('%').trim();
    let v: f64 = t
        .parse()
        .map_err(|_| crate::Error::new(format!("bad fraction {s}")))?;
    if v <= 0.0 {
        return Err(crate::Error::new(format!("bad fraction {s}")));
    }
    let ppm = if v <= 1.0 {
        v * 1_000_000.0
    } else {
        v * 10_000.0
    };
    if ppm < 1.0 || ppm > 1_000_000.0 {
        return Err(crate::Error::new(format!("bad fraction {s}")));
    }
    Ok(ppm as u32)
}

pub fn parse_rtt(s: &str) -> crate::Result<u32> {
    let t = s.trim().trim_end_matches("ms").trim();
    let v: u32 = t
        .parse()
        .map_err(|_| crate::Error::new(format!("bad rtt {s}")))?;
    if v == 0 {
        return Err(crate::Error::new(format!("bad rtt {s}")));
    }
    Ok(v)
}

/// `2` or `2.0` → 200 (hundredths).
pub fn parse_headroom(s: &str) -> crate::Result<u32> {
    let t = s.trim().trim_end_matches('x').trim();
    let v: f64 = t
        .parse()
        .map_err(|_| crate::Error::new(format!("bad headroom {s}")))?;
    if v < 1.0 || v > 100.0 {
        return Err(crate::Error::new(format!("bad headroom {s}")));
    }
    Ok((v * 100.0) as u32)
}

fn parse_u64(s: &str) -> crate::Result<u64> {
    s.parse()
        .map_err(|_| crate::Error::new(format!("bad integer {s}")))
}

fn scale(num: &str, mul: u64, div: u64, original: &str) -> crate::Result<u64> {
    let v: f64 = num
        .parse()
        .map_err(|_| crate::Error::new(format!("bad number {original}")))?;
    if v <= 0.0 {
        return Err(crate::Error::new(format!("bad number {original}")));
    }
    Ok((v * mul as f64 / div as f64) as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base(avail: u64, cgroup: Option<u64>, bw: u64) -> Input {
        Input {
            mem_available: avail,
            cgroup_limit: cgroup,
            bw_up: bw,
            bw_down: bw,
            fraction_ppm: None,
            ceiling: None,
            rtt_ms: None,
            headroom_x100: None,
            baseline: 40 * 1024 * 1024,
            vless_pool: None,
            quic_pool: None,
            sessions: None,
            hy2_clients: 10,
            quic_window: None,
            stream_window: None,
            per_conn_cap: None,
        }
    }

    #[test]
    fn case_700mb_100mbit() {
        let mib = 1024 * 1024u64;
        let p = size(&base(700 * mib, None, 12_500_000));
        assert!(!p.cgroup);
        assert_eq!(p.available, 700 * mib);
        // 30% of 700 MiB is above the 200 MiB ceiling.
        assert_eq!(p.budget, 200 * mib - 40 * mib);
        // 12.5e6 B/s × 0.25 s × 2 = 6_250_000.
        assert_eq!(p.need, 6_250_000);
        assert_eq!(p.pool, 6_250_000);
        assert_eq!(p.vless_floor, p.pool * 15 / 100);
        assert_eq!(p.quic_floor, p.vless_floor);
        assert_eq!(p.vless_cap, p.pool - p.quic_floor);
        assert_eq!(p.quic_cap, p.pool - p.vless_floor);
        assert!(p.pool <= p.budget);
        // Sessions come from the 160 MiB budget minus the pool, not the pool.
        assert_eq!(p.vless_sessions, 3589);
        assert_eq!(p.hy2_clients, 10);
        // min(2 × 3.125 MB upload BDP, quic_cap / 2).
        assert_eq!(p.quic_window, p.quic_cap / 2);
        assert_eq!(p.stream_window, p.quic_window / 4);
        assert_eq!(p.per_conn, 48 * 1024);
    }

    #[test]
    fn case_700mb_1gbit() {
        let mib = 1024 * 1024u64;
        let p = size(&base(700 * mib, None, 125_000_000));
        assert_eq!(p.need, 62_500_000);
        assert_eq!(p.pool, 62_500_000);
        assert_eq!(p.vless_floor, 9_375_000);
        assert_eq!(p.vless_cap, 53_125_000);
        assert_eq!(p.quic_cap, 53_125_000);
        assert!(p.need < p.budget);
        assert_eq!(p.vless_sessions, 1872);
        assert_eq!(p.quic_window, 16 * 1024 * 1024);
        assert_eq!(p.stream_window, 1024 * 1024);
    }

    #[test]
    fn case_2gb_1gbit_hits_the_ceiling() {
        let p = size(&base(2 * 1024 * 1024 * 1024, None, 125_000_000));
        let q = size(&base(700 * 1024 * 1024, None, 125_000_000));
        assert!(!p.cgroup);
        assert_eq!(p.budget, q.budget);
        assert_eq!(p.pool, q.pool);
        assert_eq!(p.vless_cap, q.vless_cap);
        assert_eq!(p.quic_cap, q.quic_cap);
        assert_eq!(p.quic_window, q.quic_window);
    }

    #[test]
    fn case_256mb_cgroup_budget_binds() {
        let limit = 256 * 1024 * 1024;
        let p = size(&base(8 * 1024 * 1024 * 1024, Some(limit), 125_000_000));
        assert!(p.cgroup);
        assert_eq!(p.available, limit);
        // 30% of 256 MiB, then minus the 40 MiB baseline. Need is larger.
        assert_eq!(p.budget, 80_530_636 - 40 * 1024 * 1024);
        assert!(p.need > p.budget);
        assert_eq!(p.pool, p.budget);
        assert_eq!(p.vless_floor, p.pool * 15 / 100);
        assert_eq!(p.quic_floor, p.vless_floor);
        assert_eq!(p.vless_cap, p.pool - p.quic_floor);
        assert!(p.budget < p.ceiling);
    }

    #[test]
    fn case_unset_cgroup_uses_memavailable_then_ceiling() {
        let avail = 8 * 1024 * 1024 * 1024;
        let p = size(&base(avail, None, 125_000_000));
        assert!(!p.cgroup);
        assert_eq!(p.available, avail);
        assert_eq!(p.ceiling, DEFAULT_CEILING);
        assert_eq!(p.budget, DEFAULT_CEILING - 40 * 1024 * 1024);
        let capped = size(&base(2 * 1024 * 1024 * 1024, None, 125_000_000));
        assert_eq!(p.pool, capped.pool);
        assert_eq!(p.vless_cap, capped.vless_cap);
        assert_eq!(p.quic_cap, capped.quic_cap);
    }

    #[test]
    fn overrides_replace_derived_pools_and_sessions() {
        let mut inp = base(700 * 1024 * 1024, None, 12_500_000);
        inp.vless_pool = Some(4 * 1024 * 1024);
        inp.sessions = Some(100);
        let p = size(&inp);
        assert_eq!(p.vless_cap, 4 * 1024 * 1024);
        assert_eq!(p.quic_cap, 5_312_500);
        assert_eq!(p.pool, 6_250_000);
        assert_eq!(p.vless_sessions, 100);
    }

    #[test]
    fn cgroup_and_meminfo_parsers() {
        assert_eq!(parse_cgroup_value("max\n"), None);
        assert_eq!(parse_cgroup_value("268435456\n"), Some(268_435_456));
        assert_eq!(parse_cgroup_value("9223372036854771712\n"), None);
        assert_eq!(parse_cgroup_value(""), None);
        assert_eq!(
            parse_memavailable("MemTotal: 100 kB\nMemAvailable:   1234 kB\n"),
            Some(1234 * 1024)
        );
        assert_eq!(parse_vmrss("VmRSS:\t  2048 kB\n"), Some(2048 * 1024));
    }

    #[test]
    fn rate_and_size_suffixes() {
        assert_eq!(parse_rate("100mbit").unwrap(), 12_500_000);
        assert_eq!(parse_rate("1gbit").unwrap(), 125_000_000);
        assert_eq!(parse_rate("1000").unwrap(), 1000);
        assert_eq!(parse_bytes("200mib").unwrap(), 200 * 1024 * 1024);
        assert_eq!(parse_fraction("30").unwrap(), 300_000);
        assert_eq!(parse_fraction("0.30").unwrap(), 300_000);
        assert_eq!(parse_rtt("250ms").unwrap(), 250);
        assert_eq!(parse_headroom("2").unwrap(), 200);
    }
}
