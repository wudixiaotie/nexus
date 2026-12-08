//! UDP demux. New Initials spawn a connection task. Sends run on a second
//! task so a full send buffer cannot stop the socket from being read.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use socket2::SockRef;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, RwLock};

use crate::bw::Bandwidth;
use crate::pool::Pool;
use crate::util;
use crate::Result;

use super::conn::Conn;
use super::frame::Frame;
use super::packet::{peek_dcid, Cid};
use super::{CertSnap, Egress, Ingress, QuicSession};

pub async fn endpoint(
    sock: Arc<UdpSocket>,
    certs: Arc<RwLock<Option<CertSnap>>>,
    quic_pool: Arc<Pool>,
    bw: Arc<Bandwidth>,
    session_tx: mpsc::Sender<QuicSession>,
) -> Result<()> {
    // quic-go and Hysteria enlarge this socket. The kernel default is about
    // 208 KiB. Every Hy2 flow shares it; once it overflows, the kernel counts
    // RcvbufErrors and drops datagrams. A lost TCP response then sits forever:
    // the client waits for it, and we wait for a request the client will not
    // send until that response arrives. Linux doubles the setsockopt value
    // and will not exceed net.core.rmem_max / wmem_max.
    let raw = SockRef::from(&*sock);
    let want = 4 * 1024 * 1024;
    let _ = raw.set_recv_buffer_size(want);
    let _ = raw.set_send_buffer_size(want);
    ::log::info!(
        "udp buffers recv {} send {}",
        raw.recv_buffer_size().unwrap_or(0),
        raw.send_buffer_size().unwrap_or(0)
    );
    let mut routes: HashMap<Cid, mpsc::Sender<Vec<u8>>> = HashMap::new();
    let (out_tx, mut out_rx) = mpsc::channel::<(SocketAddr, Vec<u8>)>(2048);
    let send_sock = Arc::clone(&sock);
    tokio::spawn(async move {
        while let Some((peer, pkt)) = out_rx.recv().await {
            if send_sock.send_to(&pkt, peer).await.is_err() {
                break;
            }
        }
    });
    let mut buf = vec![0u8; 2048];
    loop {
        let (n, peer) = sock.recv_from(&mut buf).await?;
        let pkt = buf[..n].to_vec();
        if pkt.is_empty() {
            continue;
        }
        let dcid = match peek_dcid(&pkt) {
            Some(c) => c,
            None => continue,
        };
        if let Some(tx) = routes.get(&dcid) {
            let _ = tx.try_send(pkt);
            continue;
        }
        // New Initial only.
        if pkt[0] & 0xc0 != 0xc0 {
            continue;
        }
        let scid = Cid::new(&util::random::<8>()).unwrap();
        let (tx, rx) = mpsc::channel::<Vec<u8>>(256);
        let (ingress_tx, ingress_rx) = mpsc::channel(128);
        let (egress_tx, egress_rx) = mpsc::channel(64);
        let session = QuicSession {
            ingress: ingress_rx,
            egress: egress_tx,
        };
        // A full session queue used to leave the route installed and
        // the connection task unspawned, so every later packet for
        // that CID was discarded and the client timed out.
        if session_tx.try_send(session).is_err() {
            continue;
        }
        routes.insert(dcid.clone(), tx.clone());
        routes.insert(scid.clone(), tx.clone());
        let _ = tx.try_send(pkt);
        let certs_c = Arc::clone(&certs);
        let pool_c = Arc::clone(&quic_pool);
        let bw_c = Arc::clone(&bw);
        let out = out_tx.clone();
        tokio::spawn(async move {
            if let Err(e) = drive_conn(
                peer, scid, rx, ingress_tx, egress_rx, certs_c, pool_c, bw_c, out,
            )
            .await
            {
                ::log::info!("quic conn: {e}");
            }
        });
    }
}

pub(crate) async fn drive_conn(
    peer: SocketAddr,
    scid: Cid,
    mut pkts: mpsc::Receiver<Vec<u8>>,
    ingress: mpsc::Sender<Ingress>,
    mut egress: mpsc::Receiver<Egress>,
    certs: Arc<RwLock<Option<CertSnap>>>,
    pool: Arc<Pool>,
    bw: Arc<Bandwidth>,
    out: mpsc::Sender<(SocketAddr, Vec<u8>)>,
) -> Result<()> {
    // The original DCID is learned from the first packet inside `input`.
    let mut conn = Conn::new(peer, scid, Vec::new(), ingress, pool, bw);
    let mut tick = tokio::time::interval(Duration::from_millis(25));
    // quic-go's pacingDeadline. Pending means "no pacer timer armed".
    let mut pace_sleep = std::pin::pin!(tokio::time::sleep(Duration::from_secs(3600)));
    loop {
        tokio::select! {
            Some(pkt) = pkts.recv() => {
                conn.input(&pkt, &certs).await?;
            }
            Some(msg) = egress.recv(), if conn.sendq.len() < 48 => {
                match msg {
                    Egress::Stream { id, data, fin } => conn.enqueue_stream(id, data, fin),
                    Egress::Datagram(d) => conn.sendq.push_back(Frame::Datagram(d)),
                    Egress::Rate(r) => conn.set_rate(r),
                    Egress::Close => {
                        conn.closed = true;
                    }
                }
            }
            _ = tick.tick() => {
                if conn.last_rx.elapsed() > crate::timer::QUIC_IDLE {
                    break;
                }
            }
            _ = &mut pace_sleep => {}
            else => break,
        }
        for pkt in conn.drain_output() {
            let _ = out.send((conn.peer, pkt)).await;
        }
        // Arm the pacer only after a real send attempt. A fresh Sleep is
        // pending until then, so an idle connection is woken by the loss tick.
        if let Some(wait) = conn.pace_wait.take() {
            pace_sleep
                .as_mut()
                .reset(tokio::time::Instant::now() + wait);
        } else {
            pace_sleep
                .as_mut()
                .reset(tokio::time::Instant::now() + Duration::from_secs(3600));
        }
        if conn.closed {
            break;
        }
    }
    Ok(())
}
