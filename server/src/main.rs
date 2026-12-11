mod crypto;
mod dns;
mod proto;

use crate::crypto::{
    aead_decrypt, aead_encrypt, server_handshake, ReplayWindow, SessionKeys, DIR_C2S, DIR_S2C,
};
use crate::dns::{DnsQuery, QTYPE_TXT};
use crate::proto::{
    compress_packet, decode_qname, decompress_packet, encode_txt_payload, fragment_packet,
    FrameType, InnerSegment, PollAck, Reassembler, RxAckTracker, TunnelFrame, PROTO_VERSION,
};
use dashmap::DashMap;
use std::collections::{BTreeMap, VecDeque};
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU16, AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Mutex, Notify};
use tracing::{debug, info, warn};

const MAX_DOWNSTREAM_FRAG: usize = 600;
const ARQ_RTO: Duration = Duration::from_millis(350);
const SESSION_TIMEOUT: Duration = Duration::from_secs(120);

struct DirectPush {
    tx: tokio::sync::mpsc::Sender<Vec<u8>>,
    tickets: VecDeque<(u16, Vec<u8>)>,
}

struct UnackedEntry {
    first_sent: Instant,
    last_sent: Instant,
    retries: u8,
    seg: InnerSegment,
}

struct Session {
    id: u32,
    assigned_ip: [u8; 4],
    keys: SessionKeys,
    replay: Mutex<ReplayWindow>,
    reassembler: Mutex<Reassembler>,
    c2s_rx_ack: Mutex<RxAckTracker>,
    downstream_q: Mutex<VecDeque<InnerSegment>>,
    unacked_s2c: Mutex<BTreeMap<u32, UnackedEntry>>,
    downstream_notify: Notify,
    push_state: Mutex<Option<DirectPush>>,
    s2c_seq: AtomicU32,
    s2c_data_seq: AtomicU32,
    s2c_pkt_id: AtomicU16,
    last_seen: Mutex<Instant>,
}

fn apply_s2c_ack(unacked: &mut BTreeMap<u32, UnackedEntry>, ack_seq: u32, ack_bits: u32) {
    unacked.retain(|&seq, _| {
        if seq <= ack_seq {
            return false;
        }
        let diff = seq - ack_seq;
        if diff <= 32 && (ack_bits & (1u32 << (diff - 1))) != 0 {
            return false;
        }
        true
    });
}

fn pop_or_retransmit(
    q: &mut VecDeque<InnerSegment>,
    unacked: &mut BTreeMap<u32, UnackedEntry>,
) -> (Option<InnerSegment>, bool) {
    let now = Instant::now();
    // Evict stale entries that exceeded 3 retries or 1.5s so head-of-line never stalls
    unacked.retain(|_, e| e.retries < 3 && now.duration_since(e.first_sent) < Duration::from_millis(1500));

    if let Some((&seq, entry)) = unacked.iter().next() {
        let highest_unacked = *unacked.keys().next_back().unwrap_or(&seq);
        if now.duration_since(entry.last_sent) >= ARQ_RTO
            || (highest_unacked > seq + 2 && now.duration_since(entry.last_sent) >= Duration::from_millis(120))
        {
            let seg_clone = entry.seg.clone();
            if let Some(e) = unacked.get_mut(&seq) {
                e.last_sent = now;
                e.retries = e.retries.saturating_add(1);
            }
            return (Some(seg_clone), !q.is_empty());
        }
    }
    if unacked.len() >= 28 {
        if let Some(&oldest_k) = unacked.keys().next() {
            unacked.remove(&oldest_k);
        }
    }
    if let Some(seg) = q.pop_front() {
        unacked.insert(
            seg.data_seq,
            UnackedEntry {
                first_sent: now,
                last_sent: now,
                retries: 0,
                seg: seg.clone(),
            },
        );
        return (Some(seg), !q.is_empty());
    }
    (None, false)
}

struct ServerState {
    psk: Vec<u8>,
    tunnel_domain: String,
    sessions: DashMap<u32, Arc<Session>>,
    ip_to_session: DashMap<[u8; 4], u32>,
    next_session_id: AtomicU32,
    next_ip_host: AtomicU32,
    tun_tx: Option<tokio::sync::mpsc::Sender<Vec<u8>>>,
}

impl ServerState {
    fn new(psk: Vec<u8>, tunnel_domain: String, tun_tx: Option<tokio::sync::mpsc::Sender<Vec<u8>>>) -> Self {
        Self {
            psk,
            tunnel_domain,
            sessions: DashMap::new(),
            ip_to_session: DashMap::new(),
            next_session_id: AtomicU32::new(0x1000_0001),
            next_ip_host: AtomicU32::new(2), // 10.66.0.2 .. 10.66.0.254
            tun_tx,
        }
    }

    fn alloc_ip(&self) -> [u8; 4] {
        let host = (self.next_ip_host.fetch_add(1, Ordering::Relaxed) % 253) + 2;
        [10, 66, 0, host as u8]
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "dnstunnel_server=info".into()),
        )
        .init();

    let dns_bind = std::env::var("DNS_BIND").unwrap_or_else(|_| "0.0.0.0:5353".into());
    let tunnel_domain = std::env::var("TUNNEL_DOMAIN").unwrap_or_else(|_| "t.example.com".into());
    let psk = std::env::var("TUNNEL_PSK")
        .unwrap_or_else(|_| "dnstunnel-test-psk".into())
        .into_bytes();
    let tun_name = std::env::var("TUN_NAME").unwrap_or_else(|_| "tun0".into());
    let tun_enable = std::env::var("TUN_ENABLE").unwrap_or_else(|_| "true".into()) != "false";

    let (tun_tx, mut tun_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(512);
    let state = Arc::new(ServerState::new(
        psk,
        tunnel_domain.clone(),
        if tun_enable { Some(tun_tx) } else { None },
    ));

    if tun_enable {
        let mut config = tun::Configuration::default();
        config
            .tun_name(&tun_name)
            .address(Ipv4Addr::new(10, 66, 0, 1))
            .netmask(Ipv4Addr::new(255, 255, 255, 0))
            .mtu(1280)
            .up();
        #[cfg(target_os = "linux")]
        config.platform_config(|p| {
            p.ensure_root_privileges(true);
        });

        let dev = tun::create_as_async(&config)?;
        let (mut tun_reader, mut tun_writer) = tokio::io::split(dev);
        info!("TUN interface {} up at 10.66.0.1/24 (MTU 1280)", tun_name);

        // Writer task: decrypted client IPv4 packets -> tun0
        tokio::spawn(async move {
            while let Some(pkt) = tun_rx.recv().await {
                if let Err(e) = tun_writer.write_all(&pkt).await {
                    warn!("TUN write error: {}", e);
                }
            }
        });

        // Reader task: return Internet IPv4 packets from tun0 -> session downstream queue
        let state_tun = state.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            loop {
                match tun_reader.read(&mut buf).await {
                    Ok(n) if n >= 20 => {
                        let pkt = &buf[..n];
                        if (pkt[0] >> 4) != 4 {
                            continue;
                        }
                        let dst_ip: [u8; 4] = pkt[16..20].try_into().unwrap();
                        if let Some(sid) = state_tun.ip_to_session.get(&dst_ip).map(|v| *v) {
                            if let Some(sess) = state_tun.sessions.get(&sid).map(|v| v.clone()) {
                                debug!("TUN->S2C: {}B for session {:08x}", n, sid);
                                let pkt_id = sess.s2c_pkt_id.fetch_add(1, Ordering::Relaxed);
                                let packed = compress_packet(pkt);
                                // If Direct Push TCP stream has a pending DNS ticket, reply 1:1 immediately!
                                let ticket_opt = {
                                    let mut guard = sess.push_state.lock().await;
                                    if let Some(dp) = guard.as_mut() {
                                        dp.tickets.pop_front().map(|t| (dp.tx.clone(), t))
                                    } else {
                                        None
                                    }
                                };
                                if let Some((ptx, (qid, qname_raw))) = ticket_opt {
                                    let dseq = sess.s2c_data_seq.fetch_add(1, Ordering::Relaxed);
                                    let (ack_seq, ack_bits) = {
                                        let rx = sess.c2s_rx_ack.lock().await;
                                        (rx.cum_ack, rx.sack_bits)
                                    };
                                    let seg = InnerSegment {
                                        data_seq: dseq,
                                        ack_seq,
                                        ack_bits,
                                        pkt_id,
                                        frag_idx: 0,
                                        frag_total: 1,
                                        data: packed.clone(),
                                    };
                                    let s2c_seq = sess.s2c_seq.fetch_add(1, Ordering::Relaxed);
                                    let mut resp_frame = TunnelFrame {
                                        version: PROTO_VERSION,
                                        frame_type: FrameType::Data,
                                        session_id: sess.id,
                                        seq: s2c_seq,
                                        payload: vec![],
                                    };
                                    if let Ok(ct) = aead_encrypt(
                                        &sess.keys.s2c_key,
                                        DIR_S2C,
                                        s2c_seq,
                                        &resp_frame.header_bytes(),
                                        &seg.encode(),
                                    ) {
                                        resp_frame.payload = ct;
                                        let txt = encode_txt_payload(&resp_frame.encode());
                                        let matched_q = DnsQuery {
                                            id: qid,
                                            flags: 0x0100,
                                            qname_raw,
                                            qname_labels: vec![],
                                            qtype: QTYPE_TXT,
                                            qclass: 1,
                                            edns_udp_size: 4096,
                                            opt_rdata: vec![],
                                        };
                                        let dns_resp = matched_q.build_txt_response(&txt);
                                        if ptx.try_send(dns_resp).is_err() {
                                            *sess.push_state.lock().await = None;
                                        } else {
                                            continue;
                                        }
                                    }
                                }
                                let mut segs = fragment_packet(pkt_id, &packed, MAX_DOWNSTREAM_FRAG);
                                let mut q = sess.downstream_q.lock().await;
                                if q.len() < 256 {
                                    for s in segs.iter_mut() {
                                        s.data_seq = sess.s2c_data_seq.fetch_add(1, Ordering::Relaxed);
                                    }
                                    for s in segs {
                                        q.push_back(s);
                                        sess.downstream_notify.notify_one();
                                    }
                                }
                            }
                        }
                    }
                    Ok(_) => {}
                    Err(e) => {
                        warn!("TUN read error: {}", e);
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                }
            }
        });
    } else {
        info!("TUN_ENABLE=false: running in DNS-only test mode");
    }

    // Periodic idle session reaper
    let state_reaper = state.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(30));
        loop {
            interval.tick().await;
            let now = Instant::now();
            let mut expired = Vec::new();
            for entry in state_reaper.sessions.iter() {
                let last = *entry.value().last_seen.lock().await;
                if now.duration_since(last) > SESSION_TIMEOUT {
                    expired.push((*entry.key(), entry.value().assigned_ip));
                }
            }
            for (sid, ip) in expired {
                state_reaper.sessions.remove(&sid);
                state_reaper.ip_to_session.remove(&ip);
                info!("Session {:08x} expired", sid);
            }
        }
    });

    let mut udp_sockets = Vec::new();
    let mut tcp_listeners = Vec::new();
    for addr in dns_bind.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()) {
        let sock = Arc::new(UdpSocket::bind(addr).await?);
        let tcp = TcpListener::bind(addr).await?;
        info!(
            "DNS Tunnel Server listening on udp+tcp://{} for domain *.{}",
            addr, tunnel_domain
        );
        udp_sockets.push(sock);
        tcp_listeners.push(tcp);
    }

    let mut handles = Vec::new();
    for socket in udp_sockets {
        let st = state.clone();
        handles.push(tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                let Ok((len, peer)) = socket.recv_from(&mut buf).await else {
                    continue;
                };
                let pkt = buf[..len].to_vec();
                let sock = socket.clone();
                let st2 = st.clone();
                tokio::spawn(async move {
                    if let Some(resp) = handle_dns_packet(&st2, &pkt, peer).await {
                        if let Err(e) = sock.send_to(&resp, peer).await {
                            debug!("UDP send error to {}: {}", peer, e);
                        }
                    }
                });
            }
        }));
    }
    for listener in tcp_listeners {
        let st = state.clone();
        handles.push(tokio::spawn(async move {
            loop {
                let Ok((stream, peer)) = listener.accept().await else {
                    continue;
                };
                let _ = stream.set_nodelay(true);
                let st2 = st.clone();
                tokio::spawn(async move {
                    handle_tcp_client(st2, stream, peer).await;
                });
            }
        }));
    }
    for h in handles {
        let _ = h.await;
    }
    Ok(())
}

async fn handle_tcp_client(state: Arc<ServerState>, stream: TcpStream, peer: std::net::SocketAddr) {
    let (mut reader, writer) = stream.into_split();
    let writer = Arc::new(Mutex::new(writer));
    let (push_tx, mut push_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(512);
    let w_push = writer.clone();
    tokio::spawn(async move {
        while let Some(resp) = push_rx.recv().await {
            if resp.len() <= u16::MAX as usize {
                let rlen = (resp.len() as u16).to_be_bytes();
                let mut guard = w_push.lock().await;
                if guard.write_all(&rlen).await.is_err() || guard.write_all(&resp).await.is_err() {
                    break;
                }
            }
        }
    });

    let mut len_buf = [0u8; 2];
    loop {
        if reader.read_exact(&mut len_buf).await.is_err() {
            break;
        }
        let msg_len = u16::from_be_bytes(len_buf) as usize;
        if msg_len < 12 || msg_len > 4096 {
            break;
        }
        let mut pkt = vec![0u8; msg_len];
        if reader.read_exact(&mut pkt).await.is_err() {
            break;
        }
        let st = state.clone();
        let w = writer.clone();
        let ptx = push_tx.clone();
        tokio::spawn(async move {
            if let Some(resp) = handle_dns_packet_with_push(&st, &pkt, peer, Some(ptx)).await {
                if resp.len() <= u16::MAX as usize {
                    let rlen = (resp.len() as u16).to_be_bytes();
                    let mut guard = w.lock().await;
                    if guard.write_all(&rlen).await.is_ok() {
                        let _ = guard.write_all(&resp).await;
                    }
                }
            }
        });
    }
}

async fn handle_dns_packet(state: &ServerState, raw: &[u8], peer: std::net::SocketAddr) -> Option<Vec<u8>> {
    handle_dns_packet_with_push(state, raw, peer, None).await
}

async fn handle_dns_packet_with_push(
    state: &ServerState,
    raw: &[u8],
    peer: std::net::SocketAddr,
    push_tx: Option<tokio::sync::mpsc::Sender<Vec<u8>>>,
) -> Option<Vec<u8>> {
    let query = DnsQuery::parse(raw).ok()?;
    if query.qtype != QTYPE_TXT {
        debug!("Non-TXT query qtype={} from {}", query.qtype, peer);
        return Some(query.build_error_response(3)); // NXDOMAIN for non-TXT
    }

    let is_opt_direct = !query.opt_rdata.is_empty();
    let frame_bytes = if is_opt_direct {
        query.opt_rdata.clone()
    } else {
        match decode_qname(&query.qname_labels, &state.tunnel_domain) {
            Ok(b) => b,
            Err(e) => {
                warn!("QNAME decode failed from {} ({:?}): {}", peer, query.qname_labels, e);
                return Some(query.build_error_response(3));
            }
        }
    };
    let frame = match TunnelFrame::decode(&frame_bytes) {
        Ok(f) => f,
        Err(e) => {
            warn!("Frame decode failed from {}: {}", peer, e);
            return Some(query.build_error_response(1)); // FORMERR
        }
    };

    match frame.frame_type {
        FrameType::HandshakeInit => {
            let sid = state.next_session_id.fetch_add(1, Ordering::Relaxed);
            let assigned_ip = state.alloc_ip();
            let now_sec = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();

            match server_handshake(&state.psk, &frame.payload, sid, assigned_ip, now_sec) {
                Ok((keys, resp_payload)) => {
                    let sess = Arc::new(Session {
                        id: sid,
                        assigned_ip,
                        keys,
                        replay: Mutex::new(ReplayWindow::new()),
                        reassembler: Mutex::new(Reassembler::new()),
                        c2s_rx_ack: Mutex::new(RxAckTracker::new()),
                        downstream_q: Mutex::new(VecDeque::new()),
                        unacked_s2c: Mutex::new(BTreeMap::new()),
                        downstream_notify: Notify::new(),
                        push_state: Mutex::new(None),
                        s2c_seq: AtomicU32::new(1),
                        s2c_data_seq: AtomicU32::new(1),
                        s2c_pkt_id: AtomicU16::new(1),
                        last_seen: Mutex::new(Instant::now()),
                    });
                    state.sessions.insert(sid, sess);
                    state.ip_to_session.insert(assigned_ip, sid);
                    info!(
                        "New session {:08x} -> {}.{}.{}.{}",
                        sid, assigned_ip[0], assigned_ip[1], assigned_ip[2], assigned_ip[3]
                    );

                    let resp_frame = TunnelFrame {
                        version: PROTO_VERSION,
                        frame_type: FrameType::HandshakeResp,
                        session_id: sid,
                        seq: 0,
                        payload: resp_payload,
                    };
                    let txt = encode_txt_payload(&resp_frame.encode());
                    Some(query.build_txt_response(&txt))
                }
                Err(e) => {
                    warn!("Handshake rejected: {}", e);
                    Some(query.build_error_response(5)) // REFUSED
                }
            }
        }
        FrameType::Data | FrameType::Poll => {
            let Some(sess) = state.sessions.get(&frame.session_id).map(|v| v.clone()) else {
                return Some(query.build_error_response(3));
            };
            *sess.last_seen.lock().await = Instant::now();

            // Verify replay window & decrypt C2S payload
            {
                let mut rw = sess.replay.lock().await;
                if rw.check_and_update(frame.seq).is_err() {
                    return Some(query.build_error_response(5));
                }
            }
            let aad = frame.header_bytes();
            let Ok(plaintext) = aead_decrypt(&sess.keys.c2s_key, DIR_C2S, frame.seq, &aad, &frame.payload) else {
                return Some(query.build_error_response(5));
            };

            if frame.frame_type == FrameType::Data {
                if let Ok(seg) = InnerSegment::decode(&plaintext) {
                    {
                        let mut unacked = sess.unacked_s2c.lock().await;
                        apply_s2c_ack(&mut unacked, seg.ack_seq, seg.ack_bits);
                    }
                    let is_new = if seg.data_seq == 0 {
                        true
                    } else {
                        sess.c2s_rx_ack.lock().await.mark_received(seg.data_seq)
                    };
                    if is_new {
                        let completed = sess.reassembler.lock().await.push(seg);
                        if let Some(packed_pkt) = completed {
                            if let Some(ip_pkt) = decompress_packet(&packed_pkt) {
                                // Validate IPv4 & anti-spoofing source IP
                                if ip_pkt.len() >= 20 && (ip_pkt[0] >> 4) == 4 && ip_pkt[12..16] == sess.assigned_ip {
                                    debug!("C2S->TUN: {}B from {:08x}", ip_pkt.len(), sess.id);
                                    if let Some(tx) = &state.tun_tx {
                                        let _ = tx.try_send(ip_pkt);
                                    }
                                }
                            }
                        }
                    }
                }
            } else if let Some(pack) = PollAck::decode(&plaintext) {
                let mut unacked = sess.unacked_s2c.lock().await;
                apply_s2c_ack(&mut unacked, pack.ack_seq, pack.ack_bits);
            }

            if is_opt_direct {
                // If a packet is already queued in downstream_q, reply immediately with this query's ID!
                let queued_seg = sess.downstream_q.lock().await.pop_front();
                if queued_seg.is_none() {
                    if let Some(ptx) = push_tx {
                        let mut guard = sess.push_state.lock().await;
                        let dp = guard.get_or_insert_with(|| DirectPush {
                            tx: ptx.clone(),
                            tickets: VecDeque::with_capacity(32),
                        });
                        dp.tx = ptx;
                        if dp.tickets.len() < 32 {
                            dp.tickets.push_back((query.id, query.qname_raw.clone()));
                        }
                    }
                    return None;
                }
                // Fall through with queued_seg to reply immediately using query.id
                let mut seg = queued_seg.unwrap();
                {
                    let rx = sess.c2s_rx_ack.lock().await;
                    seg.ack_seq = rx.cum_ack;
                    seg.ack_bits = rx.sack_bits;
                }
                let s2c_seq = sess.s2c_seq.fetch_add(1, Ordering::Relaxed);
                let mut resp_frame = TunnelFrame {
                    version: PROTO_VERSION,
                    frame_type: FrameType::Data,
                    session_id: sess.id,
                    seq: s2c_seq,
                    payload: vec![],
                };
                let ct = aead_encrypt(&sess.keys.s2c_key, DIR_S2C, s2c_seq, &resp_frame.header_bytes(), &seg.encode()).ok()?;
                resp_frame.payload = ct;
                let txt = encode_txt_payload(&resp_frame.encode());
                return Some(query.build_txt_response(&txt));
            }
            // Register Notify waiter BEFORE checking downstream_q so zero wakeups are ever missed
            let notified = sess.downstream_notify.notified();
            tokio::pin!(notified);
            let (mut next_seg, mut has_more) = {
                let mut q = sess.downstream_q.lock().await;
                let mut unacked = sess.unacked_s2c.lock().await;
                pop_or_retransmit(&mut q, &mut unacked)
            };
            if next_seg.is_none() && frame.frame_type == FrameType::Poll {
                let _ = tokio::time::timeout(Duration::from_millis(100), notified).await;
                let mut q = sess.downstream_q.lock().await;
                let mut unacked = sess.unacked_s2c.lock().await;
                let (s, m) = pop_or_retransmit(&mut q, &mut unacked);
                next_seg = s;
                has_more = m;
            }
            let (c2s_ack, c2s_bits) = {
                let rx = sess.c2s_rx_ack.lock().await;
                (rx.cum_ack, rx.sack_bits)
            };
            let (resp_type, plain_resp) = match next_seg {
                Some(mut seg) => {
                    seg.ack_seq = c2s_ack;
                    seg.ack_bits = c2s_bits;
                    debug!("Sending S2C DATA dseq={} pkt_id={} frag={}/{} len={} more={} to {:08x}", seg.data_seq, seg.pkt_id, seg.frag_idx + 1, seg.frag_total, seg.data.len(), has_more, sess.id);
                    (if has_more { FrameType::DataMore } else { FrameType::Data }, seg.encode())
                }
                None => (
                    FrameType::Poll,
                    PollAck {
                        ack_seq: c2s_ack,
                        ack_bits: c2s_bits,
                    }
                    .encode()
                    .to_vec(),
                ),
            };
            let s2c_seq = sess.s2c_seq.fetch_add(1, Ordering::Relaxed);
            let mut resp_frame = TunnelFrame {
                version: PROTO_VERSION,
                frame_type: resp_type,
                session_id: sess.id,
                seq: s2c_seq,
                payload: vec![],
            };
            let resp_aad = resp_frame.header_bytes();
            let ct = aead_encrypt(&sess.keys.s2c_key, DIR_S2C, s2c_seq, &resp_aad, &plain_resp).ok()?;
            resp_frame.payload = ct;

            let txt = encode_txt_payload(&resp_frame.encode());
            Some(query.build_txt_response(&txt))
        }
        FrameType::Close => {
            if let Some((_, sess)) = state.sessions.remove(&frame.session_id) {
                state.ip_to_session.remove(&sess.assigned_ip);
                info!("Session {:08x} closed by client", frame.session_id);
            }
            Some(query.build_txt_response(b"OK"))
        }
        _ => Some(query.build_error_response(4)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{compute_init_tag, derive_session_keys};
    use crate::dns::{parse_txt_response, QCLASS_IN};
    use crate::proto::{decode_txt_payload, encode_qname};
    use bytes::{BufMut, BytesMut};
    use rand::rngs::OsRng;
    use x25519_dalek::{EphemeralSecret, PublicKey};

    fn build_dns_txt_query(id: u16, qname: &str) -> Vec<u8> {
        let mut out = BytesMut::new();
        out.put_u16(id);
        out.put_u16(0x0100);
        out.put_u16(1);
        out.put_u16(0);
        out.put_u16(0);
        out.put_u16(0);
        for label in qname.split('.').filter(|s| !s.is_empty()) {
            out.put_u8(label.len() as u8);
            out.put_slice(label.as_bytes());
        }
        out.put_u8(0);
        out.put_u16(QTYPE_TXT);
        out.put_u16(QCLASS_IN);
        out.to_vec()
    }

    #[tokio::test]
    async fn e2e_handshake_and_encrypted_data_via_dns() {
        let (tun_tx, mut tun_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(16);
        let psk = b"test-psk".to_vec();
        let domain = "t.example.com".to_string();
        let state = Arc::new(ServerState::new(psk.clone(), domain.clone(), Some(tun_tx)));

        // 1. Client Handshake Init
        let cli_secret = EphemeralSecret::random_from_rng(OsRng);
        let cli_pub = PublicKey::from(&cli_secret);
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        let tag = compute_init_tag(&psk, cli_pub.as_bytes(), now);

        let mut init_payload = Vec::new();
        init_payload.extend_from_slice(cli_pub.as_bytes());
        init_payload.extend_from_slice(&now.to_be_bytes());
        init_payload.extend_from_slice(&tag);

        let init_frame = TunnelFrame {
            version: PROTO_VERSION,
            frame_type: FrameType::HandshakeInit,
            session_id: 0,
            seq: 0,
            payload: init_payload,
        };
        let qname = encode_qname(&init_frame.encode(), "n1", &domain);
        let peer = "127.0.0.1:12345".parse().unwrap();
        let dns_resp = handle_dns_packet(&state, &build_dns_txt_query(1, &qname), peer)
            .await
            .expect("handshake response");
        let txt_bytes = parse_txt_response(&dns_resp).expect("txt");
        let resp_frame = TunnelFrame::decode(&decode_txt_payload(&txt_bytes).unwrap()).unwrap();
        assert_eq!(resp_frame.frame_type, FrameType::HandshakeResp);
        let sid = resp_frame.session_id;
        let srv_pub_bytes: [u8; 32] = resp_frame.payload[0..32].try_into().unwrap();
        let assigned_ip: [u8; 4] = resp_frame.payload[32..36].try_into().unwrap();

        let shared = cli_secret.diffie_hellman(&PublicKey::from(srv_pub_bytes));
        let keys = derive_session_keys(shared.as_bytes(), cli_pub.as_bytes(), &srv_pub_bytes);

        // 2. Client sends an encrypted IPv4 packet inside DNS DATA query
        let mut fake_ipv4 = vec![0u8; 28];
        fake_ipv4[0] = 0x45; // IPv4
        fake_ipv4[12..16].copy_from_slice(&assigned_ip);
        fake_ipv4[16..20].copy_from_slice(&[8, 8, 8, 8]);
        let seg = InnerSegment {
            data_seq: 1,
            ack_seq: 0,
            ack_bits: 0,
            pkt_id: 1,
            frag_idx: 0,
            frag_total: 1,
            data: compress_packet(&fake_ipv4),
        };
        let mut data_frame = TunnelFrame {
            version: PROTO_VERSION,
            frame_type: FrameType::Data,
            session_id: sid,
            seq: 1,
            payload: vec![],
        };
        data_frame.payload = aead_encrypt(&keys.c2s_key, DIR_C2S, 1, &data_frame.header_bytes(), &seg.encode()).unwrap();
        let data_qname = encode_qname(&data_frame.encode(), "n2", &domain);
        let data_resp = handle_dns_packet(&state, &build_dns_txt_query(2, &data_qname), peer)
            .await
            .expect("data response");
        assert!(!parse_txt_response(&data_resp).unwrap().is_empty());

        // Verify server wrote the decrypted IPv4 packet to tun_tx
        let received_ip = tun_rx.recv().await.expect("tun packet");
        assert_eq!(received_ip, fake_ipv4);
    }
}
