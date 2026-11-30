//! Async UDP bind abstraction (`conn.Bind` parity):
//! - `UdpSocketBind` over `tokio::net::UdpSocket` (supports atomic `rebind` for Hiddify SPEC 041 recovery);
//! - `SingDialerBind` over `sing::Dialer` / `ArcPacketConn` (supports proxy detour & rebind);
//! - `VirtualUdpNetwork` / `VirtualUdpBind` for deterministic in-memory multi-peer tests.

use std::collections::HashMap;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::Arc;

use async_trait::async_trait;
use parking_lot::RwLock;
use sing::{ArcPacketConn, CancelToken, Dialer, PacketBuf, Socksaddr};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, Mutex as AsyncMutex, Notify};

#[async_trait]
pub trait WgBind: Send + Sync + 'static {
    async fn send_to(&self, packet: &[u8], endpoint: SocketAddr) -> io::Result<()>;
    async fn recv_from(&self) -> io::Result<(Vec<u8>, SocketAddr)>;
    async fn rebind(&self, configured_port: u16) -> io::Result<u16>;
    fn local_port(&self) -> u16;
    async fn close(&self) -> io::Result<()>;
}

/// Native dual-stack / IPv4 Tokio `UdpSocket` bind supporting live `rebind()`.
pub struct UdpSocketBind {
    socket: RwLock<Arc<UdpSocket>>,
    bind_v6: bool,
    rebind_notify: Notify,
}

impl UdpSocketBind {
    pub async fn bind_v4(port: u16) -> io::Result<Self> {
        let sock = UdpSocket::bind(SocketAddr::from((Ipv4Addr::UNSPECIFIED, port))).await?;
        Ok(Self {
            socket: RwLock::new(Arc::new(sock)),
            bind_v6: false,
            rebind_notify: Notify::new(),
        })
    }

    pub async fn bind_v6(port: u16) -> io::Result<Self> {
        let sock = UdpSocket::bind(SocketAddr::from((Ipv6Addr::UNSPECIFIED, port))).await?;
        Ok(Self {
            socket: RwLock::new(Arc::new(sock)),
            bind_v6: true,
            rebind_notify: Notify::new(),
        })
    }
}

#[async_trait]
impl WgBind for UdpSocketBind {
    async fn send_to(&self, packet: &[u8], endpoint: SocketAddr) -> io::Result<()> {
        let sock = Arc::clone(&self.socket.read());
        sock.send_to(packet, endpoint).await?;
        Ok(())
    }

    async fn recv_from(&self) -> io::Result<(Vec<u8>, SocketAddr)> {
        loop {
            let sock = Arc::clone(&self.socket.read());
            let notified = self.rebind_notify.notified();
            let mut buf = vec![0u8; 65535];
            tokio::select! {
                _ = notified => {
                    continue;
                }
                res = sock.recv_from(&mut buf) => {
                    let (n, peer) = res?;
                    buf.truncate(n);
                    return Ok((buf, peer));
                }
            }
        }
    }

    async fn rebind(&self, configured_port: u16) -> io::Result<u16> {
        let new_sock = if self.bind_v6 {
            UdpSocket::bind(SocketAddr::from((Ipv6Addr::UNSPECIFIED, configured_port))).await?
        } else {
            UdpSocket::bind(SocketAddr::from((Ipv4Addr::UNSPECIFIED, configured_port))).await?
        };
        let port = new_sock.local_addr()?.port();
        *self.socket.write() = Arc::new(new_sock);
        self.rebind_notify.notify_waiters();
        Ok(port)
    }

    fn local_port(&self) -> u16 {
        self.socket
            .read()
            .local_addr()
            .map(|a| a.port())
            .unwrap_or(0)
    }

    async fn close(&self) -> io::Result<()> {
        self.rebind_notify.notify_waiters();
        Ok(())
    }
}

/// Outbound WireGuard bind backed by any [`sing::Dialer`] (`ClientBind` parity: supports detour outbounds).
pub struct SingDialerBind {
    dialer: Arc<dyn Dialer>,
    target_hint: Socksaddr,
    conn: AsyncMutex<Option<ArcPacketConn>>,
    rebind_notify: Notify,
}

impl SingDialerBind {
    pub fn new(dialer: Arc<dyn Dialer>, target_hint: Socksaddr) -> Self {
        Self {
            dialer,
            target_hint,
            conn: AsyncMutex::new(None),
            rebind_notify: Notify::new(),
        }
    }

    async fn get_or_dial(&self) -> io::Result<ArcPacketConn> {
        let mut guard = self.conn.lock().await;
        if let Some(c) = guard.as_ref() {
            return Ok(Arc::clone(c));
        }
        let cancel = CancelToken::new();
        let pkt_conn = self.dialer.listen_packet(&cancel, &self.target_hint).await?;
        *guard = Some(Arc::clone(&pkt_conn));
        Ok(pkt_conn)
    }
}

#[async_trait]
impl WgBind for SingDialerBind {
    async fn send_to(&self, packet: &[u8], endpoint: SocketAddr) -> io::Result<()> {
        let conn = self.get_or_dial().await?;
        let buf = PacketBuf::from_slice_with_headroom(conn.front_headroom(), packet, conn.rear_headroom());
        let dst = Socksaddr::from_socket_addr(endpoint);
        if let Err(e) = conn.write_packet(buf, &dst).await {
            *self.conn.lock().await = None;
            return Err(e);
        }
        Ok(())
    }

    async fn recv_from(&self) -> io::Result<(Vec<u8>, SocketAddr)> {
        loop {
            let conn = self.get_or_dial().await?;
            let notified = self.rebind_notify.notified();
            let mut pkt = PacketBuf::new_packet();
            tokio::select! {
                _ = notified => continue,
                res = conn.read_packet(&mut pkt) => {
                    match res {
                        Ok(peer) => {
                            if let Some(sa) = peer.socket_addr() {
                                return Ok((pkt.as_slice().to_vec(), sa));
                            }
                        }
                        Err(e) => {
                            *self.conn.lock().await = None;
                            return Err(e);
                        }
                    }
                }
            }
        }
    }

    async fn rebind(&self, _configured_port: u16) -> io::Result<u16> {
        let old = self.conn.lock().await.take();
        if let Some(c) = old {
            let _ = c.close().await;
        }
        let fresh = self.get_or_dial().await?;
        self.rebind_notify.notify_waiters();
        Ok(fresh.local_addr().map(|a| a.port).unwrap_or(0))
    }

    fn local_port(&self) -> u16 {
        0
    }

    async fn close(&self) -> io::Result<()> {
        let old = self.conn.lock().await.take();
        self.rebind_notify.notify_waiters();
        if let Some(c) = old {
            c.close().await?;
        }
        Ok(())
    }
}

type VirtualUdpTx = mpsc::UnboundedSender<(Vec<u8>, SocketAddr)>;

/// Deterministic zero-syscall virtual UDP switch for fast, flake-free unit & integration testing.
pub struct VirtualUdpNetwork {
    next_ephemeral: AtomicU16,
    endpoints: RwLock<HashMap<SocketAddr, VirtualUdpTx>>,
    wire_log: RwLock<Vec<(SocketAddr, SocketAddr, Vec<u8>)>>,
}

impl Default for VirtualUdpNetwork {
    fn default() -> Self {
        Self::new()
    }
}

impl VirtualUdpNetwork {
    pub fn new() -> Self {
        Self {
            next_ephemeral: AtomicU16::new(40000),
            endpoints: RwLock::new(HashMap::new()),
            wire_log: RwLock::new(Vec::new()),
        }
    }

    pub fn bind(self: &Arc<Self>, ip: Ipv4Addr, port: u16) -> Arc<VirtualUdpBind> {
        let actual_port = if port == 0 {
            self.next_ephemeral.fetch_add(1, Ordering::Relaxed)
        } else {
            port
        };
        let addr = SocketAddr::from((ip, actual_port));
        let (tx, rx) = mpsc::unbounded_channel();
        self.endpoints.write().insert(addr, tx);
        Arc::new(VirtualUdpBind {
            net: Arc::clone(self),
            ip,
            addr: RwLock::new(addr),
            rx: AsyncMutex::new(rx),
            rebind_notify: Notify::new(),
        })
    }

    pub fn captured_packets(&self) -> Vec<(SocketAddr, SocketAddr, Vec<u8>)> {
        self.wire_log.read().clone()
    }
}

pub struct VirtualUdpBind {
    net: Arc<VirtualUdpNetwork>,
    ip: Ipv4Addr,
    addr: RwLock<SocketAddr>,
    rx: AsyncMutex<mpsc::UnboundedReceiver<(Vec<u8>, SocketAddr)>>,
    rebind_notify: Notify,
}

impl VirtualUdpBind {
    pub fn local_socket_addr(&self) -> SocketAddr {
        *self.addr.read()
    }
}

#[async_trait]
impl WgBind for VirtualUdpBind {
    async fn send_to(&self, packet: &[u8], endpoint: SocketAddr) -> io::Result<()> {
        let src = *self.addr.read();
        self.net
            .wire_log
            .write()
            .push((src, endpoint, packet.to_vec()));
        if let Some(tx) = self.net.endpoints.read().get(&endpoint) {
            let _ = tx.send((packet.to_vec(), src));
        }
        Ok(())
    }

    async fn recv_from(&self) -> io::Result<(Vec<u8>, SocketAddr)> {
        loop {
            let notified = self.rebind_notify.notified();
            let mut rx = self.rx.lock().await;
            tokio::select! {
                _ = notified => continue,
                item = rx.recv() => {
                    return item.ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "virtual bind closed"));
                }
            }
        }
    }

    async fn rebind(&self, configured_port: u16) -> io::Result<u16> {
        let old = *self.addr.read();
        self.net.endpoints.write().remove(&old);
        let new_port = if configured_port == 0 {
            self.net.next_ephemeral.fetch_add(1, Ordering::Relaxed)
        } else {
            configured_port
        };
        let new_addr = SocketAddr::from((self.ip, new_port));
        let (tx, new_rx) = mpsc::unbounded_channel();
        self.net.endpoints.write().insert(new_addr, tx);
        *self.addr.write() = new_addr;
        *self.rx.lock().await = new_rx;
        self.rebind_notify.notify_waiters();
        Ok(new_port)
    }

    fn local_port(&self) -> u16 {
        self.addr.read().port()
    }

    async fn close(&self) -> io::Result<()> {
        let cur = *self.addr.read();
        self.net.endpoints.write().remove(&cur);
        self.rebind_notify.notify_waiters();
        Ok(())
    }
}
