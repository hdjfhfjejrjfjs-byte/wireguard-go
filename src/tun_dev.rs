//! Async TUN device abstraction (`tun.Device` parity) and zero-syscall `ChannelTun`
//! for hooking WireGuard/AmneziaWG devices directly to `sing-tun` or custom L3 routers.

use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use async_trait::async_trait;
use tokio::sync::{mpsc, Mutex as AsyncMutex};

#[async_trait]
pub trait WgTun: Send + Sync + 'static {
    /// Reads the next outbound L3 IPv4/IPv6 packet from the local network stack/interface.
    async fn read_ip_packet(&self) -> io::Result<Vec<u8>>;
    /// Injects a decrypted inbound L3 IPv4/IPv6 packet into the local network stack/interface.
    async fn write_ip_packet(&self, packet: Vec<u8>) -> io::Result<()>;
    fn mtu(&self) -> usize;
    async fn close(&self) -> io::Result<()>;
}

/// Paired handle for driving a [`ChannelTun`] from an application or userspace `sing-tun` stack.
pub struct ChannelTunHandle {
    tx_to_wg: mpsc::Sender<Vec<u8>>,
    rx_from_wg: AsyncMutex<mpsc::Receiver<Vec<u8>>>,
}

impl ChannelTunHandle {
    pub async fn send_ip_packet(&self, packet: Vec<u8>) -> io::Result<()> {
        self.tx_to_wg
            .send(packet)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "channel tun closed"))
    }

    pub fn try_send_ip_packet(&self, packet: Vec<u8>) -> io::Result<()> {
        self.tx_to_wg
            .try_send(packet)
            .map_err(|_| io::Error::new(io::ErrorKind::WouldBlock, "channel tun full or closed"))
    }

    pub async fn recv_ip_packet(&self) -> io::Result<Vec<u8>> {
        self.rx_from_wg
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "channel tun closed"))
    }
}

pub struct ChannelTun {
    rx_outbound: AsyncMutex<mpsc::Receiver<Vec<u8>>>,
    tx_inbound: mpsc::Sender<Vec<u8>>,
    mtu: AtomicUsize,
}

impl ChannelTun {
    pub fn pair(mtu: usize, capacity: usize) -> (Arc<Self>, ChannelTunHandle) {
        let cap = capacity.max(16);
        let (tx_to_wg, rx_outbound) = mpsc::channel(cap);
        let (tx_inbound, rx_from_wg) = mpsc::channel(cap);
        let tun = Arc::new(Self {
            rx_outbound: AsyncMutex::new(rx_outbound),
            tx_inbound,
            mtu: AtomicUsize::new(mtu.max(576)),
        });
        let handle = ChannelTunHandle {
            tx_to_wg,
            rx_from_wg: AsyncMutex::new(rx_from_wg),
        };
        (tun, handle)
    }

    pub fn set_mtu(&self, mtu: usize) {
        self.mtu.store(mtu, Ordering::Release);
    }
}

#[async_trait]
impl WgTun for ChannelTun {
    async fn read_ip_packet(&self) -> io::Result<Vec<u8>> {
        self.rx_outbound
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "channel tun closed"))
    }

    async fn write_ip_packet(&self, packet: Vec<u8>) -> io::Result<()> {
        self.tx_inbound
            .send(packet)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "channel tun receiver dropped"))
    }

    fn mtu(&self) -> usize {
        self.mtu.load(Ordering::Acquire)
    }

    async fn close(&self) -> io::Result<()> {
        self.rx_outbound.lock().await.close();
        Ok(())
    }
}
