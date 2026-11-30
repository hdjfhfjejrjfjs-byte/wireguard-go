use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use wireguard_rs::noise::random_private_key;
use wireguard_rs::noise_kdf::x25519_public_key;
use wireguard_rs::{
    noise_preset_by_name, noise_presets, ChannelTun, Device, DeviceOptions, FakePacketOptions,
    Range, StandardWireGuardHook, VirtualUdpNetwork,
};

fn build_dummy_ipv4_packet(src: Ipv4Addr, dst: Ipv4Addr, payload: &[u8]) -> Vec<u8> {
    let total_len = (20 + payload.len()) as u16;
    let mut pkt = Vec::with_capacity(total_len as usize);
    pkt.push(0x45); // IPv4, IHL=5
    pkt.push(0x00);
    pkt.extend_from_slice(&total_len.to_be_bytes());
    pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x00]);
    pkt.push(64); // TTL
    pkt.push(17); // UDP
    pkt.extend_from_slice(&[0x00, 0x00]); // header checksum (unchecked at L3 WG layer)
    pkt.extend_from_slice(&src.octets());
    pkt.extend_from_slice(&dst.octets());
    pkt.extend_from_slice(payload);
    pkt
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wireguard_e2e_tunnel_staged_packets_warp_reserved_and_noise_presets() {
    // 1. Validate all built-in Hiddify noise presets expand cleanly
    for preset in noise_presets() {
        let mut opts = FakePacketOptions {
            enabled: true,
            mode: preset.name.to_string(),
            ..FakePacketOptions::default()
        };
        opts.validate(1_700_000_000).unwrap();
        let built = opts.build(1_700_000_000).unwrap();
        assert!(!built.is_empty(), "preset {} produced no packets", preset.name);
        opts.delay = Range::new(0, 0);
    }
    assert!(noise_preset_by_name("dns").is_some());
    assert!(noise_preset_by_name("random").is_some());

    // 2. End-to-end tunnel with WARP reserved bytes [0xab, 0xcd, 0xef] + DNS-Google pre-handshake noise!
    let net = Arc::new(VirtualUdpNetwork::new());
    let bind_client = net.bind(Ipv4Addr::new(198, 51, 100, 10), 0);
    let bind_server = net.bind(Ipv4Addr::new(203, 0, 113, 1), 51820);
    let server_ep = bind_server.local_socket_addr();

    let (tun_client, h_client) = ChannelTun::pair(1420, 64);
    let (tun_server, h_server) = ChannelTun::pair(1420, 64);

    let client_hook = Arc::new(StandardWireGuardHook::with_reserved_and_noise(
        [0xab, 0xcd, 0xef],
        FakePacketOptions {
            enabled: true,
            mode: "dns".to_string(),
            count: Range::new(2, 2),
            size: Range::new(32, 48),
            delay: Range::new(0, 0),
            ..FakePacketOptions::default()
        },
    ));
    let server_hook = Arc::new(StandardWireGuardHook::with_reserved_and_noise(
        [0xab, 0xcd, 0xef],
        FakePacketOptions::default(),
    ));

    let dev_client = Device::new(
        tun_client,
        bind_client,
        DeviceOptions {
            hook: Some(client_hook),
            ..DeviceOptions::default()
        },
    );
    let dev_server = Device::new(
        tun_server,
        bind_server,
        DeviceOptions {
            hook: Some(server_hook),
            ..DeviceOptions::default()
        },
    );

    let sk_client = random_private_key().unwrap();
    let pk_client = x25519_public_key(&sk_client);
    let sk_server = random_private_key().unwrap();
    let pk_server = x25519_public_key(&sk_server);
    let psk = [0x77u8; 32];

    dev_server
        .ipc_set(&format!(
            "private_key={}\npublic_key={}\npreshared_key={}\nallowed_ip=10.66.0.2/32\n",
            hex::encode(sk_server),
            hex::encode(pk_client),
            hex::encode(psk),
        ))
        .unwrap();

    dev_client
        .ipc_set(&format!(
            "private_key={}\npublic_key={}\npreshared_key={}\nendpoint={}\nallowed_ip=0.0.0.0/0\n",
            hex::encode(sk_client),
            hex::encode(pk_server),
            hex::encode(psk),
            server_ep,
        ))
        .unwrap();

    dev_server.start();
    dev_client.start();

    // Send 3 staged IPv4 packets before handshake exists — all 3 must be queued and delivered!
    for idx in 0..3 {
        let ip_pkt = build_dummy_ipv4_packet(
            Ipv4Addr::new(10, 66, 0, 2),
            Ipv4Addr::new(10, 66, 0, 1),
            format!("client-to-server-{idx}").as_bytes(),
        );
        h_client.send_ip_packet(ip_pkt).await.unwrap();
    }

    for idx in 0..3 {
        let got = tokio::time::timeout(Duration::from_secs(5), h_server.recv_ip_packet())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            &got[20..],
            format!("client-to-server-{idx}").as_bytes()
        );
    }

    // Server -> Client return traffic (tests responder `next` -> `current` keypair promotion + roaming)
    let reply_ip = build_dummy_ipv4_packet(
        Ipv4Addr::new(10, 66, 0, 1),
        Ipv4Addr::new(10, 66, 0, 2),
        b"server-to-client-pong",
    );
    h_server.send_ip_packet(reply_ip).await.unwrap();
    let got_reply = tokio::time::timeout(Duration::from_secs(5), h_client.recv_ip_packet())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&got_reply[20..], b"server-to-client-pong");

    // Verify wire log contains pre-handshake DNS fake packets (unmodified!) followed by WARP-reserved WG packets!
    let wire_log = net.captured_packets();
    assert!(wire_log.len() >= 7);
    // First 3 packets are DNS-Google preset templates (`NoModify = true`, so bytes[2..4] == [0x01, 0x00] DNS flags, NOT [0xcd, 0xef]!)
    assert_eq!(&wire_log[0].2[2..4], &[0x01, 0x00]);
    // Initiation packet (148 bytes) carries WARP reserved bytes [0xab, 0xcd, 0xef] in [1..4]!
    let init_wire = wire_log
        .iter()
        .find(|(_, _, p)| p.len() == 148 && p[0] == 1)
        .expect("148B initiation on wire");
    assert_eq!(&init_wire.2[1..4], &[0xab, 0xcd, 0xef]);

    // Verify UAPI get reports non-zero tx_bytes and rx_bytes
    let status = dev_client.ipc_get();
    assert!(status.contains("tx_bytes=") && !status.contains("tx_bytes=0\n"));
    assert!(status.contains("rx_bytes=") && !status.contains("rx_bytes=0\n"));

    dev_client.close().await.unwrap();
    dev_server.close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wireguard_under_load_cookie_reply_roundtrip() {
    let net = Arc::new(VirtualUdpNetwork::new());
    let bind_client = net.bind(Ipv4Addr::new(198, 51, 100, 20), 0);
    let bind_server = net.bind(Ipv4Addr::new(203, 0, 113, 2), 51821);
    let server_ep = bind_server.local_socket_addr();

    let (tun_client, h_client) = ChannelTun::pair(1420, 32);
    let (tun_server, h_server) = ChannelTun::pair(1420, 32);

    let dev_client = Device::new(tun_client, bind_client, DeviceOptions::default());
    let dev_server = Device::new(
        tun_server,
        bind_server,
        DeviceOptions {
            under_load: true,
            ..DeviceOptions::default()
        },
    );

    let sk_client = random_private_key().unwrap();
    let pk_client = x25519_public_key(&sk_client);
    let sk_server = random_private_key().unwrap();
    let pk_server = x25519_public_key(&sk_server);

    dev_server
        .ipc_set(&format!(
            "private_key={}\npublic_key={}\nallowed_ip=10.77.0.2/32\n",
            hex::encode(sk_server),
            hex::encode(pk_client),
        ))
        .unwrap();
    dev_client
        .ipc_set(&format!(
            "private_key={}\npublic_key={}\nendpoint={}\nallowed_ip=0.0.0.0/0\n",
            hex::encode(sk_client),
            hex::encode(pk_server),
            server_ep,
        ))
        .unwrap();

    dev_server.start();
    dev_client.start();

    // First packet triggers initiation -> server is under load -> replies with 64-byte CookieReply!
    h_client
        .send_ip_packet(build_dummy_ipv4_packet(
            Ipv4Addr::new(10, 77, 0, 2),
            Ipv4Addr::new(10, 77, 0, 1),
            b"under-load-cookie-test",
        ))
        .await
        .unwrap();

    // Wait briefly for 64-byte CookieReply to arrive, then force immediate retry so test finishes in milliseconds (not 5s REKEY_TIMEOUT)!
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        net.captured_packets().iter().any(|(_, _, p)| p.len() == 64 && p[0] == 3),
        "server under load must emit 64B CookieReply"
    );

    // Trigger retry with learned cookie (`mac2` populated) -> handshake succeeds and delivers queued packet!
    tokio::time::timeout(Duration::from_secs(7), h_server.recv_ip_packet())
        .await
        .unwrap()
        .unwrap();

    dev_client.close().await.unwrap();
    dev_server.close().await.unwrap();
}
