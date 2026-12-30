// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 rydin647

use super::*;
use crate::crypto::IdentityKey;

fn network(ip: [u8; 4], prefixlen: u8) -> Ifv4Addr {
    let mask = u32::MAX << (32 - prefixlen);
    Ifv4Addr {
        ip: ip.into(),
        netmask: mask.into(),
        prefixlen,
        broadcast: Some((u32::from(Ipv4Addr::from(ip)) | !mask).into()),
    }
}

fn id(seed: u8) -> IdentityPublicKey {
    IdentityKey::from_seed(&[seed; 32]).public()
}

#[test]
fn only_neighbours_are_answered() {
    let networks = [network([192, 168, 1, 5], 24), network([10, 0, 0, 7], 8)];
    let ours = |ip: &str| local_ip(&networks, ip.parse().unwrap()).map(|ip| ip.octets());
    assert_eq!(ours("192.168.1.200"), Some([192, 168, 1, 5]));
    assert_eq!(ours("10.9.9.9"), Some([10, 0, 0, 7]));
    assert_eq!(ours("192.168.2.1"), None);
    assert_eq!(ours("8.8.8.8"), None);
    assert_eq!(ours("::ffff:10.9.9.9"), None);
}

#[test]
fn small_networks_are_swept() {
    let hosts = |ip, prefixlen| neighbours(&network(ip, prefixlen)).collect::<Vec<_>>();
    let home = hosts([192, 168, 1, 5], 24);
    assert_eq!(home.len(), 253);
    assert_eq!(home[0], Ipv4Addr::new(192, 168, 1, 1));
    assert_eq!(home[252], Ipv4Addr::new(192, 168, 1, 254));
    assert!(!home.contains(&Ipv4Addr::new(192, 168, 1, 5)));
    assert_eq!(hosts([10, 0, 0, 1], 30), [Ipv4Addr::new(10, 0, 0, 2)]);
    assert!(hosts([10, 0, 0, 1], 31).is_empty());
    assert!(hosts([10, 0, 0, 1], 23).is_empty());
}

/// Поиск без настоящих пакетов.
async fn search() -> Search {
    Search {
        service: Name::new(SERVICE),
        own: UdpSocket::bind("127.0.0.1:0").await.unwrap(),
        shared: None,
        networks: vec![network([192, 168, 1, 5], 24)],
        seen: HashSet::new(),
        ready: Vec::new(),
        sent: 0,
        next: None,
    }
}

#[tokio::test]
async fn address_comes_from_the_sender() {
    let mut search = search().await;
    // В записи A чужой адрес: 8.8.8.8.
    let packet = |seed, port| {
        let service = Service::new(SERVICE, "x", port, &id(seed));
        service.announcement([8, 8, 8, 8].into(), true)
    };
    let from = |addr: &str| addr.parse::<SocketAddr>().unwrap();
    search.add(&packet(1, 7777), from("192.168.1.9:5353"));
    let found = Found {
        identity: id(1),
        addr: from("192.168.1.9:7777"),
    };
    assert_eq!(search.next().await, found);

    // Повтор, чужой порт, чужая сеть.
    search.add(&packet(1, 7777), from("192.168.1.9:5353"));
    search.add(&packet(2, 7777), from("192.168.1.9:5354"));
    search.add(&packet(2, 7777), from("192.168.2.9:5353"));
    assert!(search.ready.is_empty());

    // Другой узел на том же адресе и тот же узел на другом.
    search.add(&packet(2, 7777), from("192.168.1.9:5353"));
    search.add(&packet(1, 7778), from("192.168.1.9:5353"));
    search.add(&packet(1, 7777), from("192.168.1.10:5353"));
    assert_eq!(search.ready.len(), 3);

    for port in 1..2000 {
        search.add(&packet(3, port), from("192.168.1.9:5353"));
    }
    assert_eq!(search.seen.len(), MAX_FOUND);
}
