// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 rydin647

use proptest::prelude::*;

use super::*;
use crate::crypto::IdentityKey;

const SPEC: &str = include_str!("../../../SPEC.md");
const SERVICE: &str = "_zero._udp.local";
const LABEL: &str = "0123456789abcdef";
const ADDR: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 10);

fn alice() -> IdentityPublicKey {
    IdentityKey::from_seed(&[0xA1; 32]).public()
}

fn service() -> Service {
    Service::new(SERVICE, LABEL, 7777, &alice())
}

fn mdns() -> SocketAddr {
    "192.0.2.20:5353".parse().unwrap()
}

fn client() -> SocketAddr {
    "192.0.2.20:40000".parse().unwrap()
}

fn spec(label: &str) -> Vec<u8> {
    let section = SPEC.split("### 9.17.").nth(1).unwrap();
    let body = section.split(label).nth(1).unwrap();
    let hex: String = body
        .lines()
        .skip_while(|line| !line.starts_with("  "))
        .map_while(|line| line.strip_prefix("  "))
        .collect();
    let digits: Vec<_> = hex.chars().map(|c| c.to_digit(16).unwrap()).collect();
    digits.chunks(2).map(|d| (d[0] * 16 + d[1]) as u8).collect()
}

/// Запрос из нескольких вопросов: имя, тип, бит QU.
fn ask(questions: &[(&str, u16, bool)]) -> Vec<u8> {
    let mut out = header(0x1234, 0, [questions.len() as u16, 0, 0]);
    for &(name, typ, unicast) in questions {
        let class = if unicast {
            CLASS_IN | TOP_BIT
        } else {
            CLASS_IN
        };
        question(&mut out, &Name::new(name), typ, class);
    }
    out
}

fn found(packet: &[u8]) -> Vec<(IdentityPublicKey, u16)> {
    announced(packet, &Name::new(SERVICE))
}

fn replace(packet: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    let at = packet.windows(from.len()).position(|w| w == from).unwrap();
    [&packet[..at], to, &packet[at + from.len()..]].concat()
}

#[test]
fn spec_vector() {
    let (query, all) = (spec("Запрос PTR"), spec("Объявление: PTR"));
    let legacy = spec("Ответ на этот запрос");
    assert_eq!(super::query(&Name::new(SERVICE)), query);
    assert_eq!(service().announcement(ADDR, true), all);
    let reply = service().answer(&query, client(), ADDR);
    assert_eq!(reply, Some(Reply::Unicast(legacy.clone())));
    assert_eq!(found(&all), [(alice(), 7777)]);
    assert_eq!(found(&legacy), [(alice(), 7777)]);
}

#[test]
fn who_gets_the_answer() {
    let answer = |questions: &[_], from| service().answer(&ask(questions), from, ADDR);
    let ptr = (SERVICE, PTR, false);
    assert!(matches!(answer(&[ptr], mdns()), Some(Reply::Multicast(_))));
    let personal = (SERVICE, PTR, true);
    assert!(matches!(
        answer(&[personal], mdns()),
        Some(Reply::Unicast(_))
    ));
    // Хотя бы один вопрос задан всем — ответ всем.
    let mixed = answer(&[personal, ptr], mdns());
    assert!(matches!(mixed, Some(Reply::Multicast(_))));
    let Some(Reply::Unicast(reply)) = answer(&[ptr], client()) else {
        panic!()
    };
    assert_eq!(reply[..2], [0x12, 0x34]);
}

#[test]
fn answers_only_about_itself() {
    let (instance, host) = (format!("{LABEL}.{SERVICE}"), format!("{LABEL}.local"));
    let upper = SERVICE.to_uppercase();
    // Сколько записей попало в раздел ответов.
    for (name, typ, expected) in [
        (SERVICE, PTR, 1),
        (&upper, PTR, 1),
        (SERVICE, ANY, 1),
        (&instance, SRV, 1),
        (&instance, TXT, 1),
        (&instance, ANY, 2),
        (&host, A, 1),
        (&host, ANY, 1),
        (SERVICE, SRV, 0),
        (&host, PTR, 0),
        ("_http._tcp.local", PTR, 0),
        ("local", ANY, 0),
        (&format!("x.{SERVICE}"), SRV, 0),
    ] {
        let reply = service().answer(&ask(&[(name, typ, false)]), mdns(), ADDR);
        let Some(Reply::Multicast(reply)) = reply else {
            assert_eq!((reply, expected), (None, 0), "{name} {typ}");
            continue;
        };
        assert_eq!(reply[7], expected, "{name} {typ}");
        assert_eq!(reply[7] + reply[11], 4, "{name} {typ}");
        assert_eq!(found(&reply), [(alice(), 7777)]);
    }
    // Чужой вопрос рядом с нашим не повторяется в ответе.
    let both = ask(&[("_http._tcp.local", PTR, false), (SERVICE, PTR, false)]);
    let Some(Reply::Unicast(reply)) = service().answer(&both, client(), ADDR) else {
        panic!()
    };
    assert_eq!(reply[4..6], [0, 1]);
    assert_eq!(found(&reply), [(alice(), 7777)]);

    // Ответы, другие операции и другие классы — не вопросы.
    let mut query = ask(&[(SERVICE, PTR, false)]);
    for (at, value) in [(2, 0x84), (2, 0x28), (query.len() - 1, 3)] {
        let old = std::mem::replace(&mut query[at], value);
        assert_eq!(service().answer(&query, mdns(), ADDR), None, "{at}");
        query[at] = old;
    }
}

#[test]
fn known_answer_is_not_repeated() {
    let known = |label: &str, ttl, name: &str, typ| {
        let mut out = ask(&[(name, typ, false)]);
        out[7] = 1;
        question(&mut out, &Name::new(SERVICE), PTR, CLASS_IN);
        out.extend(u32::to_be_bytes(ttl));
        let target = Name::new(&format!("{label}.{SERVICE}")).0;
        out.extend((target.len() as u16).to_be_bytes());
        out.extend(target);
        service().answer(&out, mdns(), ADDR).is_none()
    };
    assert!(known(LABEL, 60, SERVICE, PTR));
    // Скоро истечёт, другой узел, другой вопрос.
    assert!(!known(LABEL, 59, SERVICE, PTR));
    assert!(!known("other", 120, SERVICE, PTR));
    assert!(!known(LABEL, 120, &format!("{LABEL}.{SERVICE}"), SRV));
}

#[test]
fn announcements_that_do_not_count() {
    let good = service().announcement(ADDR, true);
    assert!(found(&service().announcement(ADDR, false)).is_empty());
    let port = |port: u16| [&[0, 0, 0, 0], &port.to_be_bytes()[..], &[16]].concat();
    assert_eq!(found(&replace(&good, &port(7777), &port(1)))[0].1, 1);
    assert!(found(&replace(&good, &port(7777), &port(0))).is_empty());
    assert!(found(&replace(&good, b"\x03v=1", b"\x03v=2")).is_empty());
    assert!(found(&replace(&good, b"\x03v=1", b"\x03x=1")).is_empty());
    // Регистр ключа не важен, а записи без `=` и незнакомые пропускаются.
    assert_eq!(found(&replace(&good, b"\x03v=1", b"\x03V=1")).len(), 1);
    // `0` в Base58 нет, а с одной другой буквой ключ недопустим или чужой.
    assert!(found(&replace(&good, b"id=D", b"id=0")).is_empty());
    // Запрос с теми же записями ничего не объявляет.
    let mut query = good.clone();
    query[2] = 0;
    assert!(found(&query).is_empty());
    // Чужая служба.
    let other = Service::new("_http._udp.local", LABEL, 7777, &alice());
    assert!(found(&other.announcement(ADDR, true)).is_empty());
}

#[test]
fn txt_rules() {
    let id = bs58::encode(alice().as_bytes()).into_string();
    let txt = |entries: &[&str]| {
        let mut out = Vec::new();
        for entry in entries {
            out.push(entry.len() as u8);
            out.extend(entry.as_bytes());
        }
        identity(&out)
    };
    let good = format!("id={id}");
    let ok = Some(alice());
    assert_eq!(txt(&["v=1", &good]), ok);
    assert_eq!(txt(&["", "flag", "x=y", &good, "V=1", "v=2", "id=1"]), ok);
    assert_eq!(txt(&["v=2", "v=1", &good]), None);
    assert_eq!(txt(&["v=1"]), None);
    assert_eq!(txt(&[&good]), None);
    assert_eq!(txt(&["v=1", &format!("{good}1")]), None);
    assert_eq!(txt(&["v=1", &good[..good.len() - 2]]), None);
    // Точка малого порядка.
    let zero = bs58::encode([0; 32]).into_string();
    assert_eq!(txt(&["v=1", &format!("id={zero}")]), None);
    assert_eq!(identity(&[5, b'v']), None);
}

#[test]
fn compressed_names() {
    // "local" на 12, "_zero._udp" + ссылка на 19, затем ссылка на 19.
    let mut packet = vec![0; 12];
    packet.extend(b"\x05LOCAL\x00\x05_zero\x04_udp\xC0\x0C\xC0\x13");
    let name = Name::new(SERVICE);
    assert_eq!(Name::read(&packet, 19), Some((name.clone(), 32)));
    assert_eq!(Name::read(&packet, 32), Some((name, 34)));
    // Ссылки на себя, вперёд и по кругу.
    for bad in [&b"\xC0\x00"[..], b"\xC0\x02\x00", b"\x01a\xC0\x00", b"\xC0"] {
        assert_eq!(Name::read(bad, 0), None);
    }
    assert_eq!(Name::read(b"\x01a\xC0\x00", 2), None);
    assert_eq!(Name::read(b"\x40a\x00", 0), None);
    assert_eq!(Name::read(b"\x02a", 0), None);

    // Вместе с нулём в конце — 255 байт.
    let label = |len: usize| [&[len as u8][..], &vec![b'a'; len]].concat();
    let long = |last| [label(63), label(63), label(63), label(last), vec![0]].concat();
    assert_eq!(Name::read(&long(61), 0).unwrap().1, 255);
    assert_eq!(Name::read(&long(62), 0), None);
}

proptest! {
    #[test]
    fn garbage_is_harmless(bytes in prop::collection::vec(any::<u8>(), 0..200)) {
        let _ = found(&bytes);
        let _ = service().answer(&bytes, mdns(), ADDR);
    }

    #[test]
    fn damage_is_harmless(at in 0usize..285, value: u8, cut in 0usize..=285) {
        let mut packet = service().announcement(ADDR, true);
        packet[at] = value;
        prop_assert!(found(&packet).len() <= 1);
        packet.truncate(cut);
        prop_assert!(found(&packet).len() <= 1);
        let mut query = super::query(&Name::new(SERVICE));
        let len = query.len();
        query[at % len] = value;
        let _ = service().answer(&query, client(), ADDR);
    }
}
