// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 rydin647

use proptest::prelude::*;

use super::*;

const SPEC: &str = include_str!("../../SPEC.md");

#[test]
fn codes_match_the_specification() {
    let table = SPEC.split("### 7.3. Реестр ошибок").nth(1).unwrap();
    let table = table.split("### 7.4").next().unwrap();
    let rows: Vec<(String, String)> = table
        .lines()
        .filter_map(|line| line.strip_prefix("| `0x"))
        .map(|row| {
            let mut cells = row.split('|').map(|cell| cell.replace('`', ""));
            let mut cell = || cells.next().unwrap().trim().to_owned();
            (cell(), cell())
        })
        .collect();
    let ours: Vec<_> = ErrorCode::ALL
        .iter()
        .map(|code| (format!("{:02X}", *code as u8), code.name().to_owned()))
        .collect();
    assert_eq!(rows[0], ("00".into(), "OK".into()));
    assert_eq!(rows[1..], ours);
}

#[test]
fn ping_format() {
    let ping = Ping {
        nonce: 1,
        observe: true,
    };
    assert_eq!(ping.serialize(), [1, 0, 0, 0, 0, 0, 0, 0, 1]);
    assert_eq!(Ping::parse(&ping.serialize()), Some(ping));
    for bad in [&[][..], &[0; 8], &[0; 10], &[2, 0, 0, 0, 0, 0, 0, 0, 0]] {
        assert_eq!(Ping::parse(bad), None);
    }
}

#[test]
fn pong_format() {
    let pong = |addr: &str| Pong {
        nonce: 7,
        observed: Some(addr.parse().unwrap()),
    };
    let v4 = pong("192.0.2.1:258").serialize();
    assert_eq!(v4[8..], [4, 192, 0, 2, 1, 1, 2]);
    assert_eq!(pong("[::ffff:192.0.2.1]:258").serialize(), v4);
    let v6 = pong("[2001:db8::1]:1");
    assert_eq!(v6.serialize().len(), 8 + 1 + 16 + 2);
    for pong in [pong("192.0.2.1:258"), v6] {
        let bytes = pong.serialize();
        assert_eq!(Pong::parse(&bytes), Some(pong));
        for len in 0..bytes.len() {
            // Ровно 8 байт — ответ на обычный PING.
            assert_eq!(Pong::parse(&bytes[..len]).is_some(), len == 8);
        }
        assert_eq!(Pong::parse(&[&bytes[..], &[0]].concat()), None);
    }
    let mut wrong_version = v4;
    wrong_version[8] = 5;
    assert_eq!(Pong::parse(&wrong_version), None);
}

#[test]
fn error_format() {
    let error = ErrorMessage::new(ErrorCode::KeyRevoked, "отозван", 9);
    let bytes = error.serialize();
    assert_eq!(bytes[..3], [0x0A, 0, 14]);
    assert_eq!(bytes[bytes.len() - 4..], [0, 0, 0, 9]);
    assert_eq!(ErrorMessage::parse(&bytes), Some(error.clone()));
    assert_eq!(error.to_string(), "KEY_REVOKED (отозван)");
    assert_eq!(ErrorMessage::parse(&bytes[..bytes.len() - 1]), None);
    assert_eq!(ErrorMessage::parse(&[&bytes[..], &[0]].concat()), None);

    // Незнакомый код — не ошибка разбора.
    let unknown = ErrorMessage::parse(&[0xEE, 0, 0, 0, 0, 0, 0]).unwrap();
    assert_eq!(unknown.to_string(), "unknown error: 0xEE");
    assert_eq!(ErrorMessage::parse(&[1, 0, 1, 0xFF, 0, 0, 0, 0]), None);
}

#[test]
fn error_text_is_limited_and_cleaned() {
    let long = ErrorMessage::new(ErrorCode::BadRequest, &format!("a{}", "б".repeat(300)), 0);
    assert_eq!(long.message.len(), 511);
    assert!(ErrorMessage::parse(&long.serialize()).is_some());
    let mut bytes = vec![1, 2, 1];
    bytes.extend([b'x'; 513]);
    bytes.extend([0; 4]);
    assert_eq!(ErrorMessage::parse(&bytes), None);

    let hostile = ErrorMessage::new(ErrorCode::BadRequest, "\u{1b}[31m\na\u{202e}b", 0);
    let parsed = ErrorMessage::parse(&hostile.serialize()).unwrap();
    assert_eq!(parsed.message, "[31mab");
}

proptest! {
    #[test]
    fn never_panics(bytes in prop::collection::vec(any::<u8>(), 0..64)) {
        let _ = Ping::parse(&bytes);
        let _ = Pong::parse(&bytes);
        let _ = ErrorMessage::parse(&bytes);
    }
}

#[test]
fn hello_format_and_negotiation() {
    let hello = Hello::ours();
    assert_eq!(hello.serialize(), [1, 1, 0, 0, 0, 0, 0, 0, 0, 3]);
    assert_eq!(Hello::parse(&hello.serialize()), Some(hello));
    assert_eq!(Hello::parse(&hello.serialize()[..9]), None);
    assert_eq!(Hello::parse(&[2, 1, 0, 0, 0, 0, 0, 0, 0, 0]), None);
    assert_eq!(
        hello.negotiate(),
        Ok(Negotiated {
            minor: 1,
            features: FEATURE_PARALLEL_STREAMS | FEATURE_PUSH_SUBSCRIBE
        })
    );
    // Будущее расширение собеседника нам не мешает: берём свою младшую версию,
    // а его биты возможностей молча отбрасываем.
    let future = Hello {
        min_version: 1,
        max_version: 2,
        features: u64::MAX,
    };
    assert_eq!(future.negotiate(), hello.negotiate());
    assert!(hello.negotiate().unwrap().parallel_streams());
    assert!(hello.negotiate().unwrap().push_subscribe());
    assert!(!Negotiated::BASELINE.parallel_streams());
    assert!(!Negotiated::BASELINE.push_subscribe());
    // Общая версия не находится в обе стороны.
    for alien in [
        Hello {
            min_version: 2,
            max_version: 2,
            features: 0,
        },
        Hello {
            min_version: 0,
            max_version: 0,
            features: 0,
        },
    ] {
        assert_eq!(alien.negotiate(), Err(ErrorCode::VersionUnsupported));
    }
    assert_eq!(Negotiated::BASELINE.minor, 0);
}
