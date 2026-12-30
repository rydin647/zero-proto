// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 rydin647

use super::*;
use proptest::prelude::*;

fn hex(s: &str) -> Vec<u8> {
    s.split_whitespace()
        .map(|b| u8::from_str_radix(b, 16).unwrap())
        .collect()
}

fn header(typ: FrameType, flags: Flags, length: usize) -> Header {
    Header {
        version: PROTOCOL_VERSION,
        typ,
        flags,
        ttl: 0,
        req_id: 0x1234_5678,
        seq: 0x42,
        length: length as u32,
    }
}

/// Режет фрейм так, как описано в §6.7–6.8. Хэши — заглушки: их считает crypto.rs.
fn split(frame: &[u8], max_data: usize) -> Vec<Vec<u8>> {
    let (orig, offset) = Header::parse(frame).unwrap();
    let body = &frame[offset..];
    let count = body.len().div_ceil(max_data).max(1);
    (0..count)
        .map(|i| {
            let chunk = &body[i * max_data..body.len().min((i + 1) * max_data)];
            let mut flags = Flags::FRAGMENTED | Flags::MESH_TRANSIT;
            flags.set(Flags::MORE_FRAGMENTS, i + 1 < count);
            Frame::Fragment {
                header: Header {
                    flags,
                    ttl: 15,
                    length: (FRAGMENT_META_SIZE + chunk.len()) as u32,
                    ..orig
                },
                meta: FragmentMeta {
                    orig_body_length: body.len() as u32,
                    fragment_index: i as u16,
                    fragment_count: count as u16,
                    orig_flags: orig.flags.difference(Flags::TRANSPORT),
                    fragment_hash: [0xAA; 16],
                    sender_hint: [0xBB; 8],
                },
                chunk,
            }
            .serialize()
            .unwrap()
        })
        .collect()
}

fn reassemble<'a>(fragments: impl Iterator<Item = &'a Vec<u8>>) -> Vec<u8> {
    let mut parts: Vec<_> = fragments
        .map(|raw| match Frame::parse(raw).unwrap() {
            Frame::Fragment {
                header,
                meta,
                chunk,
            } => (header, meta, chunk),
            other => panic!("not a fragment: {other:?}"),
        })
        .collect();
    parts.sort_by_key(|(_, meta, _)| meta.fragment_index);
    let (header, meta, _) = parts[0];
    let mut out = meta.original_header(&header).serialize().to_vec();
    for (_, _, chunk) in &parts {
        out.extend_from_slice(chunk);
    }
    out
}

// ---- Test Vectors из SPEC.md §9 ----

#[test]
fn tv1_ping() {
    let raw = hex("01 01 00 00 00 00 00 01 00 00 00 01 00 00 00 09 00 00 00 00 00 00 00 00 01");
    let frame = Frame::parse(&raw).unwrap();
    let expected = Frame::Plain {
        header: Header {
            version: 1,
            typ: FrameType::Ping,
            flags: Flags::empty(),
            ttl: 0,
            req_id: 1,
            seq: 1,
            length: 9,
        },
        payload: &[0, 0, 0, 0, 0, 0, 0, 0, 1],
    };
    assert_eq!(frame, expected);
    assert_eq!(expected.serialize().unwrap(), raw);
}

#[test]
fn tv2_signed_data_response() {
    let head = hex("01 23 18 00 12 34 56 78 00 00 00 42 00 00 00 11");
    let body = hex("01 00 00 00 00 00 00 00 01 23 20 48 65 6c 6c 6f 0a");
    assert_eq!(&body[9..], b"# Hello\n");
    let raw = [&head[..], &body, &[0x5A; 64]].concat();

    let frame = Frame::parse(&raw).unwrap();
    let Frame::Signed {
        header,
        payload,
        signature,
    } = frame
    else {
        panic!("expected Signed, got {frame:?}");
    };
    assert_eq!(header.typ, FrameType::DataResponse);
    assert_eq!(header.flags, Flags::RESPONSE | Flags::HAS_SIGNATURE);
    assert_eq!((header.req_id, header.seq), (0x1234_5678, 0x42));
    assert_eq!(payload, body);
    assert_eq!(signature, [0x5A; 64]);
    assert_eq!(header.canonicalize_for_signature()[..], head);
    let signing_input = [b"zero-v1-frame\0", &head[..], payload].concat();
    assert_eq!(signing_input.len(), 47);
    assert_eq!(frame.serialize().unwrap(), raw);
}

#[test]
fn tv3_private_message_layout() {
    // message_id + 4 ключа + nonce24 + ciphertext (8 B) + Poly1305-тег
    let payload = vec![0xC7; 16 + 4 * 32 + 24 + 8 + 16];
    let mut raw = hex("01 30 02 00 AB CD EF 01 00 00 00 99 00 00 00 C0");
    raw.extend_from_slice(&payload);

    let frame = Frame::parse(&raw).unwrap();
    assert!(matches!(frame, Frame::Encrypted { payload: p, .. } if p == payload));
    assert_eq!(frame.header().typ, FrameType::MsgPrivate);
    assert_eq!(frame.header().req_id, 0xABCD_EF01);
    assert_eq!(frame.serialize().unwrap(), raw);
}

#[test]
fn tv6_ble_fragments() {
    let payload: Vec<u8> = (0..700).map(|i| i as u8).collect();
    let orig = Frame::Plain {
        header: header(FrameType::MsgFeed, Flags::empty(), 700),
        payload: &payload,
    }
    .serialize()
    .unwrap();

    let fragments = split(&orig, MAX_MESH_BLE_FRAG_DATA);
    assert_eq!(fragments.len(), 2);

    // FLAGS, TTL и LENGTH на проводе
    assert_eq!(fragments[0][2..4], [0x64, 0x0F]);
    assert_eq!(fragments[0][12..16], [0x00, 0x00, 0x01, 0xD8]);
    assert_eq!(fragments[1][2..4], [0x44, 0x0F]);
    assert_eq!(fragments[1][12..16], [0x00, 0x00, 0x01, 0x2C]);

    // orig_body_length, index, count, signature_at_end, orig_flags, reserved
    assert_eq!(
        fragments[0][16..28],
        hex("00 00 02 BC 00 00 00 02 00 00 00 00")
    );
    assert_eq!(
        fragments[1][16..28],
        hex("00 00 02 BC 00 01 00 02 00 00 00 00")
    );
    assert_eq!(fragments[0][28..44], [0xAA; 16]);
    assert_eq!(fragments[0][44..52], [0xBB; 8]);
    assert_eq!(fragments[0][52..], payload[..436]);
    assert_eq!(fragments[1][52..], payload[436..]);

    let on_wire = |f: &Vec<u8>| NOISE_NONCE_SIZE + f.len() + NOISE_TAG_SIZE;
    assert_eq!(on_wire(&fragments[0]), MAX_MESH_BLE_FRAME);
    assert_eq!(on_wire(&fragments[1]), 340);

    assert_eq!(reassemble(fragments.iter().rev()), orig);
}

// ---- Реестры и маски: полный перебор ----

#[test]
fn every_type_byte() {
    use FrameType::*;
    // Коды переписаны из §7.1 отдельно от enum, чтобы поймать опечатку в нём.
    let registry = [
        (0x01, Ping),
        (0x02, Pong),
        (0x03, Hello),
        (0x10, FindNode),
        (0x11, Nodes),
        (0x12, DhtPut),
        (0x13, DhtGet),
        (0x14, DhtValue),
        (0x15, DhtAck),
        (0x20, GetResource),
        (0x21, ResourceManifest),
        (0x22, ImmutableManifest),
        (0x23, DataResponse),
        (0x24, ChunkReq),
        (0x25, ChunkData),
        (0x26, Subscribe),
        (0x27, Unsubscribe),
        (0x28, SubscribeAck),
        (0x30, MsgPrivate),
        (0x31, MsgFeed),
        (0x32, MsgAck),
        (0x40, StoreMailbox),
        (0x41, GetMailbox),
        (0x42, MailboxResponse),
        (0xFF, Error),
    ];
    assert_eq!(FrameType::ALL, registry.map(|(_, t)| t));
    for byte in 0..=u8::MAX {
        let expected = registry
            .iter()
            .find(|(code, _)| *code == byte)
            .map(|(_, t)| *t)
            .ok_or(FrameError::UnknownType(byte));
        assert_eq!(FrameType::try_from(byte), expected);
        if let Ok(t) = expected {
            assert_eq!(t as u8, byte);
        }
    }
}

#[test]
fn every_flags_byte() {
    // Правила §4.2, записанные на голых масках, без bitflags.
    for b in 0..=u8::MAX {
        let expected = if b & 0x80 != 0 {
            Err(FrameError::ReservedFlagSet(b))
        } else if b & 0x40 != 0 && b & 0x1B != 0 {
            Err(FrameError::NonTransportFlagsOnFragment(b))
        } else if b & 0x60 == 0x20 {
            Err(FrameError::MoreFragmentsWithoutFragmented)
        } else if b & 0x0A == 0x0A {
            Err(FrameError::EncryptedAndSigned)
        } else {
            Ok(b)
        };
        assert_eq!(
            Flags::parse(b).map(|f| f.bits()),
            expected,
            "FLAGS {b:#04x}"
        );
    }
}

#[test]
fn canonical_header_survives_relay() {
    let mut h = header(FrameType::MsgFeed, Flags::HAS_SIGNATURE, 5);
    let at_origin = h.canonicalize_for_signature();
    h.flags |= Flags::MESH_TRANSIT;
    for ttl in 0..=15 {
        h.ttl = ttl;
        assert_eq!(h.canonicalize_for_signature(), at_origin);
    }
    h.flags |= Flags::COMPRESSED;
    assert_ne!(h.canonicalize_for_signature(), at_origin);
}

// ---- Отказы ----

#[test]
fn truncated_at_every_length() {
    let raw = Frame::Signed {
        header: header(FrameType::MsgFeed, Flags::HAS_SIGNATURE, 5),
        payload: b"hello",
        signature: [7; 64],
    }
    .serialize()
    .unwrap();
    for have in 0..raw.len() {
        let need = if have < HEADER_SIZE {
            HEADER_SIZE
        } else {
            raw.len()
        };
        assert_eq!(
            Frame::parse(&raw[..have]),
            Err(FrameError::Truncated { need, have })
        );
    }
}

#[test]
fn rejects_malformed_headers() {
    let good = hex("01 01 00 00 00 00 00 01 00 00 00 01 00 00 00 00");
    let with = |at: usize, bytes: &[u8]| {
        let mut raw = good.clone();
        raw[at..at + bytes.len()].copy_from_slice(bytes);
        Frame::parse(&raw).map(|_| ())
    };
    assert_eq!(with(0, &[1]), Ok(()));
    assert_eq!(with(0, &[2]), Err(FrameError::UnsupportedVersion(2)));
    assert_eq!(with(1, &[0x04]), Err(FrameError::UnknownType(0x04)));
    // Чужая версия важнее остальных ошибок: на неё не отвечают ERROR.
    assert_eq!(
        with(0, &[2, 0x03, 0x80]),
        Err(FrameError::UnsupportedVersion(2))
    );

    let mut long = good.clone();
    long.push(0);
    assert_eq!(
        Frame::parse(&long),
        Err(FrameError::LengthMismatch {
            expected: 16,
            actual: 17
        })
    );
}

#[test]
fn every_ttl_byte() {
    for ttl in 0..=u8::MAX {
        for (flags, max) in [
            (Flags::empty(), 0),
            (Flags::MESH_TRANSIT, 15),
            (Flags::FRAGMENTED, 0),
            (Flags::FRAGMENTED | Flags::MESH_TRANSIT, 15),
        ] {
            let mut h = header(FrameType::Ping, flags, 0);
            h.ttl = ttl;
            let expected = if ttl <= max {
                Ok((h, HEADER_SIZE))
            } else {
                Err(FrameError::InvalidTtl(ttl))
            };
            assert_eq!(Header::parse(&h.serialize()), expected);
        }
    }
}

#[test]
fn length_limit_is_inclusive() {
    let at = |length| {
        let mut h = header(FrameType::ChunkData, Flags::empty(), 0);
        h.length = length;
        Header::parse(&h.serialize()).map(|_| ())
    };
    assert_eq!(at(MAX_PAYLOAD_LENGTH), Ok(()));
    assert_eq!(
        at(MAX_PAYLOAD_LENGTH + 1),
        Err(FrameError::TooLarge(16_777_217))
    );
    assert_eq!(at(u32::MAX), Err(FrameError::TooLarge(u32::MAX as usize)));
}

#[test]
fn rejects_malformed_fragments() {
    // Первый из двух фрагментов тела в 10 байт, данные — 4 байта.
    let good = hex("01 31 64 0F 00 00 00 01 00 00 00 01 00 00 00 28 \
         00 00 00 0A 00 00 00 02 00 00 00 00 \
         AA AA AA AA AA AA AA AA AA AA AA AA AA AA AA AA \
         BB BB BB BB BB BB BB BB 01 02 03 04");
    let with = |at: usize, bytes: &[u8]| {
        let mut raw = good.clone();
        raw[at..at + bytes.len()].copy_from_slice(bytes);
        Frame::parse(&raw).map(|_| ())
    };
    let bad = |why| Err(FrameError::InvalidFragmentMeta(why));

    assert_eq!(with(0, &[1]), Ok(()));
    assert_eq!(with(22, &[0, 0]), bad("fragment_count is 0"));
    assert_eq!(with(20, &[0, 2]), bad("fragment_index out of range"));
    assert_eq!(
        with(20, &[0, 1]),
        bad("MORE_FRAGMENTS contradicts fragment_index")
    );
    assert_eq!(
        with(2, &[0x44]),
        bad("MORE_FRAGMENTS contradicts fragment_index")
    );
    assert_eq!(
        with(24, &[1]),
        bad("orig_signature_at_end contradicts orig_flags")
    );
    assert_eq!(
        with(25, &[0x08]),
        bad("orig_signature_at_end contradicts orig_flags")
    );
    assert_eq!(
        with(24, &[1, 0x08]),
        bad("orig_body_length shorter than signature")
    );
    assert_eq!(with(25, &[0x04]), bad("transport bits in orig_flags"));
    assert_eq!(with(25, &[0x80]), Err(FrameError::ReservedFlagSet(0x80)));
    assert_eq!(with(24, &[1, 0x0A]), Err(FrameError::EncryptedAndSigned));
    assert_eq!(with(27, &[1]), bad("reserved bytes not zero"));
    assert_eq!(
        with(16, &[0, 0, 0, 3]),
        bad("chunk longer than orig_body_length")
    );
    assert_eq!(
        with(16, &[0xFF; 4]),
        Err(FrameError::TooLarge(u32::MAX as usize))
    );

    let mut short = good[..HEADER_SIZE + 35].to_vec();
    short[15] = 35;
    assert_eq!(
        Frame::parse(&short).map(|_| ()),
        bad("shorter than 36 bytes")
    );
}

#[test]
fn serialize_refuses_inconsistent_frames() {
    let plain = |flags, length| {
        Frame::Plain {
            header: header(FrameType::Ping, flags, length),
            payload: b"abc",
        }
        .serialize()
        .map(|_| ())
    };
    assert_eq!(plain(Flags::empty(), 3), Ok(()));
    assert_eq!(
        plain(Flags::empty(), 4),
        Err(FrameError::LengthMismatch {
            expected: 4,
            actual: 3
        })
    );
    assert_eq!(
        plain(Flags::HAS_SIGNATURE, 3),
        Err(FrameError::VariantMismatch(0x08))
    );
    assert_eq!(
        plain(Flags::ENCRYPTED, 3),
        Err(FrameError::VariantMismatch(0x02))
    );
    assert_eq!(
        plain(Flags::FRAGMENTED, 3),
        Err(FrameError::VariantMismatch(0x40))
    );
}

// ---- Property-тесты ----

prop_compose! {
    /// Корректный целый (не фрагментированный) фрейм в байтах.
    fn whole_frame(max: usize)(
        typ in prop::sample::select(FrameType::ALL),
        kind in 0..3u8,
        extra in 0..8u8,
        mesh_ttl in 0..=15u8,
        req_id: u32,
        seq: u32,
        payload in prop::collection::vec(any::<u8>(), 0..max),
        sig in prop::collection::vec(any::<u8>(), 64),
    ) -> Vec<u8> {
        let mut flags = Flags::empty();
        flags.set(Flags::COMPRESSED, extra & 1 != 0);
        flags.set(Flags::MESH_TRANSIT, extra & 2 != 0);
        flags.set(Flags::RESPONSE, extra & 4 != 0);
        let ttl = if flags.contains(Flags::MESH_TRANSIT) { mesh_ttl } else { 0 };
        flags |= [Flags::empty(), Flags::ENCRYPTED, Flags::HAS_SIGNATURE][kind as usize];
        let header = Header {
            version: 1, typ, flags, ttl, req_id, seq, length: payload.len() as u32,
        };
        let payload = &payload[..];
        match kind {
            0 => Frame::Plain { header, payload },
            1 => Frame::Encrypted { header, payload },
            _ => Frame::Signed { header, payload, signature: sig.try_into().unwrap() },
        }
        .serialize()
        .unwrap()
    }
}

proptest! {
    #[test]
    fn roundtrip(raw in whole_frame(2000)) {
        let frame = Frame::parse(&raw).unwrap();
        prop_assert_eq!(frame.serialize().unwrap(), raw);
    }

    /// Любые фрагменты собираются обратно в исходный фрейм, в том числе когда
    /// граница проходит внутри SIGNATURE. TTL и MESH_TRANSIT при этом обнуляются.
    #[test]
    fn fragment_roundtrip(raw in whole_frame(1500), max_data in 1..=1324usize) {
        let mut expected = raw.clone();
        expected[2] &= !0x04;
        expected[3] = 0;
        let fragments = split(&raw, max_data);
        prop_assert_eq!(reassemble(fragments.iter().rev()), expected);
    }

    #[test]
    fn arbitrary_bytes_never_panic(raw in prop::collection::vec(any::<u8>(), 0..200)) {
        let _ = Frame::parse(&raw);
        let _ = FragmentMeta::parse(&raw);
    }

    /// Порча начала корректного фрейма: либо ошибка, либо ровно те же байты
    /// на выходе. Двух разных записей одного фрейма не бывает.
    #[test]
    fn accepted_means_canonical(
        raw in whole_frame(300),
        fragment: bool,
        at in 0..52usize,
        value: u8,
    ) {
        let mut raw = if fragment { split(&raw, 100).remove(0) } else { raw };
        let at = at % raw.len();
        raw[at] = value;
        if let Ok(frame) = Frame::parse(&raw) {
            prop_assert_eq!(frame.serialize().unwrap(), raw);
        }
    }
}

#[test]
fn hello_vector_18() {
    let payload = [1, 1, 0, 0, 0, 0, 0, 0, 0, 3];
    let header = Header {
        version: PROTOCOL_VERSION,
        typ: FrameType::Hello,
        flags: Flags::empty(),
        ttl: 0,
        req_id: 1,
        seq: 1,
        length: 10,
    };
    let raw = Frame::Plain {
        header,
        payload: &payload,
    }
    .serialize()
    .unwrap();
    assert_eq!(
        raw,
        hex("01 03 00 00 00 00 00 01 00 00 00 01 00 00 00 0a 01 01 00 00 00 00 00 00 00 03")
    );
}
