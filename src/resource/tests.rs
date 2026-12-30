// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 rydin647

//! Векторы посчитаны на Python и стоят в SPEC.md §9.12.

use proptest::prelude::*;

use super::*;
use crate::chain::MIN_PLAUSIBLE_TIME;
use crate::crypto::{merkle_node, path_hash};

const SPEC: &str = include_str!("../../SPEC.md");
const DAY: u64 = 86_400;
const T0: u64 = MIN_PLAUSIBLE_TIME;
const NOW: Clock = Clock::Trusted(T0 + 10 * DAY);
const TEXT: &[u8] = b"# Hello\n";
const ZT: &str = "text/zerotext";

const TAGS: &str = "010016020370327010d0bfd180d0bed182d0bed0bad0bed0bb";
const MANIFEST_1_SIG: &str = "bf849e332b47c680080febbdb91cc105c054f09ec068f7b8b351ae907cf9c1318c8a279ad24cfc619b1e9504c9a86faf9fe797b3753463fe07362b986948830d";
const BODY_1_HASH: &str = "ce14d0a3a455f3cd207d48c0292a70e104b1c7a9c1169ec266ba7b48e1e74970";
const MANIFEST_2_SIG: &str = "60b3416a435e7003b6cfab6b5addc508b87c41b6c66db8b0645a6188440d472785f85e2e3802a71f06909bafe467ea9bce182a9d79c7a7662ab6ab17fc8e8708";
const IMMUTABLE: &str = "01b907bbce9bff6d6b1fe70c3f927b74f234494f261abffbe922c17aada05229070000000000000008000400000000000101010001b907bbce9bff6d6b1fe70c3f927b74f234494f261abffbe922c17aada0522907";

// Смещения полей в теле (§5.3), когда mime — `text/zerotext`.
const AT_SIZE: usize = 81;
const AT_CHUNK_SIZE: usize = 89;
const AT_CHUNK_COUNT: usize = 93;
const AT_MIME: usize = 131;
const AT_FLAGS: usize = 176;
const AT_EXTENSIONS: usize = 179;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn key() -> IdentityKey {
    IdentityKey::from_seed(&[0xA1; 32])
}

fn path() -> Hash {
    path_hash("blog/post-1")
}

fn published(text: &[u8]) -> Published {
    Published::new(text, ZT).unwrap()
}

/// Манифест 1 из §9.12.
fn m1() -> ResourceManifest {
    let mut m = ResourceManifest::first(path(), T0, published(TEXT));
    m.set_tags(&["p2p", "протокол"]).unwrap();
    m
}

/// Манифест 2 из §9.12.
fn m2() -> ResourceManifest {
    m1().tombstone(T0 + DAY).unwrap()
}

fn wire(m: &ResourceManifest) -> Vec<u8> {
    m.sign(&key()).unwrap()
}

/// Подписывает произвольное тело, в том числе такое, которое `sign` не выпустит.
fn signed(body: &[u8]) -> Vec<u8> {
    [body, &key().sign_resource_manifest(body)].concat()
}

fn open(wire: &[u8]) -> Result<ResourceManifest, ResourceError> {
    ResourceManifest::open(wire, &key().public(), &path())
}

fn state(m: &ResourceManifest) -> ResourceState {
    ResourceState::new(key().public(), path(), &wire(m), NOW).unwrap()
}

fn malformed<T: std::fmt::Debug>(result: Result<T, ResourceError>, reason: &str) {
    match result {
        Err(ResourceError::Malformed(actual)) => assert_eq!(actual, reason),
        other => panic!("expected {reason:?}, got {other:?}"),
    }
}

/// Тело манифеста 1 с заменёнными байтами.
fn patched(at: usize, bytes: &[u8]) -> Result<ResourceManifest, ResourceError> {
    let mut body = m1().body().unwrap();
    body[at..at + bytes.len()].copy_from_slice(bytes);
    open(&signed(&body))
}

/// Тело манифеста 1 с другим полем `extensions`.
fn with_extensions(extensions: &[u8]) -> Result<ResourceManifest, ResourceError> {
    let mut body = m1().body().unwrap();
    body.truncate(AT_EXTENSIONS - 2);
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(extensions);
    open(&signed(&body))
}

fn tlv(kind: u8, value: &[u8]) -> Vec<u8> {
    [&[kind], &(value.len() as u16).to_be_bytes()[..], value].concat()
}

// ----------------------------------------------------------- векторы

#[test]
fn vectors() {
    let (w1, w2) = (wire(&m1()), wire(&m2()));
    assert_eq!((w1.len(), w2.len()), (268, 230));
    assert_eq!(hex(&w1[AT_EXTENSIONS..204]), TAGS);
    assert_eq!(hex(&w1[204..]), MANIFEST_1_SIG);
    assert_eq!(hex(&m2().previous_manifest_hash), BODY_1_HASH);
    assert_eq!(hex(&w2[166..]), MANIFEST_2_SIG);
    assert_eq!(open(&w1), Ok(m1()));
    assert_eq!(open(&w2), Ok(m2()));

    let immutable = ImmutableManifest::new(TEXT, ZT).unwrap();
    let bytes = immutable.serialize().unwrap();
    assert_eq!(hex(&bytes), IMMUTABLE);
    let root = immutable.content.merkle_root;
    assert_eq!(ImmutableManifest::parse(&bytes, &root), Ok(immutable));

    // В документе значения разбиты на строки.
    let flat: String = SPEC.split_whitespace().collect();
    for vector in [TAGS, MANIFEST_1_SIG, BODY_1_HASH, MANIFEST_2_SIG, IMMUTABLE] {
        assert!(flat.contains(vector), "{vector} is not in SPEC.md");
    }
}

// ----------------------------------------------------------- формат

#[test]
fn signature_covers_every_byte() {
    let wire = wire(&m1());
    for i in 0..wire.len() {
        let mut bad = wire.clone();
        bad[i] ^= 1;
        assert!(matches!(open(&bad), Err(ResourceError::Crypto(_))), "{i}");
    }
    let other = IdentityKey::from_seed(&[0xB1; 32]).public();
    assert!(matches!(
        ResourceManifest::open(&wire, &other, &path()),
        Err(ResourceError::Crypto(_))
    ));
}

#[test]
fn truncated_or_extended_body_is_rejected() {
    let body = m1().body().unwrap();
    for len in 0..body.len() {
        assert!(
            matches!(
                open(&signed(&body[..len])),
                Err(ResourceError::Malformed(_))
            ),
            "{len}"
        );
    }
    malformed(open(&signed(&[&body[..], &[0]].concat())), "trailing bytes");
    malformed(open(&[0; SIGNATURE_SIZE - 1]), "truncated");
}

#[test]
fn fixed_fields_are_checked() {
    malformed(patched(0, &[2]), "unknown version");
    malformed(
        patched(AT_SIZE, &0u64.to_be_bytes()),
        "chunk_count contradicts content_size",
    );
    malformed(
        patched(AT_CHUNK_SIZE, &(CHUNK_SIZE * 2).to_be_bytes()),
        "unsupported chunk_size",
    );
    malformed(
        patched(AT_CHUNK_COUNT, &2u32.to_be_bytes()),
        "chunk_count contradicts content_size",
    );
    malformed(patched(AT_MIME, &[0xFF]), "not UTF-8");
    for flags in [2, 3, 0x80] {
        malformed(patched(AT_FLAGS, &[flags]), "reserved flags set");
    }
    malformed(patched(AT_FLAGS, &[1]), "tombstone with content");
}

#[test]
fn content_size_limits() {
    let mut m = m1();
    let mut with_size = |size| {
        m.published.as_mut().unwrap().content.size = size;
        m.sign(&key()).and_then(|w| open(&w)).map(|m| {
            let content = m.published.unwrap().content;
            assert_eq!(content.size, size);
            content.chunk_count()
        })
    };
    malformed(with_size(0), "empty content");
    assert_eq!(with_size(1), Ok(1));
    assert_eq!(with_size(262_144), Ok(1));
    assert_eq!(with_size(262_145), Ok(2));
    assert_eq!(with_size(1 << 40), Ok(1 << 22));
    malformed(with_size((1 << 40) + 1), "content_size over 1 TiB");
    malformed(with_size(u64::MAX), "content_size over 1 TiB");

    // То же при разборе чужого тела с согласованным chunk_count.
    let mut sizes = ((1u64 << 40) + 1).to_be_bytes().to_vec();
    sizes.extend(CHUNK_SIZE.to_be_bytes());
    sizes.extend(((1u32 << 22) + 1).to_be_bytes());
    malformed(patched(AT_SIZE, &sizes), "content_size over 1 TiB");
    malformed(Published::new(b"", ZT), "empty content");
}

#[test]
fn mime_length_limits() {
    let with_mime = |mime: String| {
        let p = Published::new(TEXT, &mime).unwrap();
        let w = ResourceManifest::first(path(), T0, p).sign(&key())?;
        assert_eq!(open(&w)?.published.unwrap().content.mime, mime);
        Ok(())
    };
    malformed(with_mime(String::new()), "empty mime");
    assert_eq!(with_mime("x".into()), Ok(()));
    assert_eq!(with_mime("x".repeat(255)), Ok(()));
    malformed(with_mime("x".repeat(256)), "mime over 255 bytes");
    malformed(with_mime("x".repeat(65_536)), "field over 65535 bytes");
}

#[test]
fn tombstone_must_be_empty() {
    let body = m2().body().unwrap();
    assert_eq!(open(&signed(&body)), Ok(m2()));
    // По одному байту в content_hash и merkle_root.
    for at in [49, 97] {
        let mut bad = body.clone();
        bad[at] = 1;
        malformed(open(&signed(&bad)), "tombstone with content");
    }
    let mut sized = body.clone();
    sized[AT_SIZE + 7] = 1;
    sized[AT_CHUNK_COUNT + 3] = 1;
    malformed(open(&signed(&sized)), "tombstone with content");
    let mut typed = body;
    typed[130] = 1;
    typed.insert(131, b'x');
    malformed(open(&signed(&typed)), "tombstone with content");
}

// -------------------------------------------------------------- теги

#[test]
fn tag_limits() {
    let mut m = m1();
    assert_eq!(m.tags(), ["p2p", "протокол"]);

    // 64 байта, а не символа: здесь 32 двухбайтные буквы.
    let longest = "ж".repeat(32);
    let full = vec![longest.as_str(); 16];
    m.set_tags(&full).unwrap();
    assert_eq!(open(&wire(&m)).unwrap().tags(), full);

    let before = m.clone();
    malformed(m.set_tags(&["x"; 17]), "number of tags is not 1..=16");
    malformed(m.set_tags(&["x"; 257]), "number of tags is not 1..=16");
    malformed(m.set_tags(&[&"x".repeat(65)]), "tag length is not 1..=64");
    malformed(m.set_tags(&[&"x".repeat(257)]), "tag length is not 1..=64");
    malformed(m.set_tags(&[""]), "tag length is not 1..=64");
    assert_eq!(m, before);

    m.set_tags(&[]).unwrap();
    assert_eq!(m.extensions, []);
    assert!(m.tags().is_empty());
}

#[test]
fn malformed_tags_are_rejected() {
    let tags = |value: &[u8]| with_extensions(&tlv(1, value));
    assert_eq!(tags(b"\x01\x01a").unwrap().tags(), ["a"]);
    malformed(tags(b""), "truncated");
    malformed(tags(b"\x00"), "number of tags is not 1..=16");
    malformed(tags(b"\x01\x00"), "tag length is not 1..=64");
    malformed(tags(b"\x01\x02a"), "truncated");
    malformed(tags(b"\x02\x01a"), "truncated");
    malformed(tags(b"\x01\x01ab"), "trailing bytes");
    malformed(tags(b"\x01\x01\xFF"), "not UTF-8");

    let tag = tlv(1, b"\x01\x01a");
    malformed(with_extensions(&[&tag[..], &tag].concat()), "repeated TAGS");
}

#[test]
fn unknown_extensions_are_kept() {
    let unknown = [tlv(0, b""), tlv(0xFF, b"\xFF\x00"), tlv(0xFF, b"twice")].concat();
    let extensions = [&unknown[..], &tlv(1, b"\x01\x01a")].concat();
    let m = with_extensions(&extensions).unwrap();
    assert_eq!(m.tags(), ["a"]);
    assert_eq!(m.extensions.len(), 4);
    // Тело собирается байт в байт, поэтому цепочка не рвётся.
    assert!(m.body().unwrap().ends_with(&extensions));

    let mut retagged = m.clone();
    retagged.set_tags(&["b"]).unwrap();
    assert_eq!(retagged.tags(), ["b"]);
    assert_eq!(retagged.extensions[1..], m.extensions[..3]);

    // Запись выходит за границу поля.
    malformed(with_extensions(&[2, 0, 1]), "truncated");
    malformed(with_extensions(&[2, 0]), "truncated");
}

#[test]
fn extensions_size_limit() {
    let mut m = m1();
    m.published.as_mut().unwrap().content.mime = "x".repeat(255);
    let mut with_value = |len| {
        m.extensions = vec![Extension {
            kind: 7,
            value: vec![0; len],
        }];
        m.sign(&key())
    };
    let largest = with_value(16_384 - 3).unwrap();
    assert_eq!(largest.len(), MAX_RESOURCE_MANIFEST_SIZE);
    assert_eq!(largest.len(), 16_869);
    open(&largest).unwrap();
    malformed(with_value(16_384 - 2), "extensions over 16 KiB");
    malformed(with_value(65_536), "field over 65535 bytes");
    // Размер проверяется раньше подписи: здесь она неверна.
    malformed(open(&[0; MAX_RESOURCE_MANIFEST_SIZE + 1]), "too long");
    assert!(matches!(
        open(&[0; MAX_RESOURCE_MANIFEST_SIZE]),
        Err(ResourceError::Crypto(_))
    ));
}

// ----------------------------------------------------------- цепочка

#[test]
fn manifest_of_another_path_is_not_a_fork() {
    let mut s = state(&m1());
    let before = s.watermark().clone();
    // Тот же владелец и sequence, верная подпись, другая страница.
    let other = ResourceManifest::first(path_hash("blog/post-2"), T0, published(b"# World\n"));
    assert_eq!(s.update(&wire(&other), NOW), Err(ResourceError::WrongPath));
    let newer = other.tombstone(T0 + 1).unwrap();
    assert_eq!(s.update(&wire(&newer), NOW), Err(ResourceError::WrongPath));
    assert_eq!(*s.watermark(), before);
    assert_eq!(s.update(&wire(&m2()), NOW), Ok(Update::Accepted));

    let first = ResourceState::new(key().public(), path(), &wire(&other), NOW);
    assert_eq!(first.unwrap_err(), ResourceError::WrongPath);
}

#[test]
fn deleted_resource_stays_deleted() {
    let mut s = state(&m1());
    assert_eq!(s.current(NOW), Ok(&published(TEXT)));
    assert_eq!(s.update(&wire(&m2()), NOW), Ok(Update::Accepted));
    assert_eq!(s.current(NOW), Err(ResourceError::Deleted));

    let stale = Err(ChainError::Stale {
        known: 2,
        received: 1,
    }
    .into());
    assert_eq!(s.update(&wire(&m1()), NOW), stale);
    assert_eq!(s.current(NOW), Err(ResourceError::Deleted));

    // Tombstone давно вытеснен из кэша, узел перезапущен.
    let later = Clock::Trusted(T0 + DAY + 100 * TOMBSTONE_TTL);
    let mut s = ResourceState::from_watermark(key().public(), path(), s.watermark().clone());
    assert_eq!(s.current(later), Err(ResourceError::NoManifest));
    assert_eq!(s.update(&wire(&m1()), later), stale);
    assert_eq!(s.manifest(), None);

    // Повторно полученный tombstone снова виден как удаление.
    assert_eq!(s.update(&wire(&m2()), later), Ok(Update::Unchanged));
    assert_eq!(s.current(later), Err(ResourceError::Deleted));

    // Вернуть ресурс может только владелец, следующей версией.
    let m3 = m2().next(T0 + 2 * DAY, published(b"# Zero\n")).unwrap();
    assert_eq!(s.update(&wire(&m3), later), Ok(Update::Accepted));
    assert_eq!(s.current(later), Ok(&published(b"# Zero\n")));
}

#[test]
fn fork_blocks_the_resource() {
    let mut s = state(&m1());
    let fork = ResourceManifest::first(path(), T0, published(b"# World\n"));
    let detected = ResourceError::Chain(ChainError::ForkDetected);
    assert_eq!(s.update(&wire(&fork), NOW), Err(detected));
    assert_eq!(s.current(NOW), Err(detected));
    assert_eq!(s.update(&wire(&m2()), NOW), Err(detected));

    let restored = ResourceState::from_watermark(key().public(), path(), s.watermark().clone());
    assert_eq!(restored.current(NOW), Err(detected));
}

#[test]
fn gap_is_closed_later() {
    let m2 = m1().next(T0 + 1, published(b"2")).unwrap();
    let m3 = m2.next(T0 + 2, published(b"3")).unwrap();
    let m4 = m3.tombstone(T0 + 3).unwrap();
    let mut s = state(&m1());
    assert_eq!(s.update(&wire(&m4), NOW), Ok(Update::AcceptedOverGap));
    assert_eq!(s.update(&wire(&m3), NOW), Ok(Update::GapNarrowed));
    // Старые версии проверяют цепочку, но удалённое не возвращают.
    assert_eq!(s.manifest(), Some(&m4));
    assert_eq!(s.update(&wire(&m2), NOW), Ok(Update::GapClosed));
    assert_eq!(s.manifest(), Some(&m4));
    assert_eq!(s.current(NOW), Err(ResourceError::Deleted));
    assert_eq!(s.watermark().gap, None);
}

#[test]
fn next_versions() {
    let m2 = m1().next(T0 + 1, published(b"2")).unwrap();
    assert_eq!((m2.sequence, m2.tags()), (2, vec!["p2p", "протокол"]));
    assert_eq!(hex(&m2.previous_manifest_hash), BODY_1_HASH);
    assert_eq!(
        (m2.cache_ttl(), super::tests::m2().cache_ttl()),
        (DAY, 30 * DAY)
    );

    let mut last = m1();
    last.sequence = u64::MAX;
    let exhausted = Err(ResourceError::SequenceExhausted);
    assert_eq!(last.tombstone(T0), exhausted);
    assert_eq!(last.next(T0, published(TEXT)), exhausted);
}

#[test]
fn issue_time_is_checked_again_when_the_clock_returns() {
    let mut future = m1();
    future.issued_at = T0 + 20 * DAY;
    let early = ResourceError::Chain(ChainError::IssuedInFuture);
    let open = |clock| ResourceState::new(key().public(), path(), &wire(&future), clock);
    assert_eq!(open(NOW).unwrap_err(), early);
    let s = open(Clock::Untrusted).unwrap();
    assert!(s.current(Clock::Untrusted).is_ok());
    assert_eq!(s.current(NOW), Err(early));
    assert!(s.current(Clock::Trusted(T0 + 20 * DAY)).is_ok());
}

// -------------------------------------------------------------- MIME

#[test]
fn mime_table() {
    let known = [
        (1, "text/zerotext"),
        (2, "image/avif"),
        (3, "video/av1"),
        (4, "application/octet-stream"),
        (5, "text/plain"),
        (6, "application/json"),
        (7, "audio/opus"),
        (8, "application/zip"),
    ];
    for (hint, mime) in known {
        let mut out = Vec::new();
        push_mime_hint(&mut out, mime).unwrap();
        assert_eq!(out, [hint]);
        assert_eq!(take_mime_hint(&mut &out[..]).unwrap(), mime);
        assert!(SPEC.contains(&format!("| `0x{hint:02X}` | {mime} |")));
    }
    for hint in [0, 9, 0x7F] {
        assert_eq!(
            take_mime_hint(&mut &[hint][..]),
            Err(Malformed("reserved mime_hint"))
        );
    }
    for hint in [0x80, 0xFF] {
        let input = [&[hint, 10][..], b"text/plain"].concat();
        assert_eq!(take_mime_hint(&mut &input[..]).unwrap(), "text/plain");
    }
    assert_eq!(
        take_mime_hint(&mut &[0x80, 0][..]),
        Err(Malformed("empty mime"))
    );
    assert_eq!(
        take_mime_hint(&mut &[0x80, 1, 0xFF][..]),
        Err(Malformed("not UTF-8"))
    );
    assert_eq!(
        take_mime_hint(&mut &[0x80, 2, b'x'][..]),
        Err(Malformed("truncated"))
    );

    let push = |mime: &str| push_mime_hint(&mut Vec::new(), mime);
    assert_eq!(push(""), Err(Malformed("empty mime")));
    assert_eq!(push(&"x".repeat(255)), Ok(()));
    assert_eq!(
        push(&"x".repeat(256)),
        Err(Malformed("mime over 255 bytes"))
    );
}

#[test]
fn response_is_compared_with_the_manifest() {
    let content = Published::new(TEXT, "text/plain").unwrap().content;
    let parse = |bytes: &[u8]| {
        DataResponse::parse(bytes).map(|r| (r.data.to_vec(), content.check_response(&r)))
    };
    let tail = [&[0, 0, 0, 0, 0, 0, 0, 1][..], TEXT].concat();
    let ok = Ok((TEXT.to_vec(), Ok(())));
    assert_eq!(parse(&[&[5][..], &tail].concat()), ok);
    // Код таблицы и та же строка явно — один и тот же MIME.
    assert_eq!(parse(&[&b"\x80\x0Atext/plain"[..], &tail].concat()), ok);

    let mismatch = Err(ResourceError::MimeMismatch);
    for other in [&b"\x01"[..], b"\x80\x0AText/plain", b"\x80\x0Btext/plain "] {
        assert_eq!(parse(&[other, &tail].concat()).unwrap().1, mismatch);
    }
    malformed(
        parse(&[5, 0, 0, 0, 0, 0, 0, 0, 2]).unwrap().1,
        "chunk_count contradicts manifest",
    );
    malformed(
        parse(&[5, 0, 0, 0, 1, 0, 0, 0, 1]),
        "chunk_index out of range",
    );
    malformed(parse(&[5, 0, 0, 0, 0, 0, 0, 0]), "truncated");

    let response = DataResponse {
        mime: "text/plain".into(),
        chunk_index: 0,
        chunk_count: 1,
        data: TEXT,
    };
    assert_eq!(response.serialize().unwrap(), [&[5][..], &tail].concat());
    let outside = DataResponse {
        chunk_index: 1,
        ..response
    };
    malformed(outside.serialize(), "chunk_index out of range");
}

// ------------------------------------------------- IMMUTABLE_MANIFEST

fn chunks(count: u8) -> (Vec<u8>, Vec<Hash>) {
    let file: Vec<u8> = (0..count)
        .flat_map(|i| vec![i; CHUNK_SIZE as usize])
        .collect();
    let leaves = file.chunks(CHUNK_SIZE as usize).map(merkle_leaf).collect();
    (file, leaves)
}

#[test]
fn immutable_checks() {
    let (file, leaves) = chunks(3);
    let m = ImmutableManifest::new(&file, "application/x-custom").unwrap();
    assert_eq!(m.leaves.as_ref(), Some(&leaves));
    let root = m.content.merkle_root;
    let bytes = m.serialize().unwrap();
    let parse = |bytes: &[u8]| ImmutableManifest::parse(bytes, &root);
    assert_eq!(parse(&bytes), Ok(m.clone()));

    assert_eq!(
        ImmutableManifest::parse(&bytes, &[7; 32]),
        Err(ResourceError::MerkleMismatch)
    );
    for len in 0..bytes.len() {
        malformed(parse(&bytes[..len]), "truncated");
    }
    malformed(parse(&[&bytes[..], &[0]].concat()), "trailing bytes");
    malformed(parse(&[&[2], &bytes[1..]].concat()), "unknown version");

    let mut bad = m.clone();
    bad.leaves.as_mut().unwrap().swap(0, 1);
    assert_eq!(bad.serialize(), Err(ResourceError::MerkleMismatch));
    bad.leaves.as_mut().unwrap().pop();
    malformed(bad.serialize(), "wrong number of leaves");

    let without_list = ImmutableManifest { leaves: None, ..m };
    let bytes = without_list.serialize().unwrap();
    assert_eq!(parse(&bytes), Ok(without_list));
    let (_, head) = bytes.split_last().unwrap();
    malformed(parse(&[head, &[2]].concat()), "list_present is not 0 or 1");

    // Пустой файл: размеры согласованы между собой, но адресовать нечего.
    let mut empty = bytes.clone();
    empty[33..41].fill(0);
    empty[45..49].fill(0);
    malformed(parse(&empty), "empty content");
    malformed(ImmutableManifest::new(b"", ZT), "empty content");
}

#[test]
fn inline_list_limit() {
    let with_leaves = |count: usize| {
        let leaves: Vec<Hash> = (0..count).map(|i| merkle_leaf(&i.to_be_bytes())).collect();
        let m = ImmutableManifest {
            content: Content {
                size: count as u64 * u64::from(CHUNK_SIZE),
                merkle_root: merkle_root(&leaves).unwrap(),
                mime: ZT.into(),
            },
            leaves: Some(leaves),
        };
        m.serialize().map(|bytes| bytes.len())
    };
    assert_eq!(with_leaves(256), Ok(1 + 32 + 16 + 1 + 1 + 2 + 256 * 32));
    malformed(with_leaves(257), "wrong number of leaves");

    let file = vec![0; 256 * CHUNK_SIZE as usize + 1];
    let small = ImmutableManifest::new(&file[1..], ZT).unwrap();
    assert_eq!(small.leaves.unwrap().len(), 256);
    let large = ImmutableManifest::new(&file, ZT).unwrap();
    assert_eq!((large.content.chunk_count(), &large.leaves), (257, &None));
    large.serialize().unwrap();
}

/// §5.5: сошедшийся список не доказывает `chunk_count`. Содержимое при этом
/// подменить нельзя: ни один чанк не совпадёт с узлом.
#[test]
fn inner_nodes_pass_as_leaves_but_match_no_chunk() {
    let (file, l) = chunks(4);
    let real = ImmutableManifest::new(&file, ZT).unwrap();
    let nodes = vec![merkle_node(&l[0], &l[1]), merkle_node(&l[2], &l[3])];
    let mut content = real.content.clone();
    content.size = 2 * u64::from(CHUNK_SIZE);
    let forged = ImmutableManifest {
        content,
        leaves: Some(nodes.clone()),
    };
    let bytes = forged.serialize().unwrap();
    let parsed = ImmutableManifest::parse(&bytes, &real.content.merkle_root).unwrap();
    assert_eq!(parsed.content.chunk_count(), 2);
    // Прообраз узла (64 байта) тоже не годится в качестве чанка.
    for (node, pair) in nodes.iter().zip(l.chunks(2)) {
        assert_ne!(merkle_leaf(&pair.concat()), *node);
    }
}

// ------------------------------------------------------ случайные данные

fn any_manifest() -> impl Strategy<Value = ResourceManifest> {
    let published = (
        any::<[u8; 32]>(),
        1..=MAX_CONTENT_SIZE,
        any::<[u8; 32]>(),
        "\\PC{1,60}",
    )
        .prop_map(|(content_hash, size, merkle_root, mime)| Published {
            content_hash,
            content: Content {
                size,
                merkle_root,
                mime,
            },
        });
    let extension = (2u8.., prop::collection::vec(any::<u8>(), 0..40))
        .prop_map(|(kind, value)| Extension { kind, value });
    (
        any::<(u64, u64, [u8; 32])>(),
        prop::option::of(published),
        prop::collection::vec(extension, 0..4),
        prop::collection::vec("\\PC{1,16}", 0..=16),
    )
        .prop_map(|(ids, published, extensions, tags)| {
            let mut m = ResourceManifest {
                path_hash: path(),
                sequence: ids.0,
                issued_at: ids.1,
                published,
                previous_manifest_hash: ids.2,
                extensions,
            };
            let tags: Vec<&str> = tags.iter().map(String::as_str).collect();
            m.set_tags(&tags).unwrap();
            assert_eq!(m.tags(), tags);
            m
        })
}

proptest! {
    #[test]
    fn roundtrip(m in any_manifest()) {
        prop_assert_eq!(open(&wire(&m)), Ok(m));
    }

    /// Принятое тело собирается обратно байт в байт, испорченное не вызывает паники.
    #[test]
    fn accepted_means_canonical(
        m in any_manifest(),
        at in any::<prop::sample::Index>(),
        byte in any::<u8>(),
    ) {
        let mut body = m.body().unwrap();
        let at = at.index(body.len());
        body[at] = byte;
        if let Ok(parsed) = ResourceManifest::parse_body(&body) {
            prop_assert_eq!(parsed.body().unwrap(), body);
        }
    }

    #[test]
    fn garbage_does_not_panic(bytes in prop::collection::vec(any::<u8>(), 0..300)) {
        let _ = ResourceManifest::parse_body(&bytes);
        let _ = parse_extensions(&bytes);
        let _ = parse_tags(&bytes);
        let _ = ImmutableManifest::parse(&bytes, &[0; 32]);
        if let Ok(response) = DataResponse::parse(&bytes) {
            let again = response.serialize().unwrap();
            prop_assert_eq!(DataResponse::parse(&again), Ok(response));
        }
    }
}
