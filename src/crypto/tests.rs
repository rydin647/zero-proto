// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 rydin647

//! Ожидаемые значения взяты из SPEC.md §9 и посчитаны не этим кодом, а на Python
//! (libsodium, OpenSSL, blake3). Тест `vectors_match_spec` сверяет их с документом.

use std::collections::BTreeSet;

use proptest::prelude::*;
use zeroize::ZeroizeOnDrop;

use super::*;
use crate::frame::{Frame, FrameType, MAX_MESH_BLE_FRAG_DATA};

const SPEC: &str = include_str!("../../SPEC.md");
const TEXT: &[u8] = b"# Hello\n";

const A_IDENTITY: &str = "bc7cbcb5636375fa1d82434d466724d92377f53b980695dd49d26d0ce12205a5";
const A_DEVICE: &str = "3c5c6ce2dd99e10d2c3de05d773aa15e3e6d971ed4e41389c93b4bbdda177212";
const B_IDENTITY: &str = "4721b5b632272e65a68dda7ac25b4185f8b01916db185c14287db92e2b770fae";
const B_DEVICE: &str = "db48257e1237976a74ad8cfedca00213408fe89ac6251f1b930245f242b5c31a";
const KEY_AEAD: &str = "12b212aad42f7cd9240245e02fb638c641557471249f3a66396c277f23479341";
const FRAME_SIG: &str = "3ba072693e36c1e47f6d81f05294aed51b262cae3c872ce216fe85d8cc9f2ced5b55c3d1f22243a8e00f7643895d82a4a4daed6d6293440bf06cc02073497b0d";
const MESSAGE_CT: &str = "bfe42a3bbddb9694c433e869b74f570981786e23a96d7e27";
const LEAF: &str = "b907bbce9bff6d6b1fe70c3f927b74f234494f261abffbe922c17aada0522907";
const CONTENT_HASH: &str = "21b68a0f76427e745b87ccbad7f24813a9dda677391684a1756cfd13e29fb2cb";
const PROVIDER_KEY: &str = "fa1770e1d6aa89058220558eef99f24385e1c679c980d01c30a9dd566b21ec39";
const CHUNK_KEY: &str = "3c51d98753d2865ccf522df3eece8411b26a2eaf320aceaf8e09cf7d3a19081e";
const CHUNK_KEY_1: &str = "6ef38180c6dfdffa1e68fff3c63eda44a4460047d4710927a9b37d5ba1fd08e7";
const PATH_HASH: &str = "7c41baed77c860e9982c929449493c6aae605438c50a094b77d8f465f7c5494f";
const ROOT_PATH_HASH: &str = "38515b1a329d905e005d703a32622869a0898d23a8462d86269fc2dfe5d586fd";
const MANIFEST_KEY: &str = "f7c94d75ec5c11747369ac8088ef155e3e85601935ae17b8e3a4a041bc731596";
const FRAG_0: &str = "0895f16e4b12d894381dd710bf716968";
const FRAG_1: &str = "f3b2240d42e35518ba45c4c84e4d01a8";
const SENDER_HINT: &str = "9542b5476d4a8642";
const FEED_SIG: &str = "edfc7fa311e0172d0d09cd6e3b8c2cfc4744ca7e081d44876a7ab12cc76b0133055004a5c8ec403ebce73ae44762defca20e0d897a0b841ec4b09fd14956c101";
const MAILBOX_CT: &str = "7d47118fda55591c36d68c194197fc4b25ee9321cf414c3c";
const CERT_SIG: &str = "bb6a899e48cab23e4e3a58a014aa16d86fcedc6cea04b538fa8a21e5445b9db35e6c19fb0f4ce297e48f2566d5ff32717f058ebfb354bd9f07e29af752ffc50b";
const IDMAN_KEY: &str = "30cf0243a6d66965022e677f5c499d0397f2f494f3e4080037456946fa897959";
const PEER_KEY: &str = "c27b69e8e1bbbfa074a02634ac869e9230a22146ddba599e3a0eb6d104007306";
const RELAY_KEY: &str = "659a84063f0f558d180192b5a3a58e3014103d49bd29949a3bbf9d45d16bb900";
const LEAF_1: &str = "f76eadb10337f38f491b0e8ac1f4de20d8ab15864335d38c57f180ad5a5f50f2";
const LEAF_2: &str = "ce7ddf34ba84b799b1cb7a48fe85981b9c809be0c21c1bd93abb78ec3b85439b";
const ROOT_3: &str = "74cd5e292f681f3c438feec5165fd9878d38cd3319028c878c94df2901a212ac";
const NODE: &str = "2aa68b5d05b1a76f52005940c09ea099db8fd7ad1a14e1b8f1a53e71bd816ea2";
const IDMAN_SIG: &str = "2a05ab0e68d57676e75327636a310e45cb110bbb1aa8305ff5bb3c2596f63fada914098005f454852f12aefe35a3034c6a2a0c35a9f874469c2df64b0f07d00a";
const MANIFEST_SIG: &str = "f61b4eeb63f4ed99da388f4cd3758fcd271de109141b5fab9ae195e73630990536add5cf844d257094068f6324e34b7918f6bf0e07771ede6a1c7bb9f3983702";
const DHT_SIG: &str = "091571c5d1ffa6f20f4b0bbd294a86fac19e0aac0d191c542588491bb450e273922fb4fdf666f0488e8665aa41ecb3e42ab6d8e3059cdbf6aa49721321acdc08";

const VECTORS: [&str; 31] = [
    A_IDENTITY,
    A_DEVICE,
    B_IDENTITY,
    B_DEVICE,
    KEY_AEAD,
    FRAME_SIG,
    MESSAGE_CT,
    LEAF,
    CONTENT_HASH,
    PROVIDER_KEY,
    CHUNK_KEY,
    CHUNK_KEY_1,
    PATH_HASH,
    ROOT_PATH_HASH,
    MANIFEST_KEY,
    FRAG_0,
    FRAG_1,
    SENDER_HINT,
    FEED_SIG,
    MAILBOX_CT,
    CERT_SIG,
    IDMAN_KEY,
    PEER_KEY,
    RELAY_KEY,
    LEAF_1,
    LEAF_2,
    ROOT_3,
    NODE,
    IDMAN_SIG,
    MANIFEST_SIG,
    DHT_SIG,
];

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn array<const N: usize>(hex: &str) -> [u8; N] {
    assert_eq!(hex.len(), N * 2);
    std::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
}

fn counting<const N: usize>(from: u8) -> [u8; N] {
    std::array::from_fn(|i| from + i as u8)
}

fn alice() -> (IdentityKey, DeviceKey) {
    (
        IdentityKey::from_seed(&[0xA1; 32]),
        DeviceKey::from_bytes(&[0xA2; 32]),
    )
}

fn bob() -> (IdentityKey, DeviceKey) {
    (
        IdentityKey::from_seed(&[0xB1; 32]),
        DeviceKey::from_bytes(&[0xB2; 32]),
    )
}

/// Сообщение от A к B.
fn envelope(first_id_byte: u8) -> Envelope {
    let ((ai, ad), (bi, bd)) = (alice(), bob());
    Envelope {
        message_id: counting(first_id_byte),
        to_identity: *bi.public().as_bytes(),
        to_device: bd.public(),
        from_identity: *ai.public().as_bytes(),
        from_device: ad.public(),
    }
}

fn header(typ: FrameType, flags: Flags, req_id: u32, seq: u32, length: usize) -> Header {
    Header {
        version: 1,
        typ,
        flags,
        ttl: 0,
        req_id,
        seq,
        length: length as u32,
    }
}

fn private_header() -> Header {
    header(FrameType::MsgPrivate, Flags::ENCRYPTED, 0xABCDEF01, 0x99, 0)
}

fn feed() -> (Header, Vec<u8>) {
    let (ai, ad) = alice();
    let payload = [
        &counting::<16>(0x10)[..],
        ai.public().as_bytes(),
        &ad.public(),
        &8u32.to_be_bytes(),
        TEXT,
    ]
    .concat();
    let h = header(
        FrameType::MsgFeed,
        Flags::HAS_SIGNATURE,
        3,
        0x43,
        payload.len(),
    );
    (h, payload)
}

// ------------------------------------------------- документ и домены

#[test]
fn vectors_match_spec() {
    let section = SPEC.split("\n## 9. ").nth(1).unwrap();
    let section = section.split("\n## 10. ").next().unwrap();
    for vector in VECTORS {
        for line in vector.as_bytes().chunks(64) {
            let line = std::str::from_utf8(line).unwrap();
            assert!(section.contains(line), "{line} is not in SPEC.md");
        }
    }
}

#[test]
fn domains_match_spec() {
    let ours: BTreeSet<String> = Domain::ALL
        .iter()
        .map(|d| String::from_utf8(d.prefix().to_vec()).unwrap())
        .collect();
    assert_eq!(ours.len(), 19);

    let table = |from: &str, to: &str| -> BTreeSet<String> {
        let text = SPEC.split(from).nth(1).unwrap().split(to).next().unwrap();
        text.split("zero-v1-")
            .skip(1)
            .map(|s| format!("zero-v1-{}\0", s.split("\\0").next().unwrap()))
            .collect()
    };
    assert_eq!(ours, table("\n### 0.3. ", "\n### 0.4. "));
    assert_eq!(ours, table("\n### A.4. ", "\n### A.5. "));
}

/// Ни один префикс не является началом другого, иначе возможны коллизии.
#[test]
fn domains_are_prefix_free() {
    for a in Domain::ALL {
        for b in Domain::ALL {
            assert!(a == b || !a.prefix().starts_with(b.prefix()));
        }
    }
}

// ------------------------------------------------------- векторы §9

#[test]
fn public_keys() {
    let ((ai, ad), (bi, bd)) = (alice(), bob());
    assert_eq!(hex(ai.public().as_bytes()), A_IDENTITY);
    assert_eq!(hex(bi.public().as_bytes()), B_IDENTITY);
    assert_eq!(hex(&ad.public()), A_DEVICE);
    assert_eq!(hex(&bd.public()), B_DEVICE);
}

#[test]
fn hash_vectors() {
    let id = array(A_IDENTITY);
    let leaf = merkle_leaf(TEXT);
    assert_eq!(hex(&leaf), LEAF);
    assert_eq!(merkle_root(&[leaf]), Some(leaf));
    assert_eq!(hex(&merkle_node(&leaf, &merkle_leaf(b"# World\n"))), NODE);
    assert_eq!(hex(&content_hash(TEXT)), CONTENT_HASH);
    assert_eq!(hex(&provider_key(&leaf)), PROVIDER_KEY);
    assert_eq!(hex(&chunk_key(&leaf, 0)), CHUNK_KEY);
    assert_eq!(hex(&chunk_key(&leaf, 1)), CHUNK_KEY_1);

    let path = path_hash("blog/post-1");
    assert_eq!(hex(&path), PATH_HASH);
    assert_eq!(hex(&path_hash("/")), ROOT_PATH_HASH);
    assert_eq!(hex(&path_hash("")), ROOT_PATH_HASH);
    assert_eq!(hex(&resource_manifest_key(&id, &path)), MANIFEST_KEY);

    assert_eq!(hex(&identity_manifest_key(&id)), IDMAN_KEY);
    assert_eq!(hex(&peer_key(&id)), PEER_KEY);
    assert_eq!(hex(&relay_key(&id)), RELAY_KEY);
    assert_eq!(hex(&sender_hint(&array(A_DEVICE))), SENDER_HINT);

    let body: Vec<u8> = (0..700u32).map(|i| i as u8).collect();
    let (first, second) = body.split_at(MAX_MESH_BLE_FRAG_DATA);
    assert_eq!(hex(&fragment_hash(0, first)), FRAG_0);
    assert_eq!(hex(&fragment_hash(1, second)), FRAG_1);
}

#[test]
fn signature_vectors() {
    let (id, device) = alice();
    let public = id.public();

    let payload = [&[1, 0, 0, 0, 0, 0, 0, 0, 1], TEXT].concat();
    let flags = Flags::HAS_SIGNATURE | Flags::RESPONSE;
    let h = header(FrameType::DataResponse, flags, 0x12345678, 0x42, 17);
    let sig = id.sign_frame(&h, &payload).unwrap();
    assert_eq!(hex(&sig), FRAME_SIG);
    assert_eq!(public.verify_frame(&h, &payload, &sig), Ok(()));

    let (h, payload) = feed();
    let sig = id.sign_frame(&h, &payload).unwrap();
    assert_eq!(hex(&sig), FEED_SIG);

    let cert = id
        .issue_device_cert(device.public(), 1_767_225_600, 1_782_777_600)
        .unwrap();
    assert_eq!(hex(&cert.signature), CERT_SIG);
    assert_eq!(cert.verify(&public), Ok(()));

    let idman = id.sign_identity_manifest(b"body");
    let manifest = id.sign_resource_manifest(b"body");
    assert_eq!(hex(&idman), IDMAN_SIG);
    assert_eq!(hex(&manifest), MANIFEST_SIG);
    assert_eq!(public.verify_identity_manifest(b"body", &idman), Ok(()));
    assert_eq!(public.verify_resource_manifest(b"body", &manifest), Ok(()));
    // Подпись одного домена не подходит другому.
    let bad = Err(CryptoError::BadSignature);
    assert_eq!(public.verify_identity_manifest(b"body", &manifest), bad);
    assert_eq!(public.verify_resource_manifest(b"body", &idman), bad);

    let key = array(PEER_KEY);
    let dht = id.sign_dht_record(&key, 3, 300, b"record");
    assert_eq!(hex(&dht), DHT_SIG);
    assert_eq!(
        public.verify_dht_record(&key, 3, 300, b"record", &dht),
        Ok(())
    );
    assert_eq!(public.verify_dht_record(&key, 3, 301, b"record", &dht), bad);
    assert_eq!(public.verify_dht_record(&key, 2, 300, b"record", &dht), bad);
}

#[test]
fn aead_vectors() {
    let (a, b) = (alice().1, bob().1);
    for key in [a.derive_key(&b.public()), b.derive_key(&a.public())] {
        assert_eq!(hex(&*key.ok().unwrap().0), KEY_AEAD);
    }

    let env = envelope(0);
    let (h, payload) = a
        .seal_message_with_nonce(private_header(), &env, TEXT, &counting(0x40))
        .unwrap();
    assert_eq!(hex(&h.serialize()), "01300200abcdef0100000099000000c0");
    assert_eq!(payload[..144], env.serialize());
    assert_eq!(payload[144..168], counting::<24>(0x40));
    assert_eq!(hex(&payload[168..]), MESSAGE_CT);

    let env = envelope(0x20);
    let nonce = counting(0x58);
    let sealed = a.seal_mailbox_with_nonce(&env, TEXT, &nonce).unwrap();
    assert_eq!(hex(&sealed), MAILBOX_CT);
    assert_eq!(*b.open_mailbox(&env, &nonce, &sealed).unwrap(), TEXT);
}

// --------------------------------------------------------- подписи

/// Подпись переживает relay, но не изменение любого другого бита фрейма.
#[test]
fn signed_frame_covers_every_bit_except_transit() {
    let id = alice().0;
    let (header, payload) = feed();
    let signature = id.sign_frame(&header, &payload).unwrap();
    let mut wire = Frame::Signed {
        header,
        payload: &payload,
        signature,
    }
    .serialize()
    .unwrap();
    wire[2] |= Flags::MESH_TRANSIT.bits();
    wire[3] = 7;

    let accepted = |wire: &[u8]| match Frame::parse(wire) {
        Ok(Frame::Signed {
            header,
            payload,
            signature,
        }) => id
            .public()
            .verify_frame(&header, payload, &signature)
            .is_ok(),
        _ => false,
    };
    assert!(accepted(&wire));
    for byte in 0..wire.len() {
        for bit in 0..8 {
            wire[byte] ^= 1 << bit;
            // TTL 0..15 меняет relay; остальные значения отвергает `Frame::parse`.
            assert_eq!(
                accepted(&wire),
                byte == 3 && wire[3] <= 15,
                "byte {byte}, bit {bit}"
            );
            wire[byte] ^= 1 << bit;
        }
    }
    wire[2] &= !Flags::MESH_TRANSIT.bits();
    wire[3] = 0;
    assert!(accepted(&wire));
}

#[test]
fn signing_rejects_inconsistent_header() {
    let id = alice().0;
    let (good, payload) = feed();
    let sig = id.sign_frame(&good, &payload).unwrap();
    for (flags, length) in [
        (Flags::empty(), good.length),
        (Flags::HAS_SIGNATURE | Flags::ENCRYPTED, good.length),
        (Flags::HAS_SIGNATURE, good.length + 1),
    ] {
        let h = Header {
            flags,
            length,
            ..good
        };
        let bad = CryptoError::HeaderMismatch;
        assert_eq!(id.sign_frame(&h, &payload), Err(bad));
        assert_eq!(id.public().verify_frame(&h, &payload, &sig), Err(bad));
    }
}

/// `S + L` даёт вторую подпись того же сообщения. RFC 8032 требует её отклонять.
#[test]
fn malleated_signature_is_rejected() {
    const L: &str = "edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010";
    let id = alice().0;
    let mut sig = id.sign_identity_manifest(b"body");
    let mut carry = 0;
    for (s, l) in sig[32..].iter_mut().zip(array::<32>(L)) {
        let sum = u16::from(*s) + u16::from(l) + carry;
        *s = sum as u8;
        carry = sum >> 8;
    }
    assert_eq!(carry, 0);
    assert_eq!(
        id.public().verify_identity_manifest(b"body", &sig),
        Err(CryptoError::BadSignature)
    );
}

/// Подпись с R = нейтральный элемент, S = k·a. Обычная проверка её принимает,
/// строгая — нет. Посчитана на Python из ключа A.
#[test]
fn small_order_r_is_rejected() {
    const SIG: &str = concat!(
        "0100000000000000000000000000000000000000000000000000000000000000",
        "cc530ee0775392fe51452270429249847fe1af6f5cd2ab50428db62d824ea403",
    );
    let public = alice().0.public();
    let sig = array(SIG);
    let input = signing_input(Domain::Idman, &[b"body"]);
    let lax = ed25519_dalek::Verifier::verify(&public.0, &input, &Signature::from_bytes(&sig));
    assert!(lax.is_ok());
    assert_eq!(
        public.verify_identity_manifest(b"body", &sig),
        Err(CryptoError::BadSignature)
    );
}

#[test]
fn weak_and_invalid_identity_keys_are_rejected() {
    let mut neutral = [0; 32];
    neutral[0] = 1;
    let mut not_a_point = [0; 32];
    not_a_point[0] = 2;
    for bytes in [neutral, [0; 32], not_a_point] {
        assert_eq!(
            IdentityPublicKey::from_bytes(&bytes),
            Err(CryptoError::InvalidIdentityKey)
        );
    }
    let good = alice().0.public();
    assert_eq!(IdentityPublicKey::from_bytes(good.as_bytes()), Ok(good));
}

#[test]
fn device_cert_rules() {
    let (id, device) = alice();
    let issue = |from, to| id.issue_device_cert(device.public(), from, to);
    let bad = CryptoError::InvalidCertLifetime;
    assert_eq!(issue(100, 100), Err(bad));
    assert_eq!(issue(100, 99), Err(bad));
    assert_eq!(issue(100, 100 + 15_552_001), Err(bad));
    assert!(issue(100, 101).is_ok());

    let cert = issue(100, 100 + 15_552_000).unwrap();
    assert_eq!(cert.verify(&id.public()), Ok(()));
    let times = [99, 100, 100 + 15_552_000, 101 + 15_552_000];
    assert_eq!(
        times.map(|now| cert.is_active(now)),
        [false, true, true, false]
    );

    // Верно подписанный, но слишком долгий сертификат тоже недействителен.
    let mut long = cert;
    long.not_after += 1;
    long.signature = id.sign(
        Domain::Device,
        &[
            &long.device_x25519,
            &long.not_before.to_be_bytes(),
            &long.not_after.to_be_bytes(),
        ],
    );
    assert_eq!(long.verify(&id.public()), Err(bad));

    let forged = CryptoError::BadSignature;
    assert_eq!(cert.verify(&bob().0.public()), Err(forged));
    for change in [
        |c: &mut DeviceCert| c.device_x25519[0] ^= 1,
        |c: &mut DeviceCert| c.not_before += 1,
        |c: &mut DeviceCert| c.not_after -= 1,
    ] {
        let mut changed = cert;
        change(&mut changed);
        assert_eq!(changed.verify(&id.public()), Err(forged));
    }
}

// ------------------------------------------------- приватный контент

/// То же, что для подписи: relay меняет TTL, остальное защищает тег.
#[test]
fn encrypted_frame_covers_every_bit_except_transit() {
    let (a, b) = (alice().1, bob().1);
    let env = envelope(0);
    let (header, payload) = a.seal_message(private_header(), &env, TEXT).unwrap();
    let mut wire = Frame::Encrypted {
        header,
        payload: &payload,
    }
    .serialize()
    .unwrap();
    wire[2] |= Flags::MESH_TRANSIT.bits();
    wire[3] = 7;

    let open = |wire: &[u8]| match Frame::parse(wire) {
        Ok(Frame::Encrypted { header, payload }) => b.open_message(&header, payload).ok(),
        _ => None,
    };
    let (got, plaintext) = open(&wire).unwrap();
    assert_eq!((got, &plaintext[..]), (env, TEXT));
    for byte in 0..wire.len() {
        for bit in 0..8 {
            wire[byte] ^= 1 << bit;
            assert_eq!(
                open(&wire).is_some(),
                byte == 3 && wire[3] <= 15,
                "byte {byte}, bit {bit}"
            );
            wire[byte] ^= 1 << bit;
        }
    }
}

#[test]
fn mailbox_covers_envelope_nonce_and_ciphertext() {
    let (a, b) = (alice().1, bob().1);
    let env = envelope(0);
    let (nonce, sealed) = a.seal_mailbox(&env, TEXT).unwrap();
    assert_eq!(*b.open_mailbox(&env, &nonce, &sealed).unwrap(), TEXT);

    let mut bytes = [&env.serialize()[..], &nonce, &sealed].concat();
    for i in 0..bytes.len() {
        bytes[i] ^= 1;
        let env = Envelope::parse(&bytes).unwrap();
        let nonce = bytes[144..168].try_into().unwrap();
        assert!(b.open_mailbox(&env, nonce, &bytes[168..]).is_err(), "{i}");
        bytes[i] ^= 1;
    }
}

/// Сообщение и запись mailbox под одним ключом нельзя выдать друг за друга.
#[test]
fn message_and_mailbox_are_separated() {
    let (a, b) = (alice().1, bob().1);
    let env = envelope(0);
    let (_, payload) = a.seal_message(private_header(), &env, TEXT).unwrap();
    let nonce = payload[144..168].try_into().unwrap();
    assert_eq!(
        b.open_mailbox(&env, nonce, &payload[168..]),
        Err(CryptoError::BadTag)
    );
}

#[test]
fn messages_for_other_devices_are_rejected() {
    let (a, b) = (alice().1, bob().1);
    let env = envelope(0);
    let wrong = CryptoError::WrongDevice;
    let (h, payload) = a.seal_message(private_header(), &env, TEXT).unwrap();
    // Отражение: ключ у A тот же, и без проверки адресата тег бы сошёлся.
    assert_eq!(a.open_message(&h, &payload), Err(wrong));
    let (nonce, sealed) = a.seal_mailbox(&env, TEXT).unwrap();
    assert_eq!(a.open_mailbox(&env, &nonce, &sealed), Err(wrong));
    // Чужой ключ в from_device.
    assert_eq!(b.seal_message(private_header(), &env, TEXT), Err(wrong));
    assert_eq!(b.seal_mailbox(&env, TEXT), Err(wrong));
}

#[test]
fn small_order_device_keys_are_rejected() {
    const POINTS: [&str; 5] = [
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
        "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    ];
    let a = alice().1;
    for point in POINTS {
        let env = Envelope {
            to_device: array(point),
            ..envelope(0)
        };
        assert_eq!(a.seal_mailbox(&env, TEXT), Err(CryptoError::WeakDeviceKey));
    }
}

#[test]
fn malformed_private_payloads_are_rejected() {
    let (a, b) = (alice().1, bob().1);
    let (h, payload) = a.seal_message(private_header(), &envelope(0), b"").unwrap();
    assert!(b.open_message(&h, &payload).unwrap().1.is_empty());
    for len in 0..payload.len() {
        let h = Header {
            length: len as u32,
            ..h
        };
        assert_eq!(
            b.open_message(&h, &payload[..len]),
            Err(CryptoError::InvalidLength)
        );
    }

    let mismatch = CryptoError::HeaderMismatch;
    let longer = Header {
        length: h.length + 1,
        ..h
    };
    assert_eq!(b.open_message(&longer, &payload), Err(mismatch));
    let plain = Header {
        flags: Flags::empty(),
        ..h
    };
    assert_eq!(b.open_message(&plain, &payload), Err(mismatch));
    assert_eq!(a.seal_message(plain, &envelope(0), TEXT), Err(mismatch));
}

#[test]
fn message_size_limit_is_inclusive() {
    let a = alice().1;
    let max = MAX_PAYLOAD_LENGTH as usize - ENVELOPE_SIZE - NONCE_SIZE - TAG_SIZE;
    let text = vec![0; max + 1];
    let seal = |text| a.seal_message(private_header(), &envelope(0), text);
    let (h, payload) = seal(&text[..max]).unwrap();
    assert_eq!((h.length, payload.len()), (1 << 24, 1 << 24));
    assert_eq!(seal(&text), Err(CryptoError::InvalidLength));
}

#[test]
fn nonces_and_keys_are_random() {
    let a = alice().1;
    let seal = || a.seal_mailbox(&envelope(0), TEXT).unwrap();
    assert_ne!(seal().0, seal().0);
    let device = || DeviceKey::generate().unwrap().public();
    assert_ne!(device(), device());
    let identity = || IdentityKey::generate().unwrap().public();
    assert_ne!(identity(), identity());
}

// ------------------------------------------------------------- прочее

/// Проверка на уровне типов: выключенный feature `zeroize` не соберётся.
#[test]
fn secrets_are_zeroized_on_drop() {
    fn check<T: ZeroizeOnDrop>(_: &T) {}
    let (id, device) = alice();
    check(&id.0);
    check(&device.0);
    check(&device.0.diffie_hellman(&PublicKey::from([9; 32])));
    let key = device.derive_key(&bob().1.public()).ok().unwrap();
    check(&key.0);
    check(&key.cipher());
    let (_, plaintext) = {
        let (h, payload) = device
            .seal_message(private_header(), &envelope(0), TEXT)
            .unwrap();
        bob().1.open_message(&h, &payload).unwrap()
    };
    check(&plaintext);
}

#[test]
fn ct_eq_compares_content_and_length() {
    assert!(ct_eq(b"abc", b"abc"));
    assert!(!ct_eq(b"abc", b"abd"));
    assert!(!ct_eq(b"abc", b"ab"));
}

#[test]
fn frame_hash_ignores_only_transit_fields() {
    let (h, payload) = feed();
    let relayed = Header {
        ttl: 9,
        flags: h.flags | Flags::MESH_TRANSIT,
        ..h
    };
    let base = frame_hash(&h, &payload);
    assert_eq!(frame_hash(&relayed, &payload), base);
    assert_ne!(frame_hash(&Header { seq: 1, ..h }, &payload), base);
    assert_ne!(frame_hash(&h, b"other"), base);
    let input = [b"zero-v1-frame\0", &h.serialize()[..], &payload].concat();
    assert_eq!(base, *blake3::hash(&input).as_bytes());
}

#[test]
fn merkle_tree_shape() {
    let [a, b, c, d] = [b"a", b"b", b"c", b"d"].map(|x| merkle_leaf(x));
    let ab = merkle_node(&a, &b);
    assert_eq!(merkle_root(&[]), None);
    assert_eq!(merkle_root(&[a, b]), Some(ab));
    assert_ne!(merkle_root(&[b, a]), Some(ab));
    assert_eq!(
        merkle_root(&[a, b, c, d]),
        Some(merkle_node(&ab, &merkle_node(&c, &d)))
    );
    assert_eq!(merkle_root(&[a, b, c]), Some(merkle_node(&ab, &c)));
    // CVE-2012-2459: повтор последнего чанка обязан менять корень.
    assert_ne!(merkle_root(&[a, b, c]), merkle_root(&[a, b, c, c]));
}

#[test]
fn three_chunk_vector() {
    let leaves = [TEXT, b"# World\n", b"# Zero\n"].map(merkle_leaf);
    assert_eq!(leaves.map(|l| hex(&l)), [LEAF, LEAF_1, LEAF_2]);
    let root = merkle_root(&leaves).unwrap();
    assert_eq!(hex(&root), ROOT_3);
    // У поднятого листа sibling только один: node(leaf_0, leaf_1).
    let siblings = [array(NODE)];
    assert!(verify_merkle_proof(&leaves[2], 2, 3, &siblings, &root));
    // С неверным chunk_count тот же proof «доказывает» чужое место, поэтому
    // §5.4 требует брать chunk_count из подписанного манифеста.
    assert!(verify_merkle_proof(&leaves[2], 1, 2, &siblings, &root));
}

/// Siblings для `index`, построенные по уровням дерева независимо от проверки.
fn proof(leaves: &[Hash], mut index: usize) -> Vec<Hash> {
    let mut level = leaves.to_vec();
    let mut out = Vec::new();
    while level.len() > 1 {
        out.extend(level.get(index ^ 1));
        // Уровень выше — корни пар, каждый через уже проверенный `merkle_root`.
        level = level.chunks(2).map(|p| merkle_root(p).unwrap()).collect();
        index /= 2;
    }
    out
}

#[test]
fn merkle_proofs_for_every_shape() {
    let mut roots = BTreeSet::new();
    for count in 1..=33usize {
        let leaves: Vec<Hash> = (0..count).map(|i| merkle_leaf(&[i as u8])).collect();
        let root = merkle_root(&leaves).unwrap();
        assert!(roots.insert(root));
        for index in 0..count {
            let siblings = proof(&leaves, index);
            let verify = |leaf: &Hash, index: usize, siblings: &[Hash]| {
                verify_merkle_proof(leaf, index as u32, count as u32, siblings, &root)
            };
            assert!(verify(&leaves[index], index, &siblings));
            for other in (0..count + 2).filter(|&i| i != index) {
                assert!(!verify(&leaves[index], other, &siblings));
            }
            assert!(!verify(&merkle_leaf(b"forged"), index, &siblings));
            assert!(!verify(
                &leaves[index],
                index,
                &[&siblings[..], &[root]].concat()
            ));
            if let Some((_, short)) = siblings.split_last() {
                assert!(!verify(&leaves[index], index, short));
            }
        }
    }
    // Крайние значения u32 не переполняются.
    let leaf = merkle_leaf(b"x");
    for siblings in [1, 22] {
        let siblings = &[leaf; 22][..siblings];
        assert!(!verify_merkle_proof(
            &leaf,
            u32::MAX - 1,
            u32::MAX,
            siblings,
            &leaf
        ));
    }
    assert!(!verify_merkle_proof(&leaf, 0, 0, &[], &leaf));
}

/// Путь по биту `index` на каждом уровне: корень дерева, где siblings заданы.
fn root_of_path(leaf: Hash, index: u32, siblings: &[Hash]) -> Hash {
    siblings.iter().enumerate().fold(leaf, |node, (level, s)| {
        if index >> level & 1 == 1 {
            merkle_node(s, &node)
        } else {
            merkle_node(&node, s)
        }
    })
}

/// 1 TiB = 2^22 чанков = 22 уровня (§5.4). На уровень больше — отказ, хотя сам
/// proof верный.
#[test]
fn proof_depth_limit_is_inclusive() {
    let leaf = merkle_leaf(TEXT);
    let siblings: Vec<Hash> = (0..23).map(|i| merkle_leaf(&[i])).collect();
    for index in [0, 1, 0x2A_AAAA, (1 << 22) - 1] {
        let verify = |levels: usize| {
            let siblings = &siblings[..levels];
            let root = root_of_path(leaf, index, siblings);
            verify_merkle_proof(&leaf, index, 1 << levels, siblings, &root)
        };
        assert!(verify(22));
        assert!(!verify(23));
    }
}

/// То же на настоящем дереве: файл в 1 TiB и файл на один чанк короче.
#[test]
#[ignore = "8 млн хэшей; запускать с --release -- --ignored"]
fn one_tebibyte_tree() {
    let leaves: Vec<Hash> = (0..1u32 << 22)
        .map(|i| merkle_leaf(&i.to_be_bytes()))
        .collect();
    for count in [1 << 22, (1 << 22) - 1] {
        let leaves = &leaves[..count];
        let root = merkle_root(leaves).unwrap();
        for index in [0, 1, 1 << 21, count - 1] {
            let siblings = proof(leaves, index);
            assert!(siblings.len() <= 22);
            let (index_u32, count) = (index as u32, count as u32);
            assert!(verify_merkle_proof(
                &leaves[index],
                index_u32,
                count,
                &siblings,
                &root
            ));
        }
    }
    assert_eq!(proof(&leaves, 0).len(), 22);
}

proptest! {
    #[test]
    fn message_round_trip(
        text in proptest::collection::vec(any::<u8>(), 0..300),
        req_id: u32,
        seq: u32,
    ) {
        let h = Header { req_id, seq, ..private_header() };
        let env = envelope(0);
        let (h, payload) = alice().1.seal_message(h, &env, &text).unwrap();
        let (got, plaintext) = bob().1.open_message(&h, &payload).unwrap();
        prop_assert_eq!(got, env);
        prop_assert_eq!(&plaintext[..], &text[..]);
    }

    #[test]
    fn open_never_panics(payload in proptest::collection::vec(any::<u8>(), 0..300)) {
        let mut h = private_header();
        h.length = payload.len() as u32;
        prop_assert!(bob().1.open_message(&h, &payload).is_err());
    }
}
