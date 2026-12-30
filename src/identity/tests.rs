// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 rydin647

//! Векторы посчитаны на Python и стоят в SPEC.md §9.11.

use proptest::prelude::*;

use super::*;
use crate::chain::MIN_PLAUSIBLE_TIME;
use crate::crypto::DeviceKey;

const SPEC: &str = include_str!("../../SPEC.md");
const DAY: u64 = 86_400;
const T0: u64 = MIN_PLAUSIBLE_TIME;

const A_DEVICE_2: &str = "5fc2f8a124437afcee7d4567fe31e02c2d042939de96f07b06e28c0c4c3af740";
const CERT_2_SIG: &str = "f41b05f09c4be8f50cad1a1bb6d484282f79cb84f4541b5dfb14bda1e3f1f859bdc5559e0d4f60c3cded591153c4044b9f5fad5db9fd45772908514b315b6906";
const BODY_1_HASH: &str = "c489ca93769fcd79e9c7943a78bdf1174e36566be0adddcb4b16c0935e90c379";
const MANIFEST_1_SIG: &str = "d735f0c323ed15b0d59fcfe8dd171c2cbea989e6f9988da88ceea703d8684a96852aeb03e75498a73bf558592308fab00cbf804745786751785f5c62ff1a1f00";
const MANIFEST_2_SIG: &str = "2f6dfaccf04a9ce4a9a37f9aa23aa0bc476ce289db5044e29f6c6411b3102fd7f35e26534cc699d21747ca9d2d91d1352b6b0b7ff9c0fbd41e7aacd451630d02";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn key() -> IdentityKey {
    IdentityKey::from_seed(&[0xA1; 32])
}

fn device(seed: u8) -> [u8; 32] {
    DeviceKey::from_bytes(&[seed; 32]).public()
}

fn cert(seed: u8, from: u64, to: u64) -> DeviceCert {
    key().issue_device_cert(device(seed), from, to).unwrap()
}

/// Манифест 1 из §9.11: устройство A на 180 дней.
fn m1() -> IdentityManifest {
    IdentityManifest::first(T0, vec![cert(0xA2, T0, T0 + 180 * DAY)])
}

/// Манифест 2 из §9.11: A отозван, добавлен A2.
fn m2() -> IdentityManifest {
    let mut m = m1().next(T0 + DAY).unwrap();
    m.revoke(device(0xA2), T0 + DAY);
    m.devices.push(cert(0xA3, T0 + DAY, T0 + 91 * DAY));
    m
}

fn wire(m: &IdentityManifest) -> Vec<u8> {
    m.sign(&key()).unwrap()
}

/// Подписывает произвольное тело, в том числе такое, которое `sign` не выпустит.
fn signed(body: &[u8]) -> Vec<u8> {
    [body, &key().sign_identity_manifest(body)].concat()
}

fn state(m: &IdentityManifest) -> IdentityState {
    IdentityState::new(key().public(), &wire(m), Clock::Trusted(T0 + DAY)).unwrap()
}

const NOW: Clock = Clock::Trusted(T0 + 2 * DAY);

// ----------------------------------------------------------- формат

#[test]
fn chain_vectors() {
    let (w1, w2) = (wire(&m1()), wire(&m2()));
    assert_eq!((w1.len(), w2.len()), (227, 267));
    assert_eq!(hex(&device(0xA3)), A_DEVICE_2);
    assert_eq!(hex(&m2().devices[0].signature), CERT_2_SIG);
    assert_eq!(hex(&w1[163..]), MANIFEST_1_SIG);
    assert_eq!(hex(&m2().previous_manifest_hash), BODY_1_HASH);
    assert_eq!(hex(&w2[203..]), MANIFEST_2_SIG);

    for vector in [
        A_DEVICE_2,
        CERT_2_SIG,
        BODY_1_HASH,
        MANIFEST_1_SIG,
        MANIFEST_2_SIG,
    ] {
        for line in vector.as_bytes().chunks(64) {
            assert!(SPEC.contains(std::str::from_utf8(line).unwrap()));
        }
    }
}

#[test]
fn limits_are_inclusive() {
    let mut m = m1();
    m.devices = vec![m.devices[0]; 16];
    m.revoked = (0..32)
        .map(|i| Revocation {
            device_x25519: [i; 32],
            revoked_at: T0,
        })
        .collect();
    let w = wire(&m);
    assert_eq!(w.len(), MAX_IDENTITY_MANIFEST_SIZE);
    assert_eq!(w.len(), 3187);
    assert_eq!(IdentityManifest::open(&w, &key().public()), Ok(m.clone()));

    let mut devices = m.clone();
    devices.devices.push(m.devices[0]);
    let mut revoked = m.clone();
    revoked.revoked.push(m.revoked[0]);
    for m in [devices, revoked] {
        assert!(matches!(m.sign(&key()), Err(IdentityError::Malformed(_))));
    }
}

#[test]
fn malformed_bodies_are_rejected_even_when_signed() {
    let public = key().public();
    let good = m2().body().unwrap();
    let open = |body: &[u8]| IdentityManifest::open(&signed(body), &public);
    assert_eq!(open(&good), Ok(m2()));

    for len in 0..good.len() {
        assert!(matches!(
            open(&good[..len]),
            Err(IdentityError::Malformed(_))
        ));
    }
    let error = |body: &[u8]| open(body).unwrap_err();
    assert_eq!(
        error(&[&good[..], &[0]].concat()),
        IdentityError::Malformed("trailing bytes")
    );
    let with = |at: usize, value: u8| {
        let mut body = good.clone();
        body[at] = value;
        body
    };
    assert_eq!(
        error(&with(0, 2)),
        IdentityError::Malformed("unknown version")
    );
    assert_eq!(
        error(&with(17, 17)),
        IdentityError::Malformed("more than 16 devices")
    );
    assert_eq!(
        error(&with(130, 33)),
        IdentityError::Malformed("more than 32 revocations")
    );
    for wire in [vec![], vec![0; 63]] {
        assert_eq!(
            IdentityManifest::open(&wire, &public),
            Err(IdentityError::Malformed("truncated"))
        );
    }
    assert_eq!(
        IdentityManifest::open(&vec![0; MAX_IDENTITY_MANIFEST_SIZE + 1], &public),
        Err(IdentityError::Malformed("too long"))
    );
}

#[test]
fn every_bit_is_signed() {
    let public = key().public();
    let mut w = wire(&m2());
    for i in 0..w.len() * 8 {
        w[i / 8] ^= 1 << (i % 8);
        assert_eq!(
            IdentityManifest::open(&w, &public),
            Err(CryptoError::BadSignature.into())
        );
        w[i / 8] ^= 1 << (i % 8);
    }
    let other = IdentityKey::from_seed(&[0xB1; 32]).public();
    assert_eq!(
        IdentityManifest::open(&w, &other),
        Err(CryptoError::BadSignature.into())
    );
}

#[test]
fn owner_cannot_publish_a_foreign_certificate() {
    let mut m = m1();
    m.devices[0].not_after -= 1;
    assert_eq!(m.sign(&key()), Err(CryptoError::BadSignature.into()));
}

// ----------------------------------------------------------- цепочка

#[test]
fn accepts_the_next_manifest() {
    let mut s = state(&m1());
    assert_eq!(s.update(&wire(&m2()), NOW), Ok(Update::Accepted));
    assert_eq!(s.manifest(), Some(&m2()));
    assert_eq!(s.update(&wire(&m2()), NOW), Ok(Update::Unchanged));
    let m3 = m2().next(T0 + DAY).unwrap();
    assert_eq!(s.update(&wire(&m3), NOW), Ok(Update::Accepted));
    assert_eq!(s.manifest().unwrap().sequence, 3);
}

#[test]
fn rollback_is_stale() {
    let mut s = state(&m2());
    assert_eq!(
        s.update(&wire(&m1()), NOW),
        Err(ChainError::Stale {
            known: 2,
            received: 1
        }
        .into())
    );
    // Отозванное устройство не вернулось.
    assert_eq!(s.manifest(), Some(&m2()));
    assert_eq!(
        s.active_device(&device(0xA2), NOW),
        Err(IdentityError::DeviceRevoked)
    );
}

/// Обрыв между соседними версиями отвергается, но форком не считается:
/// правильный манифест после этого принимается.
#[test]
fn broken_link_is_rejected() {
    for clock in [NOW, Clock::Untrusted] {
        let mut s = state(&m1());
        let mut broken = m2();
        broken.previous_manifest_hash[0] ^= 1;
        assert_eq!(
            s.update(&wire(&broken), clock),
            Err(ChainError::Broken.into())
        );
        assert_eq!(s.manifest(), Some(&m1()));
        assert_eq!(s.update(&wire(&m2()), clock), Ok(Update::Accepted));
    }
}

/// Узел пропустил версию 2, где отозвано устройство, но узнал об этом из
/// версии 3. Пропущенная версия потом закрывает разрыв и ничего не откатывает.
#[test]
fn revocation_arrives_over_a_gap() {
    for clock in [NOW, Clock::Untrusted] {
        let mut s = state(&m1());
        let a = device(0xA2);
        assert!(s.active_device(&a, clock).is_ok());
        let m3 = m2().next(T0 + DAY).unwrap();
        assert_eq!(s.update(&wire(&m3), clock), Ok(Update::AcceptedOverGap));
        assert_eq!(
            s.active_device(&a, clock),
            Err(IdentityError::DeviceRevoked)
        );
        assert_eq!(s.watermark().gap.unwrap().since_sequence, 1);
        assert_eq!(s.update(&wire(&m2()), clock), Ok(Update::GapClosed));
        assert_eq!(s.manifest(), Some(&m3));
        assert_eq!(s.watermark().gap, None);
    }
}

/// Кэш истёк или узел перезапустился: остался только watermark.
#[test]
fn watermark_survives_the_cache() {
    let restart =
        |s: &IdentityState| IdentityState::from_watermark(key().public(), s.watermark().clone());
    let a2 = device(0xA3);
    let mut s = restart(&state(&m2()));
    assert_eq!(s.manifest(), None);
    assert_eq!(s.active_device(&a2, NOW), Err(IdentityError::NoManifest));
    assert_eq!(s.active_devices(NOW), Err(IdentityError::NoManifest));

    // Старый манифест, где устройство ещё не отозвано, не проходит.
    assert!(matches!(
        s.update(&wire(&m1()), NOW),
        Err(IdentityError::Chain(ChainError::Stale { .. }))
    ));
    assert_eq!(s.manifest(), None);
    // Последний известный загружается снова.
    assert_eq!(s.update(&wire(&m2()), NOW), Ok(Update::Unchanged));
    assert!(s.active_device(&a2, NOW).is_ok());
    // И более новый тоже.
    let mut s = restart(&s);
    let m3 = m2().next(T0 + DAY).unwrap();
    assert_eq!(s.update(&wire(&m3), NOW), Ok(Update::Accepted));
    assert_eq!(s.manifest(), Some(&m3));

    // Форк тоже переживает перезапуск.
    let mut fork = m3.clone();
    fork.issued_at += 1;
    assert!(s.update(&wire(&fork), NOW).is_err());
    let mut s = restart(&s);
    let error = Err(ChainError::ForkDetected.into());
    assert_eq!(s.active_devices(NOW), error);
    assert!(s.update(&wire(&m3), NOW).is_err());
}

#[test]
fn unsigned_update_changes_nothing() {
    let mut s = state(&m1());
    let mut forged = wire(&m1());
    forged[10] ^= 1; // тот же sequence, другое тело, но подпись неверна
    assert_eq!(
        s.update(&forged, NOW),
        Err(CryptoError::BadSignature.into())
    );
    assert!(!s.watermark().compromised);
}

#[test]
fn fork_is_permanent() {
    for clock in [NOW, Clock::Untrusted] {
        let mut s = state(&m1());
        let mut fork = m1();
        // Дата в будущем не должна скрыть форк.
        fork.issued_at = T0 + 999 * DAY;
        let fork_error = IdentityError::Chain(ChainError::ForkDetected);
        assert_eq!(s.update(&wire(&fork), clock), Err(fork_error));
        assert!(s.watermark().compromised);
        // Отклонены оба манифеста, и следующие версии доверие не возвращают.
        assert_eq!(s.active_device(&device(0xA2), clock), Err(fork_error));
        assert_eq!(s.active_devices(clock), Err(fork_error));
        for m in [m1(), m2()] {
            assert_eq!(s.update(&wire(&m), clock), Err(fork_error));
        }
    }
}

#[test]
fn sequence_does_not_wrap() {
    let mut m = m1();
    m.sequence = u64::MAX;
    assert_eq!(m.next(T0), Err(IdentityError::SequenceExhausted));
}

// ------------------------------------------------- устройства и отзыв

#[test]
fn device_validity_window_is_inclusive() {
    let mut m = m1();
    m.devices = vec![cert(0xA2, T0 + 10, T0 + 20)];
    let s = state(&m);
    let at = |t| {
        s.active_device(&device(0xA2), Clock::Trusted(T0 + t))
            .is_ok()
    };
    assert_eq!([9, 10, 20, 21].map(at), [false, true, true, false]);
    assert_eq!(
        s.active_device(&device(0xA2), Clock::Trusted(T0 + 21)),
        Err(IdentityError::DeviceInactive)
    );
    assert_eq!(
        s.active_device(&device(0xA3), NOW),
        Err(IdentityError::DeviceUnknown)
    );
}

#[test]
fn renewed_certificate_replaces_the_old_one() {
    let mut m = m1();
    m.devices = vec![
        cert(0xA2, T0, T0 + 10),
        cert(0xA2, T0 + 5, T0 + 20),
        cert(0xA3, T0 + 30, T0 + 40),
    ];
    let s = state(&m);
    let devices = |t| s.active_devices(Clock::Trusted(T0 + t)).unwrap();
    assert_eq!(devices(7), [device(0xA2)]);
    assert_eq!(devices(15), [device(0xA2)]);
    assert_eq!(devices(25), [[0; 32]; 0]);
    assert_eq!(devices(35), [device(0xA3)]);
}

/// Манифест подписан верно, а сертификат в нём — нет.
#[test]
fn bad_certificates_are_never_trusted() {
    let mut forged = m1();
    forged.devices[0].signature[0] ^= 1;
    // Подпись верна, но срок на секунду длиннее 180 дней.
    let mut long = m1();
    long.devices[0].not_after += 1;
    // Сертификат выдан другим identity.
    let mut foreign = m1();
    foreign.devices[0] = IdentityKey::from_seed(&[0xB1; 32])
        .issue_device_cert(device(0xA2), T0, T0 + DAY)
        .unwrap();
    for m in [forged, long, foreign] {
        let w = signed(&m.body().unwrap());
        for clock in [Clock::Trusted(T0), Clock::Untrusted] {
            let s = IdentityState::new(key().public(), &w, clock).unwrap();
            assert_eq!(
                s.active_device(&device(0xA2), clock),
                Err(IdentityError::DeviceUnknown)
            );
            assert_eq!(s.active_devices(clock), Ok(vec![]));
        }
    }
}

/// Отзыв сильнее сертификата, даже если устройство осталось в `devices`.
#[test]
fn revocation_wins_over_certificate() {
    let mut m = m1();
    m.revoked.push(Revocation {
        device_x25519: device(0xA2),
        revoked_at: T0 + 999 * DAY,
    });
    m.devices.push(cert(0xA3, T0, T0 + DAY));
    let s = state(&m);
    for clock in [Clock::Trusted(T0), Clock::Untrusted] {
        assert_eq!(
            s.active_device(&device(0xA2), clock),
            Err(IdentityError::DeviceRevoked)
        );
        assert_eq!(s.active_devices(clock), Ok(vec![device(0xA3)]));
    }
}

#[test]
fn revoke_removes_certificates_and_prunes_expired_entries() {
    let mut m = m1();
    m.devices.push(cert(0xA2, T0 + 1, T0 + 9));
    m.devices.push(cert(0xA3, T0, T0 + DAY));
    m.revoke(device(0xA2), T0);
    assert_eq!(m.devices, [cert(0xA3, T0, T0 + DAY)]);
    assert!(m.is_revoked(&device(0xA2)));

    // Повторный отзыв не меняет дату. Ровно на 180-й день запись ещё нужна:
    // сертификат, начавшийся в момент отзыва, действует до этой секунды.
    let last = T0 + 180 * DAY;
    m.revoke(device(0xA2), last);
    assert_eq!(m.revoked.len(), 1);
    assert_eq!(m.revoked[0].revoked_at, T0);
    m.revoke(device(0xA3), last + 1);
    assert_eq!(
        m.revoked,
        [Revocation {
            device_x25519: device(0xA3),
            revoked_at: last + 1
        }]
    );
}

// --------------------------------------------------------------- часы

#[test]
fn issued_at_tolerates_300_seconds() {
    let w = wire(&m2());
    let issued = T0 + DAY;
    for (now, expected) in [
        (issued - 300, Ok(Update::Accepted)),
        (issued - 301, Err(ChainError::IssuedInFuture.into())),
    ] {
        let clock = Clock::Trusted(now);
        assert_eq!(state(&m1()).update(&w, clock), expected);
        assert_eq!(
            IdentityState::new(key().public(), &w, clock).is_ok(),
            expected.is_ok()
        );
    }
}

/// В мягком режиме время ничего не запрещает, а с восстановлением часов
/// пропущенные проверки срабатывают без отдельного вызова.
#[test]
fn skipped_checks_run_once_the_clock_is_back() {
    let w = wire(&m2());
    let a2 = device(0xA3);
    let s = IdentityState::new(key().public(), &w, Clock::Untrusted).unwrap();
    assert!(s.active_device(&a2, Clock::Untrusted).is_ok());
    assert_eq!(s.active_devices(Clock::Untrusted), Ok(vec![a2]));

    // Часы показывают время раньше выпуска манифеста.
    let early = Clock::Trusted(T0 + DAY - 301);
    let future = IdentityError::Chain(ChainError::IssuedInFuture);
    assert_eq!(s.active_device(&a2, early), Err(future));
    assert_eq!(s.active_devices(early), Err(future));
    // Часы показывают время после окончания сертификата.
    assert_eq!(
        s.active_device(&a2, Clock::Trusted(T0 + 92 * DAY)),
        Err(IdentityError::DeviceInactive)
    );
    assert!(s.active_device(&a2, NOW).is_ok());
}

// -------------------------------------------------- случайные данные

fn any_cert() -> impl Strategy<Value = DeviceCert> {
    (
        any::<[u8; 32]>(),
        any::<u64>(),
        any::<u64>(),
        any::<[u8; 32]>(),
    )
        .prop_map(|(device_x25519, not_before, not_after, half)| DeviceCert {
            device_x25519,
            not_before,
            not_after,
            signature: [half, half].concat().try_into().unwrap(),
        })
}

proptest! {
    #[test]
    fn body_round_trip(
        sequence: u64,
        issued_at: u64,
        devices in proptest::collection::vec(any_cert(), 0..=16),
        revoked in proptest::collection::vec(any::<([u8; 32], u64)>(), 0..=32),
        previous_manifest_hash: [u8; 32],
    ) {
        let m = IdentityManifest {
            sequence,
            issued_at,
            devices,
            revoked: revoked
                .into_iter()
                .map(|(device_x25519, revoked_at)| Revocation { device_x25519, revoked_at })
                .collect(),
            previous_manifest_hash,
        };
        prop_assert_eq!(IdentityManifest::parse_body(&m.body().unwrap()), Ok(m));
    }

    /// Разбор не паникует, а принятое тело собирается обратно в те же байты.
    /// Иначе хэш цепочки зависел бы от того, кто его считает.
    #[test]
    fn accepted_bodies_are_canonical(
        mut body in proptest::collection::vec(any::<u8>(), 0..400),
        devices in 0..=2u8,
        valid_length: bool,
    ) {
        if let Some(b) = body.first_mut() {
            *b = 1;
        }
        if let Some(b) = body.get_mut(17) {
            *b = devices;
        }
        let at = 18 + 112 * usize::from(devices);
        if let Some(b) = body.get_mut(at) {
            *b %= 3;
            let len = at + 1 + 40 * usize::from(*b) + 32;
            if valid_length {
                body.resize(len, 7);
            }
        }
        let parsed = IdentityManifest::parse_body(&body);
        if valid_length && body.len() > at {
            prop_assert!(parsed.is_ok());
        }
        if let Ok(m) = parsed {
            prop_assert_eq!(m.body().unwrap(), body);
        }
    }
}
