// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 rydin647

use proptest::prelude::*;

use super::*;
use crate::crypto::previous_manifest_hash;

const T0: u64 = MIN_PLAUSIBLE_TIME;
const DAY: u64 = 86_400;
const NOW: Clock = Clock::Trusted(T0 + 10 * DAY);

/// Версия с телом, которое зависит от `branch` и от всей истории до неё.
fn version(sequence: u64, previous_hash: Hash, branch: u8) -> Version {
    let body = [&sequence.to_be_bytes()[..], &previous_hash, &[branch]].concat();
    Version {
        sequence,
        issued_at: T0,
        previous_hash,
        body_hash: previous_manifest_hash(&body),
    }
}

/// Честная цепочка: `chain(9)[n]` — версия с sequence `n + 1`.
fn chain(len: u64) -> Vec<Version> {
    let mut out: Vec<Version> = Vec::new();
    for sequence in 1..=len {
        let previous = out.last().map_or([0; 32], |v| v.body_hash);
        out.push(version(sequence, previous, 0));
    }
    out
}

fn stale(known: u64, received: u64) -> Result<Update, ChainError> {
    Err(ChainError::Stale { known, received })
}

const FORK: Result<Update, ChainError> = Err(ChainError::ForkDetected);

/// Узел знает версию 5 и принял через разрыв версию 9.
fn gap_5_to_9() -> (Watermark, Vec<Version>) {
    let c = chain(12);
    let mut w = Watermark::new(&c[4], NOW).unwrap();
    assert_eq!(w.update(&c[8], NOW), Ok(Update::AcceptedOverGap));
    (w, c)
}

#[test]
fn adjacent_versions_are_strict() {
    let c = chain(3);
    for clock in [NOW, Clock::Untrusted] {
        let mut w = Watermark::new(&c[0], clock).unwrap();
        let before = w.clone();
        let wrong = version(2, [7; 32], 0);
        assert_eq!(w.update(&wrong, clock), Err(ChainError::Broken));
        assert_eq!(w, before);
        assert_eq!(w.update(&c[1], clock), Ok(Update::Accepted));
        assert_eq!(w.update(&c[1], clock), Ok(Update::Unchanged));
        assert_eq!(w.update(&c[0], clock), stale(2, 1));
        assert_eq!((w.max_sequence, w.max_body_hash), (2, c[1].body_hash));
        assert_eq!(w.gap, None);
    }
}

#[test]
fn gap_is_accepted_and_recorded() {
    let (mut w, c) = gap_5_to_9();
    assert_eq!((w.max_sequence, w.max_body_hash), (9, c[8].body_hash));
    let gap = Gap {
        since_sequence: 5,
        since_hash: c[4].body_hash,
        link_sequence: 8,
        link_hash: c[7].body_hash,
    };
    assert_eq!(w.gap, Some(gap));
    // Соседняя версия принимается строго, а разрыв остаётся записан.
    assert_eq!(
        w.update(&version(10, [7; 32], 0), NOW),
        Err(ChainError::Broken)
    );
    assert_eq!(w.update(&c[9], NOW), Ok(Update::Accepted));
    assert_eq!(w.gap, Some(gap));
}

/// Номера идут не подряд, но хэш совпал: пропущенных версий нет.
#[test]
fn skipped_numbers_with_a_valid_link_are_not_a_gap() {
    let first = version(5, [0; 32], 0);
    let mut w = Watermark::new(&first, NOW).unwrap();
    let next = version(9, first.body_hash, 0);
    assert_eq!(w.update(&next, NOW), Ok(Update::Accepted));
    assert_eq!(w.gap, None);
}

#[test]
fn gap_closes_from_the_top_down() {
    let (mut w, c) = gap_5_to_9();
    // Нижняя версия пока ни с чем не связана, и это не форк.
    assert_eq!(w.update(&c[5], NOW), stale(9, 6));
    assert_eq!(w.update(&c[7], NOW), Ok(Update::GapNarrowed));
    assert_eq!(w.update(&c[7], NOW), stale(9, 8));
    assert_eq!(w.update(&c[6], NOW), Ok(Update::GapNarrowed));
    assert_eq!(w.update(&c[5], NOW), Ok(Update::GapClosed));
    assert_eq!(w.gap, None);
    assert_eq!((w.max_sequence, w.max_body_hash), (9, c[8].body_hash));
    assert_eq!(w.update(&c[7], NOW), stale(9, 8));
}

#[test]
fn versions_below_the_gap_are_stale() {
    let (mut w, c) = gap_5_to_9();
    let before = w.clone();
    assert_eq!(w.update(&c[3], NOW), stale(9, 4));
    assert_eq!(w.update(&c[4], NOW), stale(9, 5));
    assert_eq!(w.update(&version(4, [7; 32], 1), NOW), stale(9, 4));
    assert_eq!(w, before);
}

/// Подписанная ссылка назад может указывать на версию с неподходящим номером.
/// Такая версия разрыв не закрывает и границы не портит.
#[test]
fn link_to_a_version_outside_the_gap_is_stale() {
    let (w, c) = gap_5_to_9();
    let above = version(8, [7; 32], 0);
    for (link_sequence, target) in [(8, c[2]), (7, above)] {
        let mut w = w.clone();
        w.gap = w.gap.map(|gap| Gap {
            link_sequence,
            link_hash: target.body_hash,
            ..gap
        });
        let before = w.clone();
        assert_eq!(w.update(&target, NOW), stale(9, target.sequence));
        assert_eq!(w, before);
    }
}

#[test]
fn forks_are_detected_across_a_gap() {
    let (w, c) = gap_5_to_9();
    let mut narrowed = w.clone();
    for v in [&c[7], &c[6]] {
        narrowed.update(v, NOW).unwrap();
    }
    // Версия 6 на другой ветке: её предок не та версия 5, которую мы знаем.
    let other_6 = version(6, [7; 32], 0);
    let mut foreign_base = w.clone();
    foreign_base.gap = foreign_base.gap.map(|gap| Gap {
        link_sequence: 6,
        link_hash: other_6.body_hash,
        ..gap
    });

    for (name, mut w, conflicting) in [
        ("same as max", w.clone(), version(9, c[7].body_hash, 1)),
        ("same as last before gap", w.clone(), version(5, [7; 32], 1)),
        ("same as link", w, version(8, c[6].body_hash, 1)),
        (
            "same as lower link",
            narrowed,
            version(6, c[4].body_hash, 1),
        ),
        ("chain ends at another version 5", foreign_base, other_6),
    ] {
        assert_eq!(w.update(&conflicting, NOW), FORK, "{name}");
        assert!(w.compromised, "{name}");
        // Метка постоянная, даже для честного продолжения.
        assert_eq!(w.update(&c[9], NOW), FORK, "{name}");
        assert_eq!(w.max_sequence, 9, "{name}");
    }
}

#[test]
fn second_gap_keeps_the_oldest_known_version() {
    let (mut w, c) = gap_5_to_9();
    // Сразу после первого: частота не ограничена (§8.6).
    assert_eq!(w.update(&c[11], NOW), Ok(Update::AcceptedOverGap));
    let gap = w.gap.unwrap();
    assert_eq!((gap.since_sequence, gap.link_sequence), (5, 11));
    assert_eq!(gap.since_hash, c[4].body_hash);
    for sequence in (7..=11).rev() {
        let v = &c[sequence - 1];
        assert_eq!(w.update(v, NOW), Ok(Update::GapNarrowed));
    }
    assert_eq!(w.update(&c[5], NOW), Ok(Update::GapClosed));
}

#[test]
fn future_versions_change_nothing() {
    let c = chain(9);
    for mut v in [c[1], c[8]] {
        let mut w = Watermark::new(&c[0], NOW).unwrap();
        let before = w.clone();
        v.issued_at = T0 + 10 * DAY + 301;
        assert_eq!(w.update(&v, NOW), Err(ChainError::IssuedInFuture));
        assert_eq!(w, before);
        assert!(Watermark::new(&v, NOW).is_err());
        v.issued_at -= 1;
        assert!(w.update(&v, NOW).is_ok());
        assert!(Watermark::new(&v, NOW).is_ok());
    }
}

/// Дата в будущем не скрывает форк.
#[test]
fn fork_is_detected_before_the_clock_check() {
    let c = chain(1);
    let mut w = Watermark::new(&c[0], NOW).unwrap();
    let mut fork = version(1, [0; 32], 1);
    fork.issued_at = u64::MAX;
    assert_eq!(w.update(&fork, NOW), FORK);
}

#[test]
fn timestamps() {
    let c = chain(3);
    let mut w = Watermark::new(&c[0], Clock::Trusted(T0)).unwrap();
    assert_eq!((w.first_seen_at, w.last_accepted_at), (T0, T0));
    w.update(&c[1], Clock::Trusted(T0 + 5)).unwrap();
    w.update(&c[1], Clock::Trusted(T0 + 9)).unwrap();
    assert_eq!((w.first_seen_at, w.last_accepted_at), (T0, T0 + 5));
    w.update(&c[2], Clock::Untrusted).unwrap();
    assert_eq!((w.first_seen_at, w.last_accepted_at), (T0, 0));
    let w = Watermark::new(&c[0], Clock::Untrusted).unwrap();
    assert_eq!((w.first_seen_at, w.last_accepted_at), (0, 0));
}

#[test]
fn clock_selection() {
    let min = MIN_PLAUSIBLE_TIME;
    assert_eq!(Clock::new(min, false), Clock::Trusted(min));
    assert_eq!(Clock::new(min - 1, false), Clock::Untrusted);
    assert_eq!(Clock::new(min, true), Clock::Untrusted);
}

#[test]
fn sequence_extremes() {
    let mut w = Watermark::new(&version(0, [0; 32], 0), NOW).unwrap();
    let last = version(u64::MAX, [1; 32], 0);
    assert_eq!(w.update(&last, NOW), Ok(Update::AcceptedOverGap));
    assert_eq!(w.gap.unwrap().link_sequence, u64::MAX - 1);
}

proptest! {
    /// Честный владелец, версии приходят в любом порядке и с повторами: форка
    /// нет, номер не уменьшается, а полный проход вниз закрывает разрыв.
    #[test]
    fn honest_chain_in_any_order(
        start in 0..20usize,
        order in proptest::collection::vec(0..20usize, 0..60),
    ) {
        let c = chain(20);
        let mut w = Watermark::new(&c[start], Clock::Untrusted).unwrap();
        for i in order {
            let max = w.max_sequence;
            let result = w.update(&c[i], Clock::Untrusted);
            prop_assert!(!w.compromised);
            prop_assert_eq!(w.max_sequence, max.max(c[i].sequence));
            prop_assert_eq!(result.is_err(), matches!(result, Err(ChainError::Stale { .. })));
            if let Some(gap) = w.gap {
                prop_assert!(gap.since_sequence < gap.link_sequence);
                prop_assert!(gap.link_sequence < w.max_sequence);
            }
        }
        for v in c.iter().rev() {
            let _ = w.update(v, Clock::Untrusted);
        }
        prop_assert_eq!(w.gap, None);
        prop_assert_eq!(w.max_body_hash, c[19].body_hash);
    }

    /// Владелец раздвоил цепочку внутри разрыва. Полный проход вниз по чужой
    /// ветке это обнаруживает, где бы ни было раздвоение.
    #[test]
    fn fork_inside_a_gap_is_found_by_the_other_branch(split in 5..9usize) {
        let honest = chain(9);
        let mut other = honest[..split].to_vec();
        for sequence in split as u64 + 1..=8 {
            let previous = other.last().unwrap().body_hash;
            other.push(version(sequence, previous, 1));
        }
        let (mut w, _) = gap_5_to_9();
        for i in (split..8).rev() {
            let _ = w.update(&other[i], NOW);
        }
        prop_assert_eq!(w.compromised, split < 8);
    }
}

#[test]
fn stored_watermark_round_trip() {
    let plain = Watermark {
        max_sequence: 7,
        max_body_hash: [1; 32],
        first_seen_at: 2,
        last_accepted_at: 3,
        compromised: true,
        gap: None,
    };
    let gap = Some(Gap {
        since_sequence: 4,
        since_hash: [5; 32],
        link_sequence: 6,
        link_hash: [8; 32],
    });
    let compromised = false;
    let with_gap = Watermark {
        compromised,
        gap,
        ..plain.clone()
    };
    for watermark in [plain, with_gap] {
        let bytes = watermark.to_bytes();
        assert_eq!(Watermark::from_bytes(&bytes), Some(watermark));
        for len in 0..bytes.len() {
            // 58 байт — целая запись без разрыва.
            assert_eq!(Watermark::from_bytes(&bytes[..len]).is_some(), len == 58);
        }
        for (index, value) in [(0, 2), (1, 2)] {
            let mut broken = bytes.clone();
            broken[index] = value;
            assert_eq!(Watermark::from_bytes(&broken), None);
        }
        assert_eq!(
            Watermark::from_bytes(&[&bytes[..], &[0; 81]].concat()),
            None
        );
    }
}
