// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 rydin647

use std::collections::HashSet;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

use proptest::prelude::*;

use super::*;

#[test]
fn window_edges() {
    let mut window = ReplayWindow::default();
    assert_eq!(window.accept(0), Err(SeqError::TooOld));
    assert_eq!(window.accept(1), Ok(()));
    assert_eq!(window.accept(1), Err(SeqError::Replay));
    assert_eq!(window.accept(2000), Ok(()));
    // seq > last − 1024, то есть от 977.
    assert_eq!(window.accept(976), Err(SeqError::TooOld));
    assert_eq!(window.accept(977), Ok(()));
    assert_eq!(window.accept(977), Err(SeqError::Replay));
    assert_eq!(window.accept(u32::MAX), Ok(()));
    assert_eq!(window.accept(u32::MAX), Err(SeqError::Replay));
    assert_eq!(window.accept(u32::MAX - 1023), Ok(()));
    assert_eq!(window.accept(u32::MAX - 1024), Err(SeqError::TooOld));
}

proptest! {
    /// Сравнение с прямой записью правил §4.3.
    #[test]
    fn matches_the_definition(steps in prop::collection::vec((0u32..5, 0u32..1500), 1..200)) {
        let mut window = ReplayWindow::default();
        let (mut last, mut seen) = (0u32, HashSet::new());
        for (kind, n) in steps {
            let seq = match kind {
                0 => last + 1,
                1 => last + n,
                2 => last + n % 70,
                _ => last.saturating_sub(n),
            };
            let expected = if seq == 0 || i64::from(seq) <= i64::from(last) - 1024 {
                Err(SeqError::TooOld)
            } else if !seen.insert(seq) {
                Err(SeqError::Replay)
            } else {
                last = last.max(seq);
                Ok(())
            };
            prop_assert_eq!(window.accept(seq), expected);
        }
    }
}

/// Граница на «диске»; блок по 3 номера.
fn counter(disk: &Arc<AtomicU32>) -> SeqCounter {
    let disk = disk.clone();
    SeqCounter::new(move || {
        let start = disk.fetch_add(3, Ordering::SeqCst);
        Ok(start..start + 3)
    })
}

#[test]
fn numbers_are_never_reused() {
    let disk = Arc::new(AtomicU32::new(1));
    let first = counter(&disk);
    let mut all: Vec<_> = (0..4).map(|_| first.next().unwrap()).collect();
    assert_eq!(all, [1, 2, 3, 4]);
    // Перезапуск, а затем два процесса на одном состоянии.
    let second = counter(&disk);
    all.extend((0..4).map(|_| second.next().unwrap()));
    all.extend((0..4).map(|_| first.next().unwrap()));
    let unique: HashSet<_> = all.iter().collect();
    assert_eq!(unique.len(), all.len());
    assert_eq!(all[4], 7);
}

#[test]
fn storage_failure_stops_the_counter() {
    let broken = SeqCounter::new(|| Err(io::ErrorKind::StorageFull.into()));
    assert_eq!(
        broken.next().unwrap_err().kind(),
        io::ErrorKind::StorageFull
    );
    let mut blocks = vec![5..7, 10..10, 6..9, 7..8].into_iter();
    let counter = SeqCounter::new(move || Ok(blocks.next().unwrap()));
    assert_eq!(counter.next().unwrap(), 5);
    assert_eq!(counter.next().unwrap(), 6);
    assert!(counter.next().is_err(), "empty block");
    assert!(counter.next().is_err(), "reused block");
    assert_eq!(counter.next().unwrap(), 7);
}
