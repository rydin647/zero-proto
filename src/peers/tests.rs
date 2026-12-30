// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 rydin647

use super::*;
use crate::crypto::{CryptoError, DeviceKey, IdentityKey};
use crate::identity::IdentityManifest;

const NOW: u64 = 1_800_000_000;
const CLOCK: Clock = Clock::Trusted(NOW);

type Saved = Arc<Mutex<Vec<Watermark>>>;

fn peers(watermarks: Vec<(IdentityPublicKey, Watermark)>) -> (Peers, Saved) {
    let saved = Saved::default();
    let log = saved.clone();
    let peers = Peers::new(watermarks, move |_, watermark| {
        lock(&log).push(watermark.clone());
        Ok(())
    });
    (peers, saved)
}

struct Alice {
    key: IdentityKey,
    device: [u8; 32],
    v1: Vec<u8>,
    /// Отзывает устройство.
    v2: Vec<u8>,
    /// Другое тело с тем же sequence, что у `v1`.
    fork: Vec<u8>,
}

fn alice() -> Alice {
    let key = IdentityKey::from_seed(&[1; 32]);
    let device = DeviceKey::from_bytes(&[2; 32]).public();
    let cert = key.issue_device_cert(device, NOW - 10, NOW + 10).unwrap();
    let first = IdentityManifest::first(NOW - 10, vec![cert]);
    let mut second = first.next(NOW).unwrap();
    second.revoke(device, NOW);
    let fork = IdentityManifest::first(NOW - 9, vec![cert]);
    let [v1, v2, fork] = [&first, &second, &fork].map(|m| m.sign(&key).unwrap());
    Alice {
        key,
        device,
        v1,
        v2,
        fork,
    }
}

fn error(result: Result<impl Sized, PeersError>) -> IdentityError {
    match result {
        Err(PeersError::Identity(error)) => error,
        Err(PeersError::Save(error)) => panic!("{error}"),
        Ok(_) => panic!("accepted"),
    }
}

#[test]
fn strangers_are_not_remembered() {
    let a = alice();
    let (peers, saved) = peers(vec![]);
    let id = a.key.public();
    let remote = peers
        .authenticate(id, &a.v1, a.device, false, CLOCK)
        .unwrap();
    assert!(lock(&saved).is_empty() && lock(&peers.known).is_empty());
    assert_eq!(peers.recheck(&remote, CLOCK), Ok(()));
    let later = Clock::Trusted(NOW + 11);
    assert_eq!(
        peers.recheck(&remote, later),
        Err(IdentityError::DeviceInactive)
    );

    // Узел сам обратился к этому identity и узнал об отзыве.
    peers.update(&id, &a.v2, CLOCK).unwrap();
    assert_eq!(lock(&saved).len(), 1);
    assert_eq!(
        peers.recheck(&remote, CLOCK),
        Err(IdentityError::DeviceRevoked)
    );
}

#[test]
fn stale_manifest_does_not_hide_a_revocation() {
    let a = alice();
    let (known, saved) = peers(vec![]);
    let id = a.key.public();
    known.update(&id, &a.v2, CLOCK).unwrap();
    for pinned in [false, true] {
        let result = known.authenticate(id, &a.v1, a.device, pinned, CLOCK);
        assert_eq!(error(result), IdentityError::DeviceRevoked);
    }

    // После перезапуска остался только watermark: старый манифест не заменяет
    // неизвестный новый.
    let watermark = lock(&saved)[0].clone();
    let (restarted, saved) = peers(vec![(id, watermark)]);
    let result = restarted.authenticate(id, &a.v1, a.device, false, CLOCK);
    let stale = ChainError::Stale {
        known: 2,
        received: 1,
    };
    assert_eq!(error(result), stale.into());
    assert!(lock(&saved).is_empty());
}

#[test]
fn fork_is_saved_and_final() {
    let a = alice();
    let (peers, saved) = peers(vec![]);
    let id = a.key.public();
    let remote = peers
        .authenticate(id, &a.v1, a.device, true, CLOCK)
        .unwrap();
    let fork = IdentityError::from(ChainError::ForkDetected);
    for manifest in [&a.fork, &a.v1, &a.v2] {
        let result = peers.authenticate(id, manifest, a.device, false, CLOCK);
        assert_eq!(error(result), fork);
    }
    assert_eq!(peers.recheck(&remote, CLOCK), Err(fork));
    assert!(lock(&saved)[1].compromised);
}

#[test]
fn bad_manifest_changes_nothing() {
    let a = alice();
    let (peers, saved) = peers(vec![]);
    let id = a.key.public();
    let mut forged = a.v1.clone();
    *forged.last_mut().unwrap() ^= 1;
    for pinned in [false, true] {
        assert!(peers
            .authenticate(id, &forged, a.device, pinned, CLOCK)
            .is_err());
    }
    assert!(lock(&saved).is_empty() && lock(&peers.known).is_empty());
    // Действующее устройство известного identity не оправдывает подделку.
    peers.update(&id, &a.v1, CLOCK).unwrap();
    let result = peers.authenticate(id, &forged, a.device, false, CLOCK);
    assert_eq!(error(result), CryptoError::BadSignature.into());

    let stranger = [9; 32];
    let result = peers.authenticate(id, &a.v1, stranger, true, CLOCK);
    assert_eq!(error(result), IdentityError::DeviceUnknown);
}

/// Если watermark не записан, манифест не принят, и следующая попытка снова
/// его запишет.
#[test]
fn failed_save_is_retried() {
    let a = alice();
    let id = a.key.public();
    let attempts = Arc::new(Mutex::new(0));
    let counter = attempts.clone();
    let peers = Peers::new([], move |_, _| {
        *lock(&counter) += 1;
        match *lock(&counter) {
            1 | 3 => Err(io::ErrorKind::StorageFull.into()),
            _ => Ok(()),
        }
    });
    for (manifest, attempts_after) in [(&a.v1, 2), (&a.v2, 4)] {
        assert!(matches!(
            peers.update(&id, manifest, CLOCK),
            Err(PeersError::Save(_))
        ));
        peers.update(&id, manifest, CLOCK).unwrap();
        peers.update(&id, manifest, CLOCK).unwrap();
        assert_eq!(*lock(&attempts), attempts_after);
    }
}

#[test]
fn window_is_shared_by_sessions_of_one_device() {
    let a = alice();
    let (peers, _) = peers(vec![]);
    let id = a.key.public();
    let open = || {
        peers
            .authenticate(id, &a.v1, a.device, false, CLOCK)
            .unwrap()
    };
    let (first, second) = (open(), open());
    assert!(Arc::ptr_eq(&first.window, &second.window));
    drop((first, second));
    // Записи о закрытых сессиях не копятся.
    for n in 0..100 {
        drop(peers.window(([n; 32], [0; 32])));
    }
    assert_eq!(lock(&peers.windows).len(), 1);
}
