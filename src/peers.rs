// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 rydin647

//! Что узел знает о чужих устройствах, общее для всех сессий (SPEC.md v1.0.14,
//! §4.3, §6.3, §8.6).

use std::collections::HashMap;
use std::io;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use thiserror::Error;

use crate::chain::{ChainError, Clock, Watermark};
use crate::crypto::IdentityPublicKey;
use crate::identity::{IdentityError, IdentityState};
use crate::seq::ReplayWindow;

#[derive(Debug, Error)]
pub enum PeersError {
    #[error(transparent)]
    Identity(#[from] IdentityError),
    /// Watermark не удалось сохранить. Без него узел после перезапуска принял бы
    /// старый манифест, поэтому доверять новому ещё нельзя.
    #[error("cannot save the watermark: {0}")]
    Save(#[from] io::Error),
}

type Save = Box<dyn Fn(&IdentityPublicKey, &Watermark) -> io::Result<()> + Send + Sync>;
type DeviceId = ([u8; 32], [u8; 32]);

/// Известные identity и окна SEQ действующих сессий.
///
/// Известным identity становится, когда узел сам к нему обращается:
/// [`update`](Self::update) или соединение с заранее известным адресом. Чужие
/// входящие соединения сюда не попадают, иначе поток новых identity заполнил бы
/// диск.
pub struct Peers {
    known: Mutex<HashMap<[u8; 32], IdentityState>>,
    windows: Mutex<HashMap<DeviceId, Weak<Mutex<ReplayWindow>>>>,
    save: Save,
}

/// Устройство на другом конце сессии.
pub(crate) struct Remote {
    /// Манифест из рукопожатия. Нужен, пока identity не стал известным.
    state: IdentityState,
    pub device: [u8; 32],
    pub window: Arc<Mutex<ReplayWindow>>,
}

impl Remote {
    pub fn identity(&self) -> &IdentityPublicKey {
        self.state.identity()
    }
}

impl Peers {
    /// `watermarks` сохранены при прошлых запусках. `save` вызывается при каждом
    /// изменении watermark и должен вернуться, когда запись уже на диске.
    pub fn new(
        watermarks: impl IntoIterator<Item = (IdentityPublicKey, Watermark)>,
        save: impl Fn(&IdentityPublicKey, &Watermark) -> io::Result<()> + Send + Sync + 'static,
    ) -> Self {
        let known = watermarks.into_iter().map(|(identity, watermark)| {
            (
                *identity.as_bytes(),
                IdentityState::from_watermark(identity, watermark),
            )
        });
        Self {
            known: Mutex::new(known.collect()),
            windows: Mutex::default(),
            save: Box::new(save),
        }
    }

    /// Принимает манифест, полученный любым путём, и запоминает identity.
    /// Открытые сессии сверятся с ним при ближайшей перепроверке.
    pub fn update(
        &self,
        identity: &IdentityPublicKey,
        manifest: &[u8],
        clock: Clock,
    ) -> Result<(), PeersError> {
        self.remember(&mut lock(&self.known), identity, manifest, clock)
    }

    fn remember(
        &self,
        known: &mut HashMap<[u8; 32], IdentityState>,
        identity: &IdentityPublicKey,
        manifest: &[u8],
        clock: Clock,
    ) -> Result<(), PeersError> {
        let Some(state) = known.get_mut(identity.as_bytes()) else {
            let state = IdentityState::new(*identity, manifest, clock)?;
            (self.save)(identity, state.watermark())?;
            known.insert(*identity.as_bytes(), state);
            return Ok(());
        };
        let mut updated = state.clone();
        let result = updated.update(manifest, clock);
        // После форка возвращается ошибка, но пометка о нём уже в watermark.
        if updated.watermark() != state.watermark() {
            (self.save)(identity, updated.watermark())?;
        }
        *state = updated;
        result?;
        Ok(())
    }

    /// Проверки `auth` из §6.3. `pinned`: узел сам искал этот identity.
    pub(crate) fn authenticate(
        &self,
        identity: IdentityPublicKey,
        manifest: &[u8],
        device: [u8; 32],
        pinned: bool,
        clock: Clock,
    ) -> Result<Remote, PeersError> {
        let mut known = lock(&self.known);
        let state = if pinned || known.contains_key(identity.as_bytes()) {
            let result = self.remember(&mut known, &identity, manifest, clock);
            let state = known
                .get(identity.as_bytes())
                .filter(|state| state.manifest().is_some());
            match (result, state) {
                (Ok(()), Some(state)) => state.clone(),
                // Манифест старее известного: решает известный.
                (Err(error), Some(state)) if is_stale(&error) => state.clone(),
                (Err(error), _) => return Err(error),
                (Ok(()), None) => return Err(IdentityError::NoManifest.into()),
            }
        } else {
            IdentityState::new(identity, manifest, clock)?
        };
        drop(known);

        state.active_device(&device, clock)?;
        let window = self.window((*identity.as_bytes(), device));
        Ok(Remote {
            state,
            device,
            window,
        })
    }

    /// Действует ли устройство до сих пор (§6.11).
    pub(crate) fn recheck(&self, remote: &Remote, clock: Clock) -> Result<(), IdentityError> {
        let known = lock(&self.known);
        let state = known
            .get(remote.identity().as_bytes())
            .unwrap_or(&remote.state);
        state.active_device(&remote.device, clock).map(|_| ())
    }

    /// Можно ли верить тому, что подписал `identity`. Незнакомым пока верим.
    pub fn check(&self, identity: &IdentityPublicKey) -> Result<(), IdentityError> {
        match lock(&self.known).get(identity.as_bytes()) {
            Some(state) if state.watermark().compromised => Err(ChainError::ForkDetected.into()),
            _ => Ok(()),
        }
    }

    /// Окно живёт, пока у устройства есть хоть одна сессия.
    fn window(&self, device: DeviceId) -> Arc<Mutex<ReplayWindow>> {
        let mut windows = lock(&self.windows);
        if let Some(window) = windows.get(&device).and_then(Weak::upgrade) {
            return window;
        }
        windows.retain(|_, window| window.strong_count() > 0);
        let window = Arc::default();
        windows.insert(device, Arc::downgrade(&window));
        window
    }
}

fn is_stale(error: &PeersError) -> bool {
    matches!(
        error,
        PeersError::Identity(IdentityError::Chain(ChainError::Stale { .. }))
    )
}

pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // Под этими замками нет кода, который мог бы оставить данные наполовину
    // изменёнными.
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests;
