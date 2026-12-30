// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 rydin647

//! `IDENTITY_MANIFEST` (SPEC.md v1.0.14, §3.4–3.5, §5.8, §8.8): разбор и сборка,
//! отзыв устройств и проверка их сертификатов. Правила цепочки — в [`crate::chain`].
//!
//! [`IdentityManifest`] — содержимое одного манифеста. [`IdentityState`] — то, что
//! узел знает о чужом identity: последний принятый манифест и его watermark.

use thiserror::Error;

use crate::chain::{ChainError, Clock, Update, Version, Watermark};
use crate::crypto::{
    previous_manifest_hash, CryptoError, DeviceCert, Hash, IdentityKey, IdentityPublicKey,
    MAX_DEVICE_CERT_LIFETIME,
};
use crate::frame::SIGNATURE_SIZE;
use crate::wire::{expect_end, take, take_u64, take_u8, Malformed};

pub const MANIFEST_VERSION: u8 = 0x01;
pub const MAX_DEVICES_PER_IDENTITY: usize = 16;
pub const MAX_REVOKED_PER_IDENTITY: usize = 32;

const HEAD_SIZE: usize = 1 + 8 + 8 + 1;
const DEVICE_SIZE: usize = 32 + 8 + 8 + SIGNATURE_SIZE;
const REVOKED_SIZE: usize = 32 + 8;
/// Самый большой допустимый манифест вместе с signature: 3187 байт.
pub const MAX_IDENTITY_MANIFEST_SIZE: usize = HEAD_SIZE
    + MAX_DEVICES_PER_IDENTITY * DEVICE_SIZE
    + 1
    + MAX_REVOKED_PER_IDENTITY * REVOKED_SIZE
    + 32
    + SIGNATURE_SIZE;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum IdentityError {
    /// (0x11) Байты не соответствуют формату §3.4.
    #[error("malformed identity manifest: {0}")]
    Malformed(&'static str),
    /// (0x02) Подпись манифеста или сертификата в нём.
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    /// Место манифеста в цепочке версий.
    #[error(transparent)]
    Chain(#[from] ChainError),
    /// Есть только watermark: сам манифест нужно запросить заново.
    #[error("identity manifest is not loaded")]
    NoManifest,
    /// (0x0A)
    #[error("device key is revoked")]
    DeviceRevoked,
    /// (0x0C) В манифесте нет верного сертификата для этого ключа.
    #[error("device is not certified by this identity")]
    DeviceUnknown,
    /// (0x07) Сертификат есть, но сейчас не действует.
    #[error("device certificate is not valid at this time")]
    DeviceInactive,
    #[error("sequence number space is exhausted")]
    SequenceExhausted,
}

/// Запись об отзыве устройства.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Revocation {
    pub device_x25519: [u8; 32],
    pub revoked_at: u64,
}

/// Содержимое `IDENTITY_MANIFEST` без подписи.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityManifest {
    pub sequence: u64,
    pub issued_at: u64,
    /// Один ключ может встречаться дважды: старый сертификат и продлённый.
    pub devices: Vec<DeviceCert>,
    pub revoked: Vec<Revocation>,
    /// Нули у первого манифеста.
    pub previous_manifest_hash: Hash,
}

impl IdentityManifest {
    /// Первый манифест нового identity.
    pub fn first(issued_at: u64, devices: Vec<DeviceCert>) -> Self {
        Self {
            sequence: 1,
            issued_at,
            devices,
            revoked: Vec::new(),
            previous_manifest_hash: [0; 32],
        }
    }

    /// Заготовка следующей версии: те же устройства и отзывы, новая ссылка назад.
    pub fn next(&self, issued_at: u64) -> Result<Self, IdentityError> {
        Ok(Self {
            sequence: self
                .sequence
                .checked_add(1)
                .ok_or(IdentityError::SequenceExhausted)?,
            issued_at,
            previous_manifest_hash: previous_manifest_hash(&self.body()?),
            ..self.clone()
        })
    }

    /// Отзывает устройство и удаляет его сертификаты. Заодно убирает отзывы
    /// старше 180 дней: их сертификаты уже истекли (§3.4).
    pub fn revoke(&mut self, device_x25519: [u8; 32], now: u64) {
        self.devices.retain(|c| c.device_x25519 != device_x25519);
        self.revoked
            .retain(|r| now <= r.revoked_at.saturating_add(MAX_DEVICE_CERT_LIFETIME));
        if !self.is_revoked(&device_x25519) {
            self.revoked.push(Revocation {
                device_x25519,
                revoked_at: now,
            });
        }
    }

    pub fn is_revoked(&self, device_x25519: &[u8; 32]) -> bool {
        self.revoked
            .iter()
            .any(|r| r.device_x25519 == *device_x25519)
    }

    /// Собирает `body || signature`. Не подписывает манифест с превышенными
    /// лимитами или с сертификатом, который не выдан этим ключом.
    pub fn sign(&self, key: &IdentityKey) -> Result<Vec<u8>, IdentityError> {
        for cert in &self.devices {
            cert.verify(&key.public())?;
        }
        let mut wire = self.body()?;
        wire.extend_from_slice(&key.sign_identity_manifest(&wire));
        Ok(wire)
    }

    /// Проверяет подпись и разбирает `body || signature`.
    ///
    /// Сертификаты, время и цепочку не проверяет. Для чужих манифестов нужен
    /// [`IdentityState`].
    pub fn open(wire: &[u8], identity: &IdentityPublicKey) -> Result<Self, IdentityError> {
        // Размер до подписи: чужие байты не должны заставить хэшировать лишнее.
        if wire.len() > MAX_IDENTITY_MANIFEST_SIZE {
            return Err(IdentityError::Malformed("too long"));
        }
        let Some((body, signature)) = wire.split_last_chunk::<SIGNATURE_SIZE>() else {
            return Err(IdentityError::Malformed("truncated"));
        };
        identity.verify_identity_manifest(body, signature)?;
        Self::parse_body(body)
    }

    fn parse_body(mut input: &[u8]) -> Result<Self, IdentityError> {
        let input = &mut input;
        if take_u8(input)? != MANIFEST_VERSION {
            return Err(IdentityError::Malformed("unknown version"));
        }
        let sequence = take_u64(input)?;
        let issued_at = take_u64(input)?;

        let count = take_count(input, MAX_DEVICES_PER_IDENTITY, "more than 16 devices")?;
        let mut devices = Vec::with_capacity(count);
        for _ in 0..count {
            devices.push(DeviceCert {
                device_x25519: take(input)?,
                not_before: take_u64(input)?,
                not_after: take_u64(input)?,
                signature: take(input)?,
            });
        }

        let count = take_count(input, MAX_REVOKED_PER_IDENTITY, "more than 32 revocations")?;
        let mut revoked = Vec::with_capacity(count);
        for _ in 0..count {
            revoked.push(Revocation {
                device_x25519: take(input)?,
                revoked_at: take_u64(input)?,
            });
        }

        let previous_manifest_hash = take(input)?;
        expect_end(input)?;
        Ok(Self {
            sequence,
            issued_at,
            devices,
            revoked,
            previous_manifest_hash,
        })
    }

    fn body(&self) -> Result<Vec<u8>, IdentityError> {
        if self.devices.len() > MAX_DEVICES_PER_IDENTITY {
            return Err(IdentityError::Malformed("more than 16 devices"));
        }
        if self.revoked.len() > MAX_REVOKED_PER_IDENTITY {
            return Err(IdentityError::Malformed("more than 32 revocations"));
        }
        let mut out = vec![MANIFEST_VERSION];
        out.extend_from_slice(&self.sequence.to_be_bytes());
        out.extend_from_slice(&self.issued_at.to_be_bytes());
        out.push(self.devices.len() as u8);
        for cert in &self.devices {
            out.extend_from_slice(&cert.device_x25519);
            out.extend_from_slice(&cert.not_before.to_be_bytes());
            out.extend_from_slice(&cert.not_after.to_be_bytes());
            out.extend_from_slice(&cert.signature);
        }
        out.push(self.revoked.len() as u8);
        for entry in &self.revoked {
            out.extend_from_slice(&entry.device_x25519);
            out.extend_from_slice(&entry.revoked_at.to_be_bytes());
        }
        out.extend_from_slice(&self.previous_manifest_hash);
        Ok(out)
    }
}

impl From<Malformed> for IdentityError {
    fn from(Malformed(reason): Malformed) -> Self {
        Self::Malformed(reason)
    }
}

fn take_count(input: &mut &[u8], max: usize, too_many: &'static str) -> Result<usize, Malformed> {
    let count = take_u8(input)?.into();
    if count > max {
        return Err(Malformed(too_many));
    }
    Ok(count)
}

/// Состояние чужого identity у этого узла.
///
/// Манифест живёт в кэше `IDENTITY_MANIFEST_TTL`, а [`Watermark`] — постоянно.
/// Когда TTL истёк, соберите состояние заново через
/// [`from_watermark`](Self::from_watermark) и передайте свежий манифест в
/// [`update`](Self::update). Без watermark узел принял бы и старый манифест, где
/// устройство ещё не отозвано.
#[derive(Debug, Clone)]
pub struct IdentityState {
    identity: IdentityPublicKey,
    watermark: Watermark,
    loaded: Option<Loaded>,
}

#[derive(Debug, Clone)]
struct Loaded {
    manifest: IdentityManifest,
    /// Сертификаты с верной подписью и допустимым сроком.
    certs: Vec<DeviceCert>,
}

impl Loaded {
    fn new(manifest: IdentityManifest, identity: &IdentityPublicKey) -> Self {
        // Подписи сертификатов проверяются один раз, а не на каждый фрейм.
        let certs = manifest
            .devices
            .iter()
            .filter(|cert| cert.verify(identity).is_ok())
            .copied()
            .collect();
        Self { manifest, certs }
    }
}

impl IdentityState {
    /// Первое знакомство с identity. Если watermark для него уже есть, нужен
    /// [`from_watermark`](Self::from_watermark).
    pub fn new(
        identity: IdentityPublicKey,
        wire: &[u8],
        clock: Clock,
    ) -> Result<Self, IdentityError> {
        let (manifest, version) = open_version(wire, &identity)?;
        Ok(Self {
            identity,
            watermark: Watermark::new(&version, clock)?,
            loaded: Some(Loaded::new(manifest, &identity)),
        })
    }

    /// Состояние после перезапуска или истечения TTL. Устройствам не доверяет,
    /// пока [`update`](Self::update) не получит манифест.
    pub fn from_watermark(identity: IdentityPublicKey, watermark: Watermark) -> Self {
        Self {
            identity,
            watermark,
            loaded: None,
        }
    }

    /// Проверяет манифест по §3.4. Более новый заменяет известный, а
    /// пропущенный старый только подтверждает цепочку.
    ///
    /// При ошибке остаётся прежний манифест. После вызова сохраните
    /// [`watermark`](Self::watermark), даже если вернулась ошибка.
    pub fn update(&mut self, wire: &[u8], clock: Clock) -> Result<Update, IdentityError> {
        let (manifest, version) = open_version(wire, &self.identity)?;
        let update = self.watermark.update(&version, clock)?;
        match update {
            Update::GapNarrowed | Update::GapClosed => {}
            Update::Unchanged if self.loaded.is_some() => {}
            _ => self.loaded = Some(Loaded::new(manifest, &self.identity)),
        }
        Ok(update)
    }

    pub fn identity(&self) -> &IdentityPublicKey {
        &self.identity
    }

    pub fn watermark(&self) -> &Watermark {
        &self.watermark
    }

    pub fn manifest(&self) -> Option<&IdentityManifest> {
        self.loaded.as_ref().map(|loaded| &loaded.manifest)
    }

    /// Манифест, которому можно верить: форка нет, `issued_at` не в будущем.
    fn trusted(&self, clock: Clock) -> Result<&Loaded, IdentityError> {
        if self.watermark.compromised {
            return Err(ChainError::ForkDetected.into());
        }
        let loaded = self.loaded.as_ref().ok_or(IdentityError::NoManifest)?;
        clock.check_issued_at(loaded.manifest.issued_at)?;
        Ok(loaded)
    }

    /// Проверяет, что устройству сейчас можно верить (§3.5), и возвращает его
    /// сертификат.
    ///
    /// Время сверяется при каждом вызове, вместе с `issued_at` самого манифеста.
    /// Поэтому после восстановления часов достаточно передать
    /// [`Clock::Trusted`]: пропущенные проверки выполнятся сами (§8.8).
    pub fn active_device(
        &self,
        device_x25519: &[u8; 32],
        clock: Clock,
    ) -> Result<&DeviceCert, IdentityError> {
        let loaded = self.trusted(clock)?;
        if loaded.manifest.is_revoked(device_x25519) {
            return Err(IdentityError::DeviceRevoked);
        }
        let mut error = IdentityError::DeviceUnknown;
        for cert in &loaded.certs {
            if cert.device_x25519 == *device_x25519 {
                match clock {
                    Clock::Trusted(now) if !cert.is_active(now) => {
                        error = IdentityError::DeviceInactive;
                    }
                    _ => return Ok(cert),
                }
            }
        }
        Err(error)
    }

    /// Ключи всех действующих устройств без повторов: по одному на копию
    /// `MSG_PRIVATE` при фан-ауте (§7.2.6).
    pub fn active_devices(&self, clock: Clock) -> Result<Vec<[u8; 32]>, IdentityError> {
        let loaded = self.trusted(clock)?;
        let mut out = Vec::new();
        for cert in &loaded.certs {
            let key = cert.device_x25519;
            if !out.contains(&key) && self.active_device(&key, clock).is_ok() {
                out.push(key);
            }
        }
        Ok(out)
    }
}

fn open_version(
    wire: &[u8],
    identity: &IdentityPublicKey,
) -> Result<(IdentityManifest, Version), IdentityError> {
    let manifest = IdentityManifest::open(wire, identity)?;
    let version = Version {
        sequence: manifest.sequence,
        issued_at: manifest.issued_at,
        previous_hash: manifest.previous_manifest_hash,
        // `open` убедился, что `wire` не короче подписи.
        body_hash: previous_manifest_hash(&wire[..wire.len() - SIGNATURE_SIZE]),
    };
    Ok((manifest, version))
}

#[cfg(test)]
mod tests;
