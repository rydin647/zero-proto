// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 rydin647

//! Цепочка версий манифеста (SPEC.md v1.0.14, §3.4, §5.3, §8.6, §8.8): защита от
//! отката, детекция форков, приём через разрыв и его последующее закрытие.
//!
//! Правила одни для `IDENTITY_MANIFEST` и `RESOURCE_MANIFEST`, поэтому модуль не
//! знает содержимого манифеста. Подпись проверяет вызывающий — до этого модуля.

use std::cmp::Ordering;
use std::time::{SystemTime, UNIX_EPOCH};

use thiserror::Error;

use crate::crypto::{ct_eq, Hash};
use crate::wire::{expect_end, take, take_u64, take_u8, Malformed};

/// Первый байт [`Watermark::to_bytes`].
const STORED_VERSION: u8 = 1;

/// Допуск на расхождение часов, секунды (§8.8).
pub const MAX_CLOCK_SKEW: u64 = 300;
/// 2026-01-01T00:00:00Z. Более раннее системное время считается сбитым.
pub const MIN_PLAUSIBLE_TIME: u64 = 1_767_225_600;

/// Время, которым узел пользуется при проверках (§8.8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Clock {
    /// Unix-время в секундах, которому можно верить.
    Trusted(u64),
    /// Мягкий режим: `issued_at`, `not_before` и `not_after` не проверяются.
    /// Подписи, цепочка, revoked и срок сертификата проверяются как обычно.
    Untrusted,
}

impl Clock {
    /// `isolated`: узел в изолированном mesh, без NTP и интернета.
    pub fn new(system_time: u64, isolated: bool) -> Self {
        if isolated || system_time < MIN_PLAUSIBLE_TIME {
            Self::Untrusted
        } else {
            Self::Trusted(system_time)
        }
    }

    /// Системное время узла с доступом к интернету.
    pub fn system() -> Self {
        let now = SystemTime::now().duration_since(UNIX_EPOCH);
        Self::new(now.map_or(0, |time| time.as_secs()), false)
    }

    /// Проверяет `issued_at ≤ now + 300`.
    pub fn check_issued_at(self, issued_at: u64) -> Result<(), ChainError> {
        match self {
            Self::Trusted(now) if issued_at > now.saturating_add(MAX_CLOCK_SKEW) => {
                Err(ChainError::IssuedInFuture)
            }
            _ => Ok(()),
        }
    }

    fn timestamp(self) -> u64 {
        match self {
            Self::Trusted(now) => now,
            Self::Untrusted => 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ChainError {
    /// (0x08) Манифест старее известного и разрыв не закрывает.
    #[error("stale manifest: sequence {received}, known {known}")]
    Stale { known: u64, received: u64 },
    /// (0x11) Соседняя версия ссылается на другое тело.
    #[error("previous_manifest_hash does not match the known manifest")]
    Broken,
    /// (0x0B) Владелец подписал две разные версии с одним sequence. Метка
    /// [`Watermark::compromised`] ставится навсегда.
    #[error("two manifests with the same sequence")]
    ForkDetected,
    /// (0x11) `issued_at` дальше 300 секунд в будущем.
    #[error("manifest issued in the future")]
    IssuedInFuture,
}

/// Поля манифеста, от которых зависит цепочка.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Version {
    pub sequence: u64,
    pub issued_at: u64,
    pub previous_hash: Hash,
    /// `crypto::previous_manifest_hash` от тела этого манифеста.
    pub body_hash: Hash,
}

/// Что изменил успешный [`Watermark::update`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Update {
    /// Принята новая версия, цепочка до неё непрерывна.
    Accepted,
    /// Принята новая версия, но промежуточные узел не видел.
    AcceptedOverGap,
    /// Та же версия, что уже известна.
    Unchanged,
    /// Старая версия подтвердила часть цепочки внутри разрыва.
    GapNarrowed,
    /// Старая версия замкнула цепочку, разрыва больше нет.
    GapClosed,
}

/// Участок цепочки, который узел не видел.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Gap {
    /// Последняя версия до разрыва.
    pub since_sequence: u64,
    pub since_hash: Hash,
    /// Недостающая версия, которую ждём следующей. Всегда больше `since_sequence`.
    pub link_sequence: u64,
    pub link_hash: Hash,
}

/// Что узел обязан помнить о цепочке и после истечения TTL-кэша (§8.6).
///
/// Сохраняйте запись после каждого [`update`](Self::update), в том числе после
/// ошибки `ForkDetected`. Удалять её можно только по решению пользователя.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Watermark {
    pub max_sequence: u64,
    pub max_body_hash: Hash,
    /// 0, если часам нельзя было верить.
    pub first_seen_at: u64,
    /// 0, если часам нельзя было верить.
    pub last_accepted_at: u64,
    pub gap: Option<Gap>,
    pub compromised: bool,
}

impl Watermark {
    /// Первое знакомство. Устаревшую версию от последней узел здесь не отличит.
    pub fn new(version: &Version, clock: Clock) -> Result<Self, ChainError> {
        clock.check_issued_at(version.issued_at)?;
        Ok(Self {
            max_sequence: version.sequence,
            max_body_hash: version.body_hash,
            first_seen_at: clock.timestamp(),
            last_accepted_at: clock.timestamp(),
            gap: None,
            compromised: false,
        })
    }

    /// Сверяет версию с верной подписью с тем, что уже известно (§8.6).
    ///
    /// При ошибке меняется только `compromised`, и только при форке.
    pub fn update(&mut self, version: &Version, clock: Clock) -> Result<Update, ChainError> {
        if self.compromised {
            return Err(ChainError::ForkDetected);
        }
        // Форк проверяется до часов: две подписи под одним номером — улика
        // независимо от `issued_at` (§5.8).
        let result = match version.sequence.cmp(&self.max_sequence) {
            Ordering::Greater => self.advance(version, clock),
            Ordering::Equal if ct_eq(&version.body_hash, &self.max_body_hash) => {
                Ok(Update::Unchanged)
            }
            Ordering::Equal => Err(ChainError::ForkDetected),
            Ordering::Less => self.fill_gap(version),
        };
        self.compromised = result == Err(ChainError::ForkDetected);
        result
    }

    fn advance(&mut self, version: &Version, clock: Clock) -> Result<Update, ChainError> {
        let linked = ct_eq(&version.previous_hash, &self.max_body_hash);
        if !linked && version.sequence - self.max_sequence == 1 {
            return Err(ChainError::Broken);
        }
        clock.check_issued_at(version.issued_at)?;

        if !linked {
            // Прежний незакрытый разрыв вливается в новый.
            let (since_sequence, since_hash) = match self.gap {
                Some(gap) => (gap.since_sequence, gap.since_hash),
                None => (self.max_sequence, self.max_body_hash),
            };
            self.gap = Some(Gap {
                since_sequence,
                since_hash,
                link_sequence: version.sequence - 1,
                link_hash: version.previous_hash,
            });
        }
        self.max_sequence = version.sequence;
        self.max_body_hash = version.body_hash;
        self.last_accepted_at = clock.timestamp();
        Ok(if linked {
            Update::Accepted
        } else {
            Update::AcceptedOverGap
        })
    }

    /// Пропущенные версии проверяются сверху вниз: хэш каждой уже назван в
    /// подписанной версии над ней.
    fn fill_gap(&mut self, version: &Version) -> Result<Update, ChainError> {
        let stale = Err(ChainError::Stale {
            known: self.max_sequence,
            received: version.sequence,
        });
        let Some(gap) = &mut self.gap else {
            return stale;
        };
        if version.sequence < gap.since_sequence || version.sequence > gap.link_sequence {
            return stale;
        }
        if version.sequence == gap.since_sequence {
            return if ct_eq(&version.body_hash, &gap.since_hash) {
                stale
            } else {
                Err(ChainError::ForkDetected)
            };
        }
        if !ct_eq(&version.body_hash, &gap.link_hash) {
            return if version.sequence == gap.link_sequence {
                Err(ChainError::ForkDetected)
            } else {
                stale
            };
        }
        if ct_eq(&version.previous_hash, &gap.since_hash) {
            self.gap = None;
            return Ok(Update::GapClosed);
        }
        // Следующей вниз идёт `since`, но с другим хэшем.
        if version.sequence == gap.since_sequence + 1 {
            return Err(ChainError::ForkDetected);
        }
        gap.link_sequence = version.sequence - 1;
        gap.link_hash = version.previous_hash;
        Ok(Update::GapNarrowed)
    }
}

/// Запись для локального хранения. Это не wire-формат: другим узлам её не шлют.
impl Watermark {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = vec![STORED_VERSION, u8::from(self.compromised)];
        out.extend_from_slice(&self.max_sequence.to_be_bytes());
        out.extend_from_slice(&self.max_body_hash);
        out.extend_from_slice(&self.first_seen_at.to_be_bytes());
        out.extend_from_slice(&self.last_accepted_at.to_be_bytes());
        if let Some(gap) = &self.gap {
            out.extend_from_slice(&gap.since_sequence.to_be_bytes());
            out.extend_from_slice(&gap.since_hash);
            out.extend_from_slice(&gap.link_sequence.to_be_bytes());
            out.extend_from_slice(&gap.link_hash);
        }
        out
    }

    /// `None`, если файл повреждён. Не заменяйте такой watermark новым молча:
    /// узел забыл бы об отзывах, которые уже видел.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        Self::read(bytes).ok()
    }

    fn read(mut input: &[u8]) -> Result<Self, Malformed> {
        let input = &mut input;
        if take_u8(input)? != STORED_VERSION {
            return Err(Malformed("version"));
        }
        let compromised = match take_u8(input)? {
            0 => false,
            1 => true,
            _ => return Err(Malformed("compromised")),
        };
        let mut watermark = Self {
            max_sequence: take_u64(input)?,
            max_body_hash: take(input)?,
            first_seen_at: take_u64(input)?,
            last_accepted_at: take_u64(input)?,
            compromised,
            gap: None,
        };
        if !input.is_empty() {
            watermark.gap = Some(Gap {
                since_sequence: take_u64(input)?,
                since_hash: take(input)?,
                link_sequence: take_u64(input)?,
                link_hash: take(input)?,
            });
        }
        expect_end(input)?;
        Ok(watermark)
    }
}

#[cfg(test)]
mod tests;
