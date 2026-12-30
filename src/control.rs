// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 rydin647

//! Управляющие PAYLOAD: `PING`, `PONG` и `ERROR` (SPEC.md v1.0.14, §7.2.1, §7.2.8, §7.3).

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::chain::ChainError;
use crate::crypto::CryptoError;
use crate::frame::FrameError;
use crate::identity::IdentityError;
use crate::seq::SeqError;
use crate::text::is_unsafe;
use crate::wire::{expect_end, take, take_slice, take_u16, take_u32, take_u64, take_u8, Malformed};

pub const MAX_ERROR_MESSAGE: usize = 512;

macro_rules! error_codes {
    ($($name:ident = $value:literal $text:literal),+ $(,)?) => {
        /// Реестр ошибок (§7.3).
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        #[repr(u8)]
        pub enum ErrorCode { $($name = $value),+ }

        impl ErrorCode {
            pub const ALL: &'static [ErrorCode] = &[$(ErrorCode::$name),+];

            /// Имя из реестра.
            pub const fn name(self) -> &'static str {
                match self { $(Self::$name => $text),+ }
            }
        }
    };
}

error_codes! {
    NotFound = 0x01 "NOT_FOUND",
    BadSignature = 0x02 "BAD_SIGNATURE",
    RateLimit = 0x03 "RATE_LIMIT",
    NotSupported = 0x04 "NOT_SUPPORTED",
    BadRequest = 0x05 "BAD_REQUEST",
    TooLarge = 0x06 "TOO_LARGE",
    Expired = 0x07 "EXPIRED",
    SequenceReplay = 0x08 "SEQUENCE_REPLAY",
    SequenceTooOld = 0x09 "SEQUENCE_TOO_OLD",
    KeyRevoked = 0x0A "KEY_REVOKED",
    ForkDetected = 0x0B "FORK_DETECTED",
    Unauthorized = 0x0C "UNAUTHORIZED",
    Timeout = 0x0D "TIMEOUT",
    MailboxFull = 0x0E "MAILBOX_FULL",
    MailboxTtlExceeded = 0x0F "MAILBOX_TTL_EXCEEDED",
    ChunkNotFound = 0x10 "CHUNK_NOT_FOUND",
    ManifestInvalid = 0x11 "MANIFEST_INVALID",
    MerkleMismatch = 0x12 "MERKLE_MISMATCH",
    VersionUnsupported = 0x13 "VERSION_UNSUPPORTED",
}

impl From<FrameError> for ErrorCode {
    fn from(error: FrameError) -> Self {
        match error {
            FrameError::UnsupportedVersion(_) => Self::VersionUnsupported,
            FrameError::UnknownType(_) | FrameError::ReservedFlagSet(_) => Self::NotSupported,
            FrameError::TooLarge(_) => Self::TooLarge,
            _ => Self::BadRequest,
        }
    }
}

impl From<SeqError> for ErrorCode {
    fn from(error: SeqError) -> Self {
        match error {
            SeqError::Replay => Self::SequenceReplay,
            SeqError::TooOld => Self::SequenceTooOld,
        }
    }
}

impl From<IdentityError> for ErrorCode {
    fn from(error: IdentityError) -> Self {
        match error {
            IdentityError::Crypto(CryptoError::BadSignature) => Self::BadSignature,
            IdentityError::Chain(ChainError::Stale { .. }) => Self::SequenceReplay,
            IdentityError::Chain(ChainError::ForkDetected) => Self::ForkDetected,
            IdentityError::DeviceRevoked => Self::KeyRevoked,
            IdentityError::DeviceUnknown => Self::Unauthorized,
            IdentityError::DeviceInactive => Self::Expired,
            _ => Self::ManifestInvalid,
        }
    }
}

/// PAYLOAD фрейма `PING`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ping {
    pub nonce: u64,
    /// `mode = 0x01`: собеседник должен вернуть адрес, с которого нас видит.
    pub observe: bool,
}

impl Ping {
    /// `None`, если формат нарушен: ответ — `ERROR 0x05`.
    pub fn parse(payload: &[u8]) -> Option<Self> {
        let (&[mode @ (0 | 1)], nonce) = payload.split_first_chunk()? else {
            return None;
        };
        Some(Self {
            nonce: u64::from_be_bytes(nonce.try_into().ok()?),
            observe: mode == 1,
        })
    }

    pub fn serialize(&self) -> Vec<u8> {
        let mut out = vec![u8::from(self.observe)];
        out.extend_from_slice(&self.nonce.to_be_bytes());
        out
    }
}

/// PAYLOAD фрейма `PONG`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pong {
    pub nonce: u64,
    /// Ответ на `mode = 0x01`.
    pub observed: Option<SocketAddr>,
}

impl Pong {
    pub fn parse(payload: &[u8]) -> Option<Self> {
        Self::read(payload).ok()
    }

    fn read(mut input: &[u8]) -> Result<Self, Malformed> {
        let nonce = take_u64(&mut input)?;
        let observed = if input.is_empty() {
            None
        } else {
            let ip: IpAddr = match take_u8(&mut input)? {
                4 => Ipv4Addr::from(take::<4>(&mut input)?).into(),
                6 => Ipv6Addr::from(take::<16>(&mut input)?).into(),
                _ => return Err(Malformed("ip_version")),
            };
            Some(SocketAddr::new(ip, take_u16(&mut input)?))
        };
        expect_end(input)?;
        Ok(Self { nonce, observed })
    }

    pub fn serialize(&self) -> Vec<u8> {
        let mut out = self.nonce.to_be_bytes().to_vec();
        if let Some(addr) = self.observed {
            // Сокет, слушающий `[::]`, видит IPv4 как `::ffff:a.b.c.d`.
            match addr.ip().to_canonical() {
                IpAddr::V4(ip) => {
                    out.push(4);
                    out.extend_from_slice(&ip.octets());
                }
                IpAddr::V6(ip) => {
                    out.push(6);
                    out.extend_from_slice(&ip.octets());
                }
            }
            out.extend_from_slice(&addr.port().to_be_bytes());
        }
        out
    }
}

/// Наименьший minor, который умеет этот узел (§6.3). Базовая v1.0 — minor 0, HELLO она не шлёт.
pub const HELLO_MIN_VERSION: u8 = 1;
/// Наибольший minor, который умеет этот узел.
pub const HELLO_MAX_VERSION: u8 = 1;
/// Бит 0: параллельные сессии для чанков — по QUIC дополнительные streams
/// того же соединения, по TCP отдельные соединения (§6.2, §7.2.9).
pub const FEATURE_PARALLEL_STREAMS: u64 = 1 << 0;
/// Бит 1: push-подписки на новые версии манифестов (§7.2.10).
pub const FEATURE_PUSH_SUBSCRIBE: u64 = 1 << 1;
/// Биты `features`, определённые этой редакцией. Новый бит требует ревизии SPEC.
const KNOWN_FEATURES: u64 = FEATURE_PARALLEL_STREAMS | FEATURE_PUSH_SUBSCRIBE;

/// Результат согласования HELLO (§6.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Negotiated {
    /// Minor-версия: 0 — базовая v1.0 (собеседник без HELLO), 1 — v1.1.
    pub minor: u8,
    /// Согласованные биты возможностей: побитовый AND обеих сторон.
    pub features: u64,
}

impl Negotiated {
    /// Согласованы параллельные сессии для чанков (§6.2).
    pub fn parallel_streams(&self) -> bool {
        self.features & FEATURE_PARALLEL_STREAMS != 0
    }

    /// Согласованы push-подписки (§7.2.10).
    pub fn push_subscribe(&self) -> bool {
        self.features & FEATURE_PUSH_SUBSCRIBE != 0
    }

    /// Собеседник не ответил HELLO: сессия идёт по правилам v1.0.
    pub const BASELINE: Self = Self {
        minor: 0,
        features: 0,
    };
}

/// PAYLOAD фрейма `HELLO` (§7.2.9): первый фрейм сессии у инициатора и ответ на него.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hello {
    pub min_version: u8,
    pub max_version: u8,
    pub features: u64,
}

impl Hello {
    /// Этот узел: minor 1..=1 и единственная определённая возможность.
    pub const fn ours() -> Self {
        Self {
            min_version: HELLO_MIN_VERSION,
            max_version: HELLO_MAX_VERSION,
            features: KNOWN_FEATURES,
        }
    }

    /// `None`, если формат нарушен: ответ — `ERROR 0x05`.
    pub fn parse(payload: &[u8]) -> Option<Self> {
        let &[min_version, max_version, f0, f1, f2, f3, f4, f5, f6, f7] = payload else {
            return None;
        };
        if min_version > max_version {
            return None;
        }
        Some(Self {
            min_version,
            max_version,
            features: u64::from_be_bytes([f0, f1, f2, f3, f4, f5, f6, f7]),
        })
    }

    pub fn serialize(&self) -> [u8; 10] {
        let mut out = [0; 10];
        out[0] = self.min_version;
        out[1] = self.max_version;
        out[2..].copy_from_slice(&self.features.to_be_bytes());
        out
    }

    /// Общая версия с этим собеседником. Ошибка — общей версии нет:
    /// собеседнику ответят `ERROR 0x13` и закроют сессию (§6.3).
    pub fn negotiate(&self) -> Result<Negotiated, ErrorCode> {
        let minor = HELLO_MAX_VERSION.min(self.max_version);
        if minor < HELLO_MIN_VERSION.max(self.min_version) {
            return Err(ErrorCode::VersionUnsupported);
        }
        Ok(Negotiated {
            minor,
            features: self.features & KNOWN_FEATURES,
        })
    }
}

/// PAYLOAD фрейма `ERROR`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErrorMessage {
    /// Код как на проводе: незнакомый — не ошибка разбора (§7.5).
    pub code: u8,
    /// Чужой текст: из него удалены управляющие символы.
    pub message: String,
    /// 0 — ошибка не относится к конкретному запросу.
    pub related_req_id: u32,
}

impl ErrorMessage {
    pub fn new(code: ErrorCode, message: &str, related_req_id: u32) -> Self {
        let mut end = message.len().min(MAX_ERROR_MESSAGE);
        while !message.is_char_boundary(end) {
            end -= 1;
        }
        Self {
            code: code as u8,
            message: message[..end].to_owned(),
            related_req_id,
        }
    }

    pub fn parse(payload: &[u8]) -> Option<Self> {
        Self::read(payload).ok()
    }

    fn read(mut input: &[u8]) -> Result<Self, Malformed> {
        let code = take_u8(&mut input)?;
        let len = usize::from(take_u16(&mut input)?);
        if len > MAX_ERROR_MESSAGE {
            return Err(Malformed("message_len"));
        }
        let message = std::str::from_utf8(take_slice(&mut input, len)?)
            .map_err(|_| Malformed("message is not UTF-8"))?
            .chars()
            .filter(|&c| !c.is_control() && !is_unsafe(c))
            .collect();
        let related_req_id = take_u32(&mut input)?;
        expect_end(input)?;
        Ok(Self {
            code,
            message,
            related_req_id,
        })
    }

    pub fn serialize(&self) -> Vec<u8> {
        let mut out = vec![self.code];
        // `new` и `read` не пропускают длинный текст, но поле публичное.
        let message = &self.message.as_bytes()[..self.message.len().min(MAX_ERROR_MESSAGE)];
        out.extend_from_slice(&(message.len() as u16).to_be_bytes());
        out.extend_from_slice(message);
        out.extend_from_slice(&self.related_req_id.to_be_bytes());
        out
    }
}

impl fmt::Display for ErrorMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match ErrorCode::ALL.iter().find(|code| **code as u8 == self.code) {
            Some(code) => f.write_str(code.name())?,
            None => write!(f, "unknown error: 0x{:02X}", self.code)?,
        }
        if !self.message.is_empty() {
            write!(f, " ({})", self.message)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
