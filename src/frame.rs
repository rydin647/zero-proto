// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 rydin647

//! Формат фрейма zero:// (SPEC.md v1.0.14, §4.1–4.4, §6.7–6.8, §7.1).
//!
//! Модуль только разбирает и собирает байты. Криптографии здесь нет: подписи,
//! AEAD-теги, `fragment_hash` и `sender_hint` хранятся как есть; их проверяет
//! модуль `crypto`.

use bitflags::bitflags;
use thiserror::Error;

pub const PROTOCOL_VERSION: u8 = 0x01;
pub const HEADER_SIZE: usize = 16;
pub const SIGNATURE_SIZE: usize = 64;
pub const MAX_PAYLOAD_LENGTH: u32 = 16 * 1024 * 1024;
pub const TTL_MAX_MESH: u8 = 15;

pub const NOISE_NONCE_SIZE: usize = 8;
pub const NOISE_TAG_SIZE: usize = 16;
pub const FRAGMENT_META_SIZE: usize = 36;
pub const MAX_MESH_WIFI_FRAME: usize = 1400;
pub const MAX_MESH_BLE_FRAME: usize = 512;
pub const MAX_MESH_WIFI_FRAG_DATA: usize = MAX_MESH_WIFI_FRAME - MESH_FRAG_OVERHEAD;
pub const MAX_MESH_BLE_FRAG_DATA: usize = MAX_MESH_BLE_FRAME - MESH_FRAG_OVERHEAD;

/// Всё, что в mesh-пакете не является данными фрагмента.
const MESH_FRAG_OVERHEAD: usize =
    HEADER_SIZE + FRAGMENT_META_SIZE + NOISE_NONCE_SIZE + NOISE_TAG_SIZE;

// Числа из SPEC.md §0.4: расхождение не даст коду собраться.
const _: () = assert!(MAX_MESH_WIFI_FRAG_DATA == 1324 && MAX_MESH_BLE_FRAG_DATA == 436);

/// Ошибки разбора и сборки. В скобках — код ERROR из SPEC.md §7.3.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum FrameError {
    /// Байт не хватает. При чтении из потока значит «дочитать ещё».
    #[error("truncated: need {need} bytes, have {have}")]
    Truncated { need: usize, have: usize },
    /// Фрейм отбрасывается молча, без ответа ERROR (§7.5).
    #[error("unsupported protocol version {0:#04x}")]
    UnsupportedVersion(u8),
    /// (0x04)
    #[error("unknown frame type {0:#04x}")]
    UnknownType(u8),
    /// (0x04)
    #[error("reserved flag set in FLAGS {0:#04x}")]
    ReservedFlagSet(u8),
    /// (0x05)
    #[error("ENCRYPTED and HAS_SIGNATURE are mutually exclusive")]
    EncryptedAndSigned,
    /// (0x05) MORE_FRAGMENTS без FRAGMENTED.
    #[error("MORE_FRAGMENTS requires FRAGMENTED")]
    MoreFragmentsWithoutFragmented,
    /// (0x05) На фрагменте допустимы только транспортные флаги.
    #[error("non-transport flags on a fragment: FLAGS {0:#04x}")]
    NonTransportFlagsOnFragment(u8),
    /// (0x05) TTL > 15 либо ненулевой TTL вне mesh (§4.8).
    #[error("invalid TTL {0}")]
    InvalidTtl(u8),
    /// (0x06)
    #[error("payload too large: {0} bytes")]
    TooLarge(usize),
    /// (0x05)
    #[error("length mismatch: expected {expected} bytes, have {actual}")]
    LengthMismatch { expected: usize, actual: usize },
    /// (0x05)
    #[error("invalid fragment_meta: {0}")]
    InvalidFragmentMeta(&'static str),
    /// Только при сборке: вариант `Frame` не соответствует флагам заголовка.
    #[error("frame variant does not match header flags {0:#04x}")]
    VariantMismatch(u8),
}

macro_rules! frame_types {
    ($($name:ident = $value:literal),+ $(,)?) => {
        /// Реестр TYPE (§7.1): 25 команд.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        #[repr(u8)]
        pub enum FrameType { $($name = $value),+ }

        impl FrameType {
            pub const ALL: &'static [FrameType] = &[$(FrameType::$name),+];
        }

        impl TryFrom<u8> for FrameType {
            type Error = FrameError;

            fn try_from(byte: u8) -> Result<Self, FrameError> {
                match byte {
                    $($value => Ok(FrameType::$name),)+
                    other => Err(FrameError::UnknownType(other)),
                }
            }
        }
    };
}

frame_types! {
    Ping = 0x01,
    Pong = 0x02,
    Hello = 0x03,
    FindNode = 0x10,
    Nodes = 0x11,
    DhtPut = 0x12,
    DhtGet = 0x13,
    DhtValue = 0x14,
    DhtAck = 0x15,
    GetResource = 0x20,
    ResourceManifest = 0x21,
    ImmutableManifest = 0x22,
    DataResponse = 0x23,
    ChunkReq = 0x24,
    ChunkData = 0x25,
    Subscribe = 0x26,
    Unsubscribe = 0x27,
    SubscribeAck = 0x28,
    MsgPrivate = 0x30,
    MsgFeed = 0x31,
    MsgAck = 0x32,
    StoreMailbox = 0x40,
    GetMailbox = 0x41,
    MailboxResponse = 0x42,
    Error = 0xFF,
}

bitflags! {
    /// Битовая маска FLAGS (§4.2). Бит 0x80 зарезервирован и сюда не входит.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct Flags: u8 {
        const COMPRESSED     = 0x01;
        const ENCRYPTED      = 0x02;
        const MESH_TRANSIT   = 0x04;
        const HAS_SIGNATURE  = 0x08;
        const RESPONSE       = 0x10;
        const MORE_FRAGMENTS = 0x20;
        const FRAGMENTED     = 0x40;

        /// Биты доставки. Только они допустимы на фрагменте.
        const TRANSPORT = Self::MESH_TRANSIT.bits()
            | Self::MORE_FRAGMENTS.bits()
            | Self::FRAGMENTED.bits();
    }
}

impl Flags {
    /// Разбирает байт FLAGS и проверяет допустимость сочетания битов (§4.2).
    pub fn parse(byte: u8) -> Result<Self, FrameError> {
        let flags = Self::from_bits(byte).ok_or(FrameError::ReservedFlagSet(byte))?;
        if flags.contains(Self::FRAGMENTED) {
            if !Self::TRANSPORT.contains(flags) {
                return Err(FrameError::NonTransportFlagsOnFragment(byte));
            }
        } else if flags.contains(Self::MORE_FRAGMENTS) {
            return Err(FrameError::MoreFragmentsWithoutFragmented);
        }
        if flags.contains(Self::ENCRYPTED | Self::HAS_SIGNATURE) {
            return Err(FrameError::EncryptedAndSigned);
        }
        Ok(flags)
    }
}

/// 16-байтовый заголовок (§4.1). Все числа на проводе — big-endian.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub version: u8,
    pub typ: FrameType,
    pub flags: Flags,
    pub ttl: u8,
    pub req_id: u32,
    pub seq: u32,
    /// Длина PAYLOAD без заголовка и без SIGNATURE.
    pub length: u32,
}

impl Header {
    /// Возвращает заголовок и смещение, с которого начинается PAYLOAD.
    ///
    /// Для потока (QUIC, TCP): прочитать 16 байт, вызвать `parse`, дочитать до
    /// [`Header::frame_len`] и передать весь срез в [`Frame::parse`].
    pub fn parse(buf: &[u8]) -> Result<(Self, usize), FrameError> {
        let Some((head, _)) = buf.split_first_chunk::<HEADER_SIZE>() else {
            return Err(FrameError::Truncated {
                need: HEADER_SIZE,
                have: buf.len(),
            });
        };
        let [version, typ, flags, ttl, r0, r1, r2, r3, s0, s1, s2, s3, l0, l1, l2, l3] = *head;

        // Версия первой: у чужой версии остальные поля могут значить другое.
        if version != PROTOCOL_VERSION {
            return Err(FrameError::UnsupportedVersion(version));
        }
        let header = Self {
            version,
            flags: Flags::parse(flags)?,
            typ: FrameType::try_from(typ)?,
            ttl,
            req_id: u32::from_be_bytes([r0, r1, r2, r3]),
            seq: u32::from_be_bytes([s0, s1, s2, s3]),
            length: u32::from_be_bytes([l0, l1, l2, l3]),
        };
        let ttl_max = if header.flags.contains(Flags::MESH_TRANSIT) {
            TTL_MAX_MESH
        } else {
            0
        };
        if ttl > ttl_max {
            return Err(FrameError::InvalidTtl(ttl));
        }
        if header.length > MAX_PAYLOAD_LENGTH {
            return Err(FrameError::TooLarge(header.length as usize));
        }
        Ok((header, HEADER_SIZE))
    }

    /// Записывает поля как есть, без проверок. Проверяет [`Frame::serialize`].
    pub fn serialize(&self) -> [u8; HEADER_SIZE] {
        let mut out = [0; HEADER_SIZE];
        out[0] = self.version;
        out[1] = self.typ as u8;
        out[2] = self.flags.bits();
        out[3] = self.ttl;
        out[4..8].copy_from_slice(&self.req_id.to_be_bytes());
        out[8..12].copy_from_slice(&self.seq.to_be_bytes());
        out[12..16].copy_from_slice(&self.length.to_be_bytes());
        out
    }

    /// `header_no_ttl` из §4.4: TTL обнулён, MESH_TRANSIT снят. Идёт в подпись,
    /// AAD и ключ дедупликации, поэтому не меняется при пересылке через relay.
    pub fn canonicalize_for_signature(&self) -> [u8; HEADER_SIZE] {
        Self {
            flags: self.flags.difference(Flags::MESH_TRANSIT),
            ttl: 0,
            ..*self
        }
        .serialize()
    }

    /// Полный размер фрейма: `16 + LENGTH + (HAS_SIGNATURE ? 64 : 0)`.
    pub fn frame_len(&self) -> usize {
        HEADER_SIZE + self.length as usize + signature_len(self.flags)
    }
}

fn signature_len(flags: Flags) -> usize {
    if flags.contains(Flags::HAS_SIGNATURE) {
        SIGNATURE_SIZE
    } else {
        0
    }
}

/// `fragment_meta` (§6.8): первые 36 байт PAYLOAD каждого фрагмента.
///
/// Поле `orig_signature_at_end` не хранится: оно всегда равно биту
/// HAS_SIGNATURE в `orig_flags`, а расхождение на проводе — ошибка.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FragmentMeta {
    /// Длина PAYLOAD + SIGNATURE исходного фрейма, без заголовка.
    pub orig_body_length: u32,
    pub fragment_index: u16,
    pub fragment_count: u16,
    /// FLAGS исходного фрейма без транспортных битов.
    pub orig_flags: Flags,
    pub fragment_hash: [u8; 16],
    /// Выбирает буфер сборки. Не доказывает, кто отправитель.
    pub sender_hint: [u8; 8],
}

impl FragmentMeta {
    /// Разбирает `fragment_meta` в начале PAYLOAD фрагмента.
    pub fn parse(payload: &[u8]) -> Result<Self, FrameError> {
        let Some((b, _)) = payload.split_first_chunk::<FRAGMENT_META_SIZE>() else {
            return Err(FrameError::InvalidFragmentMeta("shorter than 36 bytes"));
        };
        let mut fragment_hash = [0; 16];
        fragment_hash.copy_from_slice(&b[12..28]);
        let mut sender_hint = [0; 8];
        sender_hint.copy_from_slice(&b[28..36]);

        let meta = Self {
            orig_body_length: u32::from_be_bytes([b[0], b[1], b[2], b[3]]),
            fragment_index: u16::from_be_bytes([b[4], b[5]]),
            fragment_count: u16::from_be_bytes([b[6], b[7]]),
            orig_flags: Flags::parse(b[9])?,
            fragment_hash,
            sender_hint,
        };
        if b[8] != meta.signature_at_end() {
            return Err(FrameError::InvalidFragmentMeta(
                "orig_signature_at_end contradicts orig_flags",
            ));
        }
        if b[10..12] != [0, 0] {
            return Err(FrameError::InvalidFragmentMeta("reserved bytes not zero"));
        }
        meta.validate()?;
        Ok(meta)
    }

    /// Записывает поля как есть, без проверок. Проверяет [`Frame::serialize`].
    pub fn serialize(&self) -> [u8; FRAGMENT_META_SIZE] {
        let mut out = [0; FRAGMENT_META_SIZE];
        out[0..4].copy_from_slice(&self.orig_body_length.to_be_bytes());
        out[4..6].copy_from_slice(&self.fragment_index.to_be_bytes());
        out[6..8].copy_from_slice(&self.fragment_count.to_be_bytes());
        out[8] = self.signature_at_end();
        out[9] = self.orig_flags.bits();
        // out[10..12] — reserved, нули
        out[12..28].copy_from_slice(&self.fragment_hash);
        out[28..36].copy_from_slice(&self.sender_hint);
        out
    }

    /// Восстанавливает заголовок исходного фрейма из заголовка любого фрагмента.
    pub fn original_header(&self, fragment: &Header) -> Header {
        let signature = signature_len(self.orig_flags) as u32;
        Header {
            flags: self.orig_flags,
            ttl: 0,
            // У разобранной меты вычитание точное, это проверил `validate`.
            length: self.orig_body_length.saturating_sub(signature),
            ..*fragment
        }
    }

    fn signature_at_end(&self) -> u8 {
        self.orig_flags.contains(Flags::HAS_SIGNATURE) as u8
    }

    fn validate(&self) -> Result<(), FrameError> {
        if self.orig_flags.intersects(Flags::TRANSPORT) {
            return Err(FrameError::InvalidFragmentMeta(
                "transport bits in orig_flags",
            ));
        }
        if self.fragment_count == 0 {
            return Err(FrameError::InvalidFragmentMeta("fragment_count is 0"));
        }
        if self.fragment_index >= self.fragment_count {
            return Err(FrameError::InvalidFragmentMeta(
                "fragment_index out of range",
            ));
        }
        let Some(payload_len) =
            (self.orig_body_length as usize).checked_sub(signature_len(self.orig_flags))
        else {
            return Err(FrameError::InvalidFragmentMeta(
                "orig_body_length shorter than signature",
            ));
        };
        if payload_len > MAX_PAYLOAD_LENGTH as usize {
            return Err(FrameError::TooLarge(payload_len));
        }
        Ok(())
    }
}

/// Разобранный фрейм. PAYLOAD не копируется, а ссылается на входной буфер.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Frame<'a> {
    /// HAS_SIGNATURE=1. Подпись ещё не проверена.
    Signed {
        header: Header,
        payload: &'a [u8],
        signature: [u8; SIGNATURE_SIZE],
    },
    /// ENCRYPTED=1. PAYLOAD ещё не расшифрован.
    Encrypted { header: Header, payload: &'a [u8] },
    /// FRAGMENTED=1. Кусок другого фрейма.
    Fragment {
        header: Header,
        meta: FragmentMeta,
        chunk: &'a [u8],
    },
    /// Ни подписи, ни app-level шифрования.
    Plain { header: Header, payload: &'a [u8] },
}

impl<'a> Frame<'a> {
    /// Разбирает ровно один фрейм. Лишние байты в конце — `LengthMismatch`.
    pub fn parse(buf: &'a [u8]) -> Result<Self, FrameError> {
        let (header, offset) = Header::parse(buf)?;
        let expected = header.frame_len();
        if buf.len() < expected {
            return Err(FrameError::Truncated {
                need: expected,
                have: buf.len(),
            });
        }
        if buf.len() > expected {
            return Err(FrameError::LengthMismatch {
                expected,
                actual: buf.len(),
            });
        }
        let (payload, tail) = buf[offset..].split_at(header.length as usize);

        if header.flags.contains(Flags::FRAGMENTED) {
            let meta = FragmentMeta::parse(payload)?;
            let chunk = &payload[FRAGMENT_META_SIZE..];
            check_fragment(&header, &meta, chunk)?;
            Ok(Self::Fragment {
                header,
                meta,
                chunk,
            })
        } else if header.flags.contains(Flags::HAS_SIGNATURE) {
            let mut signature = [0; SIGNATURE_SIZE];
            signature.copy_from_slice(tail);
            Ok(Self::Signed {
                header,
                payload,
                signature,
            })
        } else if header.flags.contains(Flags::ENCRYPTED) {
            Ok(Self::Encrypted { header, payload })
        } else {
            Ok(Self::Plain { header, payload })
        }
    }

    pub fn header(&self) -> &Header {
        match self {
            Self::Signed { header, .. }
            | Self::Encrypted { header, .. }
            | Self::Fragment { header, .. }
            | Self::Plain { header, .. } => header,
        }
    }

    /// Собирает фрейм. Ошибка, если результат не принял бы [`Frame::parse`]:
    /// поля публичные, и заголовок может разойтись с данными.
    pub fn serialize(&self) -> Result<Vec<u8>, FrameError> {
        let header = self.header();
        let head = header.serialize();
        Header::parse(&head)?;

        let kind = header
            .flags
            .intersection(Flags::FRAGMENTED | Flags::HAS_SIGNATURE | Flags::ENCRYPTED);
        let (expected_kind, meta, data, signature) = match self {
            Self::Signed {
                payload, signature, ..
            } => (Flags::HAS_SIGNATURE, None, *payload, Some(signature)),
            Self::Encrypted { payload, .. } => (Flags::ENCRYPTED, None, *payload, None),
            Self::Fragment { meta, chunk, .. } => {
                meta.validate()?;
                Flags::parse(meta.orig_flags.bits())?;
                check_fragment(header, meta, chunk)?;
                (Flags::FRAGMENTED, Some(meta.serialize()), *chunk, None)
            }
            Self::Plain { payload, .. } => (Flags::empty(), None, *payload, None),
        };
        if kind != expected_kind {
            return Err(FrameError::VariantMismatch(header.flags.bits()));
        }

        let meta = meta.as_ref().map_or(&[][..], |m| &m[..]);
        let actual = meta.len() + data.len();
        if actual != header.length as usize {
            return Err(FrameError::LengthMismatch {
                expected: header.length as usize,
                actual,
            });
        }

        let mut out = Vec::with_capacity(header.frame_len());
        out.extend_from_slice(&head);
        out.extend_from_slice(meta);
        out.extend_from_slice(data);
        if let Some(signature) = signature {
            out.extend_from_slice(signature);
        }
        Ok(out)
    }
}

/// Согласованность заголовка фрагмента, его меты и данных.
fn check_fragment(header: &Header, meta: &FragmentMeta, chunk: &[u8]) -> Result<(), FrameError> {
    let more = header.flags.contains(Flags::MORE_FRAGMENTS);
    if more != (meta.fragment_index + 1 < meta.fragment_count) {
        return Err(FrameError::InvalidFragmentMeta(
            "MORE_FRAGMENTS contradicts fragment_index",
        ));
    }
    if chunk.len() > meta.orig_body_length as usize {
        return Err(FrameError::InvalidFragmentMeta(
            "chunk longer than orig_body_length",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
