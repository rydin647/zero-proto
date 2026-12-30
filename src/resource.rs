// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 rydin647

//! Манифесты ресурсов (SPEC.md v1.0.14, §5.3, §5.5, §5.9): `RESOURCE_MANIFEST`,
//! `IMMUTABLE_MANIFEST`, tombstone, теги и сверка MIME.
//!
//! [`ResourceManifest`] подписан владельцем и привязан к пути. [`ResourceState`]
//! ведёт цепочку его версий по правилам [`crate::chain`]. [`ImmutableManifest`]
//! не подписан: доверять в нём можно только тому, что подтвердил `merkle_root`.

use thiserror::Error;

use crate::chain::{ChainError, Clock, Update, Version, Watermark};
use crate::crypto::{
    content_hash, ct_eq, merkle_leaf, merkle_root, previous_manifest_hash, CryptoError, Hash,
    IdentityKey, IdentityPublicKey,
};
use crate::frame::SIGNATURE_SIZE;
use crate::wire::{expect_end, take, take_slice, take_u16, take_u32, take_u64, take_u8, Malformed};

pub const MANIFEST_VERSION: u8 = 0x01;
pub const CHUNK_SIZE: u32 = 262_144;
/// 1 TiB: глубже 22 уровней Merkle proof не проверяется (§5.4).
pub const MAX_CONTENT_SIZE: u64 = 1 << 40;
/// Больше чанков — список листьев в `IMMUTABLE_MANIFEST` не помещается (§5.4).
pub const MAX_CHUNKS_INLINE: usize = 256;
pub const MAX_MIME_SIZE: usize = 255;
pub const MAX_EXTENSIONS_SIZE: usize = 16_384;
pub const MAX_TAGS: usize = 16;
pub const MAX_TAG_SIZE: usize = 64;
/// Срок хранения манифеста в кэше, секунды (§5.6).
pub const RESOURCE_MANIFEST_TTL: u64 = 86_400;
/// Срок хранения tombstone, секунды (§5.3).
pub const TOMBSTONE_TTL: u64 = 2_592_000;

/// Поля тела с постоянной длиной; столько же занимает tombstone без расширений.
const FIXED_SIZE: usize = 1 + 32 + 8 + 8 + 32 + 8 + 4 + 4 + 32 + 2 + 32 + 1 + 2;
/// Самый большой допустимый манифест вместе с signature: 16 869 байт. Общий
/// лимит §5.3 в 64 KiB недостижим, потому что ограничено каждое поле.
pub const MAX_RESOURCE_MANIFEST_SIZE: usize =
    FIXED_SIZE + MAX_MIME_SIZE + MAX_EXTENSIONS_SIZE + SIGNATURE_SIZE;

const FLAG_TOMBSTONE: u8 = 0x01;
const EXTENSION_TAGS: u8 = 0x01;
const CUSTOM_MIME: u8 = 0x80;
/// Коды `mime_hint` с 0x01 по порядку (§5.9).
const MIME_TABLE: [&str; 8] = [
    "text/zerotext",
    "image/avif",
    "video/av1",
    "application/octet-stream",
    "text/plain",
    "application/json",
    "audio/opus",
    "application/zip",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ResourceError {
    /// (0x11) Байты не соответствуют формату. Для `DATA_RESPONSE` это 0x05.
    #[error("malformed resource data: {0}")]
    Malformed(&'static str),
    /// (0x02) Подпись манифеста.
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    /// Место манифеста в цепочке версий.
    #[error(transparent)]
    Chain(#[from] ChainError),
    /// (0x11) Подпись верна, но манифест выдан для другого пути.
    #[error("manifest belongs to a different path")]
    WrongPath,
    /// (0x02) MIME ответа не совпал с манифестом.
    #[error("mime type differs from the manifest")]
    MimeMismatch,
    /// (0x12) Корень не тот, что запрошен, или не сходится со списком листьев.
    #[error("merkle root mismatch")]
    MerkleMismatch,
    /// (0x01) Владелец удалил ресурс.
    #[error("resource is deleted")]
    Deleted,
    /// Есть только watermark: сам манифест нужно запросить заново.
    #[error("resource manifest is not loaded")]
    NoManifest,
    #[error("sequence number space is exhausted")]
    SequenceExhausted,
}

impl From<Malformed> for ResourceError {
    fn from(Malformed(reason): Malformed) -> Self {
        Self::Malformed(reason)
    }
}

// ------------------------------------------------------------ содержимое

/// Описание файла, общее для обоих видов манифестов.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Content {
    /// В байтах, от 1 до [`MAX_CONTENT_SIZE`].
    pub size: u64,
    pub merkle_root: Hash,
    pub mime: String,
}

impl Content {
    fn describe(file: &[u8], mime: &str) -> Result<(Self, Vec<Hash>), ResourceError> {
        let leaves: Vec<Hash> = file.chunks(CHUNK_SIZE as usize).map(merkle_leaf).collect();
        let merkle_root = merkle_root(&leaves).ok_or(ResourceError::Malformed("empty content"))?;
        let content = Self {
            size: file.len() as u64,
            merkle_root,
            mime: mime.to_owned(),
        };
        Ok((content, leaves))
    }

    /// `ceil(size / 256 KiB)`.
    pub fn chunk_count(&self) -> u64 {
        self.size.div_ceil(CHUNK_SIZE.into())
    }

    /// Длина чанка: все, кроме последнего, полные. `None`, если его нет.
    pub fn chunk_len(&self, index: u32) -> Option<usize> {
        let rest = self
            .size
            .checked_sub(u64::from(index) * u64::from(CHUNK_SIZE))?;
        Some(rest.min(CHUNK_SIZE.into()) as usize).filter(|&len| len > 0)
    }

    /// Сверяет заголовок ответа с манифестом (§5.9). Сами данные не проверяет:
    /// для этого нужен Merkle proof или список листьев.
    pub fn check_response(&self, response: &DataResponse) -> Result<(), ResourceError> {
        if response.mime != self.mime {
            return Err(ResourceError::MimeMismatch);
        }
        if u64::from(response.chunk_count) != self.chunk_count() {
            return Err(ResourceError::Malformed("chunk_count contradicts manifest"));
        }
        Ok(())
    }
}

/// `content_size || chunk_size || chunk_count`.
fn push_sizes(out: &mut Vec<u8>, size: u64) -> Result<(), Malformed> {
    if size > MAX_CONTENT_SIZE {
        return Err(Malformed("content_size over 1 TiB"));
    }
    // Не больше 2^22, поэтому приведение точное.
    let chunk_count = size.div_ceil(CHUNK_SIZE.into()) as u32;
    out.extend_from_slice(&size.to_be_bytes());
    out.extend_from_slice(&CHUNK_SIZE.to_be_bytes());
    out.extend_from_slice(&chunk_count.to_be_bytes());
    Ok(())
}

fn take_sizes(input: &mut &[u8]) -> Result<u64, Malformed> {
    let size = take_u64(input)?;
    if size > MAX_CONTENT_SIZE {
        return Err(Malformed("content_size over 1 TiB"));
    }
    if take_u32(input)? != CHUNK_SIZE {
        return Err(Malformed("unsupported chunk_size"));
    }
    if u64::from(take_u32(input)?) != size.div_ceil(CHUNK_SIZE.into()) {
        return Err(Malformed("chunk_count contradicts content_size"));
    }
    Ok(size)
}

fn take_text<'a>(input: &mut &'a [u8], len: usize) -> Result<&'a str, Malformed> {
    std::str::from_utf8(take_slice(input, len)?).map_err(|_| Malformed("not UTF-8"))
}

/// `mime_hint [ || mime_len || mime_string ]` (§5.9).
fn push_mime_hint(out: &mut Vec<u8>, mime: &str) -> Result<(), Malformed> {
    if let Some(index) = MIME_TABLE.iter().position(|known| *known == mime) {
        out.push(index as u8 + 1);
        return Ok(());
    }
    if mime.is_empty() {
        return Err(Malformed("empty mime"));
    }
    let len = u8::try_from(mime.len()).map_err(|_| Malformed("mime over 255 bytes"))?;
    out.extend_from_slice(&[CUSTOM_MIME, len]);
    out.extend_from_slice(mime.as_bytes());
    Ok(())
}

fn take_mime_hint(input: &mut &[u8]) -> Result<String, Malformed> {
    let hint = take_u8(input)?;
    if hint >= CUSTOM_MIME {
        let len = take_u8(input)?;
        if len == 0 {
            return Err(Malformed("empty mime"));
        }
        return take_text(input, len.into()).map(str::to_owned);
    }
    usize::from(hint)
        .checked_sub(1)
        .and_then(|index| MIME_TABLE.get(index))
        .map(|known| (*known).to_owned())
        .ok_or(Malformed("reserved mime_hint"))
}

/// PAYLOAD `DATA_RESPONSE` (§5.9). До сверки с манифестом ничему в нём не верьте.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataResponse<'a> {
    pub mime: String,
    pub chunk_index: u32,
    pub chunk_count: u32,
    pub data: &'a [u8],
}

impl<'a> DataResponse<'a> {
    pub fn parse(mut input: &'a [u8]) -> Result<Self, ResourceError> {
        let response = Self {
            mime: take_mime_hint(&mut input)?,
            chunk_index: take_u32(&mut input)?,
            chunk_count: take_u32(&mut input)?,
            data: input,
        };
        if response.chunk_index >= response.chunk_count {
            return Err(ResourceError::Malformed("chunk_index out of range"));
        }
        Ok(response)
    }

    pub fn serialize(&self) -> Result<Vec<u8>, ResourceError> {
        if self.chunk_index >= self.chunk_count {
            return Err(ResourceError::Malformed("chunk_index out of range"));
        }
        let mut out = Vec::new();
        push_mime_hint(&mut out, &self.mime)?;
        out.extend_from_slice(&self.chunk_index.to_be_bytes());
        out.extend_from_slice(&self.chunk_count.to_be_bytes());
        out.extend_from_slice(self.data);
        Ok(out)
    }
}

// ---------------------------------------------------- IMMUTABLE_MANIFEST

/// `IMMUTABLE_MANIFEST` (§5.5). Не подписан, и `mime` в нём ничем не подтверждён.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImmutableManifest {
    pub content: Content,
    /// Хэши чанков. Дерево из них сходится с `merkle_root`, но пир мог
    /// прислать узлы вместо листьев. Поэтому `content.size` подтверждён, только
    /// когда с листьями совпали все чанки (§5.5).
    pub leaves: Option<Vec<Hash>>,
}

impl ImmutableManifest {
    /// Описывает файл. Список листьев есть, если чанков не больше 256.
    pub fn new(file: &[u8], mime: &str) -> Result<Self, ResourceError> {
        let (content, leaves) = Content::describe(file, mime)?;
        Ok(Self {
            content,
            leaves: Some(leaves).filter(|l| l.len() <= MAX_CHUNKS_INLINE),
        })
    }

    /// `expected_root` — адрес, по которому запрошен ресурс.
    pub fn parse(payload: &[u8], expected_root: &Hash) -> Result<Self, ResourceError> {
        let input = &mut &payload[..];
        if take_u8(input)? != MANIFEST_VERSION {
            return Err(ResourceError::Malformed("unknown version"));
        }
        let root: Hash = take(input)?;
        if !ct_eq(&root, expected_root) {
            return Err(ResourceError::MerkleMismatch);
        }
        let content = Content {
            size: take_sizes(input)?,
            merkle_root: root,
            mime: take_mime_hint(input)?,
        };
        if content.size == 0 {
            return Err(ResourceError::Malformed("empty content"));
        }
        let leaves = match take_u8(input)? {
            0 => None,
            1 => {
                let count = usize::from(take_u16(input)?);
                if count > MAX_CHUNKS_INLINE || count as u64 != content.chunk_count() {
                    return Err(ResourceError::Malformed("wrong number of leaves"));
                }
                let mut leaves = Vec::with_capacity(count);
                for _ in 0..count {
                    leaves.push(take(input)?);
                }
                if !merkle_root(&leaves).is_some_and(|r| ct_eq(&r, &root)) {
                    return Err(ResourceError::MerkleMismatch);
                }
                Some(leaves)
            }
            _ => return Err(ResourceError::Malformed("list_present is not 0 or 1")),
        };
        expect_end(input)?;
        Ok(Self { content, leaves })
    }

    /// Ошибка, если результат не принял бы [`parse`](Self::parse).
    pub fn serialize(&self) -> Result<Vec<u8>, ResourceError> {
        let mut out = vec![MANIFEST_VERSION];
        out.extend_from_slice(&self.content.merkle_root);
        push_sizes(&mut out, self.content.size)?;
        push_mime_hint(&mut out, &self.content.mime)?;
        match &self.leaves {
            None => out.push(0),
            Some(leaves) => {
                out.push(1);
                // Лишние листья отсеет проверка ниже.
                out.extend_from_slice(&(leaves.len() as u16).to_be_bytes());
                out.extend(leaves.iter().flatten());
            }
        }
        Self::parse(&out, &self.content.merkle_root)?;
        Ok(out)
    }
}

// ----------------------------------------------------- RESOURCE_MANIFEST

/// Опубликованное содержимое mutable-ресурса.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Published {
    /// Контрольная сумма всего файла (§5.3).
    pub content_hash: Hash,
    pub content: Content,
}

impl Published {
    pub fn new(file: &[u8], mime: &str) -> Result<Self, ResourceError> {
        Ok(Self {
            content_hash: content_hash(file),
            content: Content::describe(file, mime)?.0,
        })
    }
}

/// Запись TLV из поля `extensions` (§5.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Extension {
    pub kind: u8,
    pub value: Vec<u8>,
}

/// Содержимое `RESOURCE_MANIFEST` без подписи.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceManifest {
    pub path_hash: Hash,
    pub sequence: u64,
    pub issued_at: u64,
    /// `None` — tombstone: ресурс удалён.
    pub published: Option<Published>,
    pub previous_manifest_hash: Hash,
    /// Все записи, в том числе неизвестные: без них изменился бы хэш цепочки.
    pub extensions: Vec<Extension>,
}

impl ResourceManifest {
    /// Первая версия ресурса.
    pub fn first(path_hash: Hash, issued_at: u64, published: Published) -> Self {
        Self {
            path_hash,
            sequence: 1,
            issued_at,
            published: Some(published),
            previous_manifest_hash: [0; 32],
            extensions: Vec::new(),
        }
    }

    /// Следующая версия с новым содержимым и прежними расширениями.
    pub fn next(&self, issued_at: u64, published: Published) -> Result<Self, ResourceError> {
        Ok(Self {
            published: Some(published),
            extensions: self.extensions.clone(),
            ..self.tombstone(issued_at)?
        })
    }

    /// Следующая версия, удаляющая ресурс. Расширения в неё не переходят.
    pub fn tombstone(&self, issued_at: u64) -> Result<Self, ResourceError> {
        Ok(Self {
            path_hash: self.path_hash,
            sequence: self
                .sequence
                .checked_add(1)
                .ok_or(ResourceError::SequenceExhausted)?,
            issued_at,
            published: None,
            previous_manifest_hash: previous_manifest_hash(&self.body()?),
            extensions: Vec::new(),
        })
    }

    /// Сколько секунд хранить манифест в кэше. Watermark хранится бессрочно.
    pub fn cache_ttl(&self) -> u64 {
        match self.published {
            Some(_) => RESOURCE_MANIFEST_TTL,
            None => TOMBSTONE_TTL,
        }
    }

    /// Категории ресурса. У разобранного манифеста они уже проверены.
    pub fn tags(&self) -> Vec<&str> {
        self.extensions
            .iter()
            .find(|e| e.kind == EXTENSION_TAGS)
            .and_then(|e| parse_tags(&e.value).ok())
            .unwrap_or_default()
    }

    /// Заменяет категории. Пустой список убирает их совсем.
    pub fn set_tags(&mut self, tags: &[&str]) -> Result<(), ResourceError> {
        let mut value = vec![tags.len().min(255) as u8];
        for tag in tags {
            value.push(tag.len().min(255) as u8);
            value.extend_from_slice(tag.as_bytes());
        }
        if !tags.is_empty() {
            // Превышенные лимиты находит разбор: счётчики выше обрезаны до 255.
            parse_tags(&value)?;
        }
        self.extensions.retain(|e| e.kind != EXTENSION_TAGS);
        if !tags.is_empty() {
            let kind = EXTENSION_TAGS;
            self.extensions.insert(0, Extension { kind, value });
        }
        Ok(())
    }

    /// Собирает `body || signature`. Ошибка, если манифест нарушает §5.3.
    pub fn sign(&self, key: &IdentityKey) -> Result<Vec<u8>, ResourceError> {
        let mut wire = self.body()?;
        wire.extend_from_slice(&key.sign_resource_manifest(&wire));
        Ok(wire)
    }

    /// Проверяет подпись, разбирает `body || signature` и сверяет путь.
    ///
    /// Время и цепочку не проверяет, для этого нужен [`ResourceState`].
    pub fn open(
        wire: &[u8],
        identity: &IdentityPublicKey,
        expected_path_hash: &Hash,
    ) -> Result<Self, ResourceError> {
        // Размер до подписи: чужие байты не должны заставить хэшировать лишнее.
        if wire.len() > MAX_RESOURCE_MANIFEST_SIZE {
            return Err(ResourceError::Malformed("too long"));
        }
        let Some((body, signature)) = wire.split_last_chunk::<SIGNATURE_SIZE>() else {
            return Err(ResourceError::Malformed("truncated"));
        };
        identity.verify_resource_manifest(body, signature)?;
        let manifest = Self::parse_body(body)?;
        if !ct_eq(&manifest.path_hash, expected_path_hash) {
            return Err(ResourceError::WrongPath);
        }
        Ok(manifest)
    }

    fn parse_body(body: &[u8]) -> Result<Self, Malformed> {
        let input = &mut &body[..];
        if take_u8(input)? != MANIFEST_VERSION {
            return Err(Malformed("unknown version"));
        }
        let path_hash = take(input)?;
        let sequence = take_u64(input)?;
        let issued_at = take_u64(input)?;
        let content_hash: Hash = take(input)?;
        let size = take_sizes(input)?;
        let merkle_root: Hash = take(input)?;
        let mime_len = usize::from(take_u16(input)?);
        if mime_len > MAX_MIME_SIZE {
            return Err(Malformed("mime over 255 bytes"));
        }
        let mime = take_text(input, mime_len)?;
        let previous_manifest_hash = take(input)?;

        let published = match take_u8(input)? {
            0 if size == 0 => return Err(Malformed("empty content")),
            0 if mime.is_empty() => return Err(Malformed("empty mime")),
            0 => Some(Published {
                content_hash,
                content: Content {
                    size,
                    merkle_root,
                    mime: mime.to_owned(),
                },
            }),
            FLAG_TOMBSTONE => {
                let zero = [0; 32];
                if size != 0 || content_hash != zero || merkle_root != zero || !mime.is_empty() {
                    return Err(Malformed("tombstone with content"));
                }
                None
            }
            _ => return Err(Malformed("reserved flags set")),
        };

        let extensions_len = usize::from(take_u16(input)?);
        if extensions_len > MAX_EXTENSIONS_SIZE {
            return Err(Malformed("extensions over 16 KiB"));
        }
        let extensions = parse_extensions(take_slice(input, extensions_len)?)?;
        expect_end(input)?;
        Ok(Self {
            path_hash,
            sequence,
            issued_at,
            published,
            previous_manifest_hash,
            extensions,
        })
    }

    /// Версия из провода без проверки подписи и остальных полей: годится
    /// только для сравнения «новое ли это» у push-подписки (§7.2.10), где
    /// сам манифест позже проверит получатель как обычно.
    pub fn sequence_of(wire: &[u8]) -> Option<u64> {
        let body = wire.get(..wire.len().checked_sub(SIGNATURE_SIZE)?)?;
        Self::parse_body(body)
            .ok()
            .map(|manifest| manifest.sequence)
    }

    fn body(&self) -> Result<Vec<u8>, ResourceError> {
        let zero = [0; 32];
        let (content_hash, size, merkle_root, mime) = match &self.published {
            Some(p) => {
                let c = &p.content;
                (&p.content_hash, c.size, &c.merkle_root, c.mime.as_str())
            }
            None => (&zero, 0, &zero, ""),
        };
        let mut out = vec![MANIFEST_VERSION];
        out.extend_from_slice(&self.path_hash);
        out.extend_from_slice(&self.sequence.to_be_bytes());
        out.extend_from_slice(&self.issued_at.to_be_bytes());
        out.extend_from_slice(content_hash);
        push_sizes(&mut out, size)?;
        out.extend_from_slice(merkle_root);
        push_u16_len(&mut out, mime.len())?;
        out.extend_from_slice(mime.as_bytes());
        out.extend_from_slice(&self.previous_manifest_hash);
        out.push(if self.published.is_some() {
            0
        } else {
            FLAG_TOMBSTONE
        });
        push_u16_len(
            &mut out,
            self.extensions.iter().map(|e| 3 + e.value.len()).sum(),
        )?;
        for extension in &self.extensions {
            out.push(extension.kind);
            push_u16_len(&mut out, extension.value.len())?;
            out.extend_from_slice(&extension.value);
        }
        // Остальные правила §5.3 описаны один раз, в разборе.
        Self::parse_body(&out)?;
        Ok(out)
    }
}

fn push_u16_len(out: &mut Vec<u8>, len: usize) -> Result<(), Malformed> {
    let len = u16::try_from(len).map_err(|_| Malformed("field over 65535 bytes"))?;
    out.extend_from_slice(&len.to_be_bytes());
    Ok(())
}

fn parse_extensions(mut input: &[u8]) -> Result<Vec<Extension>, Malformed> {
    let mut out: Vec<Extension> = Vec::new();
    while !input.is_empty() {
        let kind = take_u8(&mut input)?;
        let len = take_u16(&mut input)?;
        let value = take_slice(&mut input, len.into())?;
        if kind == EXTENSION_TAGS {
            parse_tags(value)?;
            if out.iter().any(|e| e.kind == EXTENSION_TAGS) {
                return Err(Malformed("repeated TAGS"));
            }
        }
        out.push(Extension {
            kind,
            value: value.to_vec(),
        });
    }
    Ok(out)
}

fn parse_tags(mut input: &[u8]) -> Result<Vec<&str>, Malformed> {
    let count = usize::from(take_u8(&mut input)?);
    if !(1..=MAX_TAGS).contains(&count) {
        return Err(Malformed("number of tags is not 1..=16"));
    }
    let mut tags = Vec::with_capacity(count);
    for _ in 0..count {
        let len = usize::from(take_u8(&mut input)?);
        if !(1..=MAX_TAG_SIZE).contains(&len) {
            return Err(Malformed("tag length is not 1..=64"));
        }
        tags.push(take_text(&mut input, len)?);
    }
    expect_end(input)?;
    Ok(tags)
}

// -------------------------------------------------------------- состояние

/// Что узел знает об одном ресурсе `(identity, path)`.
///
/// Манифест живёт в кэше [`ResourceManifest::cache_ttl`], а [`Watermark`] —
/// постоянно. Поэтому удалённый ресурс не вернётся со старым манифестом и после
/// того, как tombstone вытеснен из кэша.
///
/// Компрометацию самого identity этот тип не видит: её проверяет вызывающий по
/// [`IdentityState`](crate::identity::IdentityState).
#[derive(Debug, Clone)]
pub struct ResourceState {
    identity: IdentityPublicKey,
    path_hash: Hash,
    watermark: Watermark,
    manifest: Option<ResourceManifest>,
}

impl ResourceState {
    /// Первое знакомство с ресурсом. Если watermark для него уже есть, нужен
    /// [`from_watermark`](Self::from_watermark).
    pub fn new(
        identity: IdentityPublicKey,
        path_hash: Hash,
        wire: &[u8],
        clock: Clock,
    ) -> Result<Self, ResourceError> {
        let (manifest, version) = open_version(wire, &identity, &path_hash)?;
        Ok(Self {
            identity,
            path_hash,
            watermark: Watermark::new(&version, clock)?,
            manifest: Some(manifest),
        })
    }

    /// Состояние после перезапуска или истечения TTL.
    pub fn from_watermark(
        identity: IdentityPublicKey,
        path_hash: Hash,
        watermark: Watermark,
    ) -> Self {
        Self {
            identity,
            path_hash,
            watermark,
            manifest: None,
        }
    }

    /// Состояние, сохранённое вместе с манифестом. `wire` — последний принятый.
    pub fn restore(
        identity: IdentityPublicKey,
        path_hash: Hash,
        watermark: Watermark,
        wire: &[u8],
    ) -> Result<Self, ResourceError> {
        let (manifest, version) = open_version(wire, &identity, &path_hash)?;
        let known = (watermark.max_sequence, watermark.max_body_hash);
        if (version.sequence, version.body_hash) != known {
            return Err(ResourceError::Malformed("not the latest manifest"));
        }
        Ok(Self {
            identity,
            path_hash,
            watermark,
            manifest: Some(manifest),
        })
    }

    /// Проверяет манифест по §5.3. Более новый заменяет известный, а
    /// пропущенный старый только подтверждает цепочку.
    ///
    /// При ошибке остаётся прежний манифест. После вызова сохраните
    /// [`watermark`](Self::watermark), даже если вернулась ошибка.
    pub fn update(&mut self, wire: &[u8], clock: Clock) -> Result<Update, ResourceError> {
        // Чужой путь отсеивается здесь, до watermark: иначе манифест другой
        // страницы с тем же sequence выглядел бы как форк.
        let (manifest, version) = open_version(wire, &self.identity, &self.path_hash)?;
        let update = self.watermark.update(&version, clock)?;
        match update {
            Update::GapNarrowed | Update::GapClosed => {}
            Update::Accepted | Update::AcceptedOverGap | Update::Unchanged => {
                self.manifest = Some(manifest);
            }
        }
        Ok(update)
    }

    pub fn watermark(&self) -> &Watermark {
        &self.watermark
    }

    /// Последний принятый манифест без проверки, можно ли ему сейчас верить.
    pub fn manifest(&self) -> Option<&ResourceManifest> {
        self.manifest.as_ref()
    }

    /// Текущее содержимое. [`ResourceError::Deleted`], если ресурс удалён.
    ///
    /// `issued_at` сверяется при каждом вызове, поэтому после восстановления
    /// часов пропущенная проверка выполнится сама (§8.8).
    pub fn current(&self, clock: Clock) -> Result<&Published, ResourceError> {
        if self.watermark.compromised {
            return Err(ChainError::ForkDetected.into());
        }
        let manifest = self.manifest.as_ref().ok_or(ResourceError::NoManifest)?;
        clock.check_issued_at(manifest.issued_at)?;
        manifest.published.as_ref().ok_or(ResourceError::Deleted)
    }
}

fn open_version(
    wire: &[u8],
    identity: &IdentityPublicKey,
    path_hash: &Hash,
) -> Result<(ResourceManifest, Version), ResourceError> {
    let manifest = ResourceManifest::open(wire, identity, path_hash)?;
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
