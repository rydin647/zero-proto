// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 rydin647

//! Криптография zero:// v1.0 (SPEC.md v1.0.14): подписи Ed25519, X25519 + HKDF,
//! XChaCha20-Poly1305 и BLAKE3 с доменными префиксами.
//!
//! Модуль ничего не знает о манифестах: принадлежность device-ключа identity,
//! revoked, SEQ и dedup по `message_id` проверяет вызывающий код.
//!
//! Секреты обнуляются при освобождении. Копии, которые компилятор мог оставить
//! в регистрах и на стеке при перемещении значений, zeroize не покрывает.

use chacha20poly1305::{AeadInOut, KeyInit, Tag, XChaCha20Poly1305, XNonce};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hkdf::Hkdf;
use sha2::Sha256;
use subtle::ConstantTimeEq;
use thiserror::Error;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use crate::frame::{Flags, Header, HEADER_SIZE, MAX_PAYLOAD_LENGTH, SIGNATURE_SIZE};

pub const NONCE_SIZE: usize = 24;
pub const TAG_SIZE: usize = 16;
pub const ENVELOPE_SIZE: usize = 144;
/// 180 дней (§3.4).
pub const MAX_DEVICE_CERT_LIFETIME: u64 = 15_552_000;

/// Глубина дерева для 2^22 чанков: 1 TiB при чанке 256 KiB (§5.4).
pub const MAX_PROOF_SIBLINGS: usize = 22;

pub type Hash = [u8; 32];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum CryptoError {
    /// (0x02) Подпись неверна либо публичный ключ имеет малый порядок.
    #[error("bad Ed25519 signature")]
    BadSignature,
    /// (0x02) Неверный ключ, изменённые данные или изменённый AAD.
    #[error("AEAD authentication failed")]
    BadTag,
    #[error("invalid Ed25519 public key")]
    InvalidIdentityKey,
    /// X25519 дал нулевой общий секрет: ключ собеседника малого порядка.
    #[error("X25519 key of small order")]
    WeakDeviceKey,
    /// `to_device` или `from_device` в envelope — не наш ключ.
    #[error("envelope is for a different device key")]
    WrongDevice,
    /// Срок сертификата нулевой, отрицательный или больше 180 дней.
    #[error("invalid device certificate lifetime")]
    InvalidCertLifetime,
    /// LENGTH или FLAGS заголовка не соответствуют операции.
    #[error("header does not match the operation")]
    HeaderMismatch,
    #[error("payload too short or too long")]
    InvalidLength,
    #[error("system random number generator failed")]
    Rng,
}

/// Доменные префиксы, полный список v1.0 (§0.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Domain {
    Aead,
    Chunk,
    Content,
    Device,
    Dht,
    Frag,
    Frame,
    Idman,
    Leaf,
    Mailbox,
    Manifest,
    Node,
    Noise,
    Path,
    Peer,
    Prev,
    Provider,
    Relay,
    Sender,
}

impl Domain {
    pub const ALL: [Self; 19] = [
        Self::Aead,
        Self::Chunk,
        Self::Content,
        Self::Device,
        Self::Dht,
        Self::Frag,
        Self::Frame,
        Self::Idman,
        Self::Leaf,
        Self::Mailbox,
        Self::Manifest,
        Self::Node,
        Self::Noise,
        Self::Path,
        Self::Peer,
        Self::Prev,
        Self::Provider,
        Self::Relay,
        Self::Sender,
    ];

    /// Байты префикса вместе с завершающим `\0`.
    pub const fn prefix(self) -> &'static [u8] {
        match self {
            Self::Aead => b"zero-v1-aead\0",
            Self::Chunk => b"zero-v1-chunk\0",
            Self::Content => b"zero-v1-content\0",
            Self::Device => b"zero-v1-device\0",
            Self::Dht => b"zero-v1-dht\0",
            Self::Frag => b"zero-v1-frag\0",
            Self::Frame => b"zero-v1-frame\0",
            Self::Idman => b"zero-v1-idman\0",
            Self::Leaf => b"zero-v1-leaf\0",
            Self::Mailbox => b"zero-v1-mailbox\0",
            Self::Manifest => b"zero-v1-manifest\0",
            Self::Node => b"zero-v1-node\0",
            Self::Noise => b"zero-v1-noise\0",
            Self::Path => b"zero-v1-path\0",
            Self::Peer => b"zero-v1-peer\0",
            Self::Prev => b"zero-v1-prev\0",
            Self::Provider => b"zero-v1-provider\0",
            Self::Relay => b"zero-v1-relay\0",
            Self::Sender => b"zero-v1-sender\0",
        }
    }
}

// ---------------------------------------------------------------- BLAKE3

/// Сравнение за постоянное время. Длины секретом не считаются.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.ct_eq(b).into()
}

fn hash(domain: Domain, parts: &[&[u8]]) -> Hash {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain.prefix());
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

fn truncate<const N: usize>(hash: Hash) -> [u8; N] {
    let mut out = [0; N];
    out.copy_from_slice(&hash[..N]);
    out
}

/// Контрольная сумма всего файла (§5.3). Адрес ресурса — `merkle_root`, не она.
pub fn content_hash(raw_file: &[u8]) -> Hash {
    hash(Domain::Content, &[raw_file])
}

/// [`content_hash`] файла, который читается по частям.
#[derive(Clone)]
pub struct ContentHasher(blake3::Hasher);

impl ContentHasher {
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        let mut hasher = blake3::Hasher::new();
        hasher.update(Domain::Content.prefix());
        Self(hasher)
    }

    pub fn update(&mut self, part: &[u8]) {
        self.0.update(part);
    }

    pub fn finish(&self) -> Hash {
        self.0.finalize().into()
    }
}

/// Ссылка на предыдущий манифест (§3.4, §5.3). `body` — тело без signature.
pub fn previous_manifest_hash(body: &[u8]) -> Hash {
    hash(Domain::Prev, &[body])
}

/// Ключ dedup-кэша relay (§6.9). У фрагмента `payload` включает `fragment_meta`.
pub fn frame_hash(header: &Header, payload: &[u8]) -> Hash {
    hash(
        Domain::Frame,
        &[&header.canonicalize_for_signature(), payload],
    )
}

/// Обнаруживает случайную порчу фрагмента. Подлинность не доказывает (§6.8).
pub fn fragment_hash(index: u16, chunk: &[u8]) -> [u8; 16] {
    truncate(hash(Domain::Frag, &[&index.to_be_bytes(), chunk]))
}

pub fn sender_hint(sender_device: &[u8; 32]) -> [u8; 8] {
    truncate(hash(Domain::Sender, &[sender_device]))
}

/// `path` должен быть уже нормализован по §3.2. Пустой путь равен `"/"`.
pub fn path_hash(path: &str) -> Hash {
    let path = if path.is_empty() { "/" } else { path };
    hash(Domain::Path, &[path.as_bytes()])
}

pub fn identity_manifest_key(identity: &[u8; 32]) -> Hash {
    hash(Domain::Idman, &[identity])
}

pub fn resource_manifest_key(identity: &[u8; 32], path_hash: &Hash) -> Hash {
    hash(Domain::Manifest, &[identity, path_hash])
}

pub fn peer_key(identity: &[u8; 32]) -> Hash {
    hash(Domain::Peer, &[identity])
}

pub fn relay_key(identity: &[u8; 32]) -> Hash {
    hash(Domain::Relay, &[identity])
}

pub fn provider_key(merkle_root: &Hash) -> Hash {
    hash(Domain::Provider, &[merkle_root])
}

pub fn chunk_key(merkle_root: &Hash, index: u32) -> Hash {
    hash(Domain::Chunk, &[merkle_root, &index.to_be_bytes()])
}

pub fn merkle_leaf(chunk: &[u8]) -> Hash {
    hash(Domain::Leaf, &[chunk])
}

pub fn merkle_node(left: &Hash, right: &Hash) -> Hash {
    hash(Domain::Node, &[left, right])
}

/// Корень по §5.4. `None`, если листьев нет.
pub fn merkle_root(leaves: &[Hash]) -> Option<Hash> {
    let mut level = leaves.to_vec();
    while level.len() > 1 {
        level = merkle_parents(&level);
    }
    level.first().copied()
}

/// Следующий уровень дерева: узел без пары переходит в него без изменений.
pub fn merkle_parents(level: &[Hash]) -> Vec<Hash> {
    level
        .chunks(2)
        .map(|pair| match pair {
            [left, right] => merkle_node(left, right),
            _ => pair[0],
        })
        .collect()
}

/// Проверяет Merkle proof чанка `index` (§5.4). `siblings` — от листа к корню.
///
/// Положение чанка доказано, только если верен сам `chunk_count`: берите его из
/// подписанного манифеста.
pub fn verify_merkle_proof(
    leaf: &Hash,
    index: u32,
    chunk_count: u32,
    siblings: &[Hash],
    root: &Hash,
) -> bool {
    if index >= chunk_count || siblings.len() > MAX_PROOF_SIBLINGS {
        return false;
    }
    let (mut node, mut i, mut n) = (*leaf, index, chunk_count);
    let mut siblings = siblings.iter();
    while n > 1 {
        let is_right = i % 2 == 1;
        if is_right || i + 1 < n {
            let Some(sibling) = siblings.next() else {
                return false;
            };
            node = if is_right {
                merkle_node(sibling, &node)
            } else {
                merkle_node(&node, sibling)
            };
        }
        i /= 2;
        n = n.div_ceil(2);
    }
    siblings.next().is_none() && ct_eq(&node, root)
}

// --------------------------------------------------------------- Ed25519

fn signing_input(domain: Domain, parts: &[&[u8]]) -> Vec<u8> {
    [&[domain.prefix()], parts].concat().concat()
}

/// Подписывать можно только то, что `Frame::parse` вернёт как `Signed`.
fn check_signed_header(header: &Header, payload: &[u8]) -> Result<(), CryptoError> {
    let flags = Flags::parse(header.flags.bits()).map_err(|_| CryptoError::HeaderMismatch)?;
    if !flags.contains(Flags::HAS_SIGNATURE) || header.length as usize != payload.len() {
        return Err(CryptoError::HeaderMismatch);
    }
    Ok(())
}

pub(crate) fn random<const N: usize>() -> Result<Zeroizing<[u8; N]>, CryptoError> {
    let mut out = Zeroizing::new([0; N]);
    getrandom::fill(out.as_mut_slice()).map_err(|_| CryptoError::Rng)?;
    Ok(out)
}

/// Приватный ключ identity (Ed25519). Обнуляется при освобождении.
pub struct IdentityKey(SigningKey);

impl IdentityKey {
    pub fn generate() -> Result<Self, CryptoError> {
        Ok(Self::from_seed(&*random()?))
    }

    /// Копию seed у себя обнуляет вызывающий.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self(SigningKey::from_bytes(seed))
    }

    pub fn public(&self) -> IdentityPublicKey {
        IdentityPublicKey(self.0.verifying_key())
    }

    /// SIGNATURE фрейма (§4.4). TTL и MESH_TRANSIT на неё не влияют.
    pub fn sign_frame(
        &self,
        header: &Header,
        payload: &[u8],
    ) -> Result<[u8; SIGNATURE_SIZE], CryptoError> {
        check_signed_header(header, payload)?;
        Ok(self.sign(
            Domain::Frame,
            &[&header.canonicalize_for_signature(), payload],
        ))
    }

    /// Выпускает device cert (§3.5) на срок не больше 180 дней.
    pub fn issue_device_cert(
        &self,
        device_x25519: [u8; 32],
        not_before: u64,
        not_after: u64,
    ) -> Result<DeviceCert, CryptoError> {
        let mut cert = DeviceCert {
            device_x25519,
            not_before,
            not_after,
            signature: [0; SIGNATURE_SIZE],
        };
        cert.check_lifetime()?;
        cert.signature = self.sign(
            Domain::Device,
            &[
                &device_x25519,
                &not_before.to_be_bytes(),
                &not_after.to_be_bytes(),
            ],
        );
        Ok(cert)
    }

    /// `body` — тело `IDENTITY_MANIFEST` без поля signature.
    pub fn sign_identity_manifest(&self, body: &[u8]) -> [u8; SIGNATURE_SIZE] {
        self.sign(Domain::Idman, &[body])
    }

    /// `body` — тело `RESOURCE_MANIFEST` без поля signature.
    pub fn sign_resource_manifest(&self, body: &[u8]) -> [u8; SIGNATURE_SIZE] {
        self.sign(Domain::Manifest, &[body])
    }

    /// `record_signature` для `DHT_PUT` (§7.2.3).
    pub fn sign_dht_record(
        &self,
        key: &Hash,
        record_type: u8,
        ttl_seconds: u32,
        data: &[u8],
    ) -> [u8; SIGNATURE_SIZE] {
        self.sign(
            Domain::Dht,
            &[key, &[record_type], &ttl_seconds.to_be_bytes(), data],
        )
    }

    fn sign(&self, domain: Domain, parts: &[&[u8]]) -> [u8; SIGNATURE_SIZE] {
        self.0.sign(&signing_input(domain, parts)).to_bytes()
    }
}

/// Публичный ключ identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdentityPublicKey(VerifyingKey);

impl IdentityPublicKey {
    /// Отклоняет байты, которые не являются точкой, и ключи малого порядка.
    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self, CryptoError> {
        match VerifyingKey::from_bytes(bytes) {
            Ok(key) if !key.is_weak() => Ok(Self(key)),
            _ => Err(CryptoError::InvalidIdentityKey),
        }
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        self.0.as_bytes()
    }

    pub fn verify_frame(
        &self,
        header: &Header,
        payload: &[u8],
        signature: &[u8; SIGNATURE_SIZE],
    ) -> Result<(), CryptoError> {
        check_signed_header(header, payload)?;
        self.verify(
            Domain::Frame,
            &[&header.canonicalize_for_signature(), payload],
            signature,
        )
    }

    pub fn verify_identity_manifest(
        &self,
        body: &[u8],
        signature: &[u8; SIGNATURE_SIZE],
    ) -> Result<(), CryptoError> {
        self.verify(Domain::Idman, &[body], signature)
    }

    pub fn verify_resource_manifest(
        &self,
        body: &[u8],
        signature: &[u8; SIGNATURE_SIZE],
    ) -> Result<(), CryptoError> {
        self.verify(Domain::Manifest, &[body], signature)
    }

    pub fn verify_dht_record(
        &self,
        key: &Hash,
        record_type: u8,
        ttl_seconds: u32,
        data: &[u8],
        signature: &[u8; SIGNATURE_SIZE],
    ) -> Result<(), CryptoError> {
        self.verify(
            Domain::Dht,
            &[key, &[record_type], &ttl_seconds.to_be_bytes(), data],
            signature,
        )
    }

    fn verify(
        &self,
        domain: Domain,
        parts: &[&[u8]],
        signature: &[u8; SIGNATURE_SIZE],
    ) -> Result<(), CryptoError> {
        self.0
            .verify_strict(
                &signing_input(domain, parts),
                &Signature::from_bytes(signature),
            )
            .map_err(|_| CryptoError::BadSignature)
    }
}

/// Сертификат устройства (§3.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceCert {
    pub device_x25519: [u8; 32],
    pub not_before: u64,
    pub not_after: u64,
    pub signature: [u8; SIGNATURE_SIZE],
}

impl DeviceCert {
    /// Проверяет подпись и длительность срока. Не проверяет текущее время и
    /// revoked: время — в [`DeviceCert::is_active`], где действует мягкий режим §8.8.
    pub fn verify(&self, identity: &IdentityPublicKey) -> Result<(), CryptoError> {
        self.check_lifetime()?;
        identity.verify(
            Domain::Device,
            &[
                &self.device_x25519,
                &self.not_before.to_be_bytes(),
                &self.not_after.to_be_bytes(),
            ],
            &self.signature,
        )
    }

    /// `now ∈ [not_before, not_after]`, обе границы включены (§3.5).
    pub fn is_active(&self, now: u64) -> bool {
        (self.not_before..=self.not_after).contains(&now)
    }

    fn check_lifetime(&self) -> Result<(), CryptoError> {
        match self.not_after.checked_sub(self.not_before) {
            Some(1..=MAX_DEVICE_CERT_LIFETIME) => Ok(()),
            _ => Err(CryptoError::InvalidCertLifetime),
        }
    }
}

// ------------------------------------- X25519 + HKDF + XChaCha20-Poly1305

/// Открытые поля приватного сообщения (§7.2.6). Входят в AAD.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Envelope {
    pub message_id: [u8; 16],
    pub to_identity: [u8; 32],
    pub to_device: [u8; 32],
    pub from_identity: [u8; 32],
    pub from_device: [u8; 32],
}

impl Envelope {
    /// Читает envelope из начала PAYLOAD `MSG_PRIVATE`.
    pub fn parse(payload: &[u8]) -> Result<Self, CryptoError> {
        let Some((b, _)) = payload.split_first_chunk::<ENVELOPE_SIZE>() else {
            return Err(CryptoError::InvalidLength);
        };
        let field = |at: usize| {
            let mut out = [0; 32];
            out.copy_from_slice(&b[at..at + 32]);
            out
        };
        let mut message_id = [0; 16];
        message_id.copy_from_slice(&b[..16]);
        Ok(Self {
            message_id,
            to_identity: field(16),
            to_device: field(48),
            from_identity: field(80),
            from_device: field(112),
        })
    }

    pub fn serialize(&self) -> [u8; ENVELOPE_SIZE] {
        let mut out = [0; ENVELOPE_SIZE];
        out[..16].copy_from_slice(&self.message_id);
        out[16..48].copy_from_slice(&self.to_identity);
        out[48..80].copy_from_slice(&self.to_device);
        out[80..112].copy_from_slice(&self.from_identity);
        out[112..].copy_from_slice(&self.from_device);
        out
    }

    fn mailbox_aad(&self) -> Vec<u8> {
        [Domain::Mailbox.prefix(), &self.serialize()].concat()
    }
}

/// Приватный ключ устройства (X25519). Обнуляется при освобождении.
pub struct DeviceKey(StaticSecret);

impl DeviceKey {
    pub fn generate() -> Result<Self, CryptoError> {
        Ok(Self::from_bytes(&*random()?))
    }

    /// Копию ключа у себя обнуляет вызывающий.
    pub fn from_bytes(bytes: &[u8; 32]) -> Self {
        Self(StaticSecret::from(*bytes))
    }

    pub fn public(&self) -> [u8; 32] {
        PublicKey::from(&self.0).to_bytes()
    }

    /// Для Noise: тот же ключ служит статическим ключом рукопожатия (§3.6).
    pub(crate) fn secret(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.0.to_bytes())
    }

    /// Шифрует `MSG_PRIVATE`. Возвращает заголовок с заполненным LENGTH и
    /// PAYLOAD (`envelope || nonce24 || ciphertext || tag`). Nonce случайный.
    pub fn seal_message(
        &self,
        header: Header,
        envelope: &Envelope,
        plaintext: &[u8],
    ) -> Result<(Header, Vec<u8>), CryptoError> {
        self.seal_message_with_nonce(header, envelope, plaintext, &*random()?)
    }

    /// Расшифровывает PAYLOAD `MSG_PRIVATE`. Проверяет, что сообщение
    /// адресовано этому устройству. До вызова проверьте `from_device` по
    /// манифесту `from_identity`, а `to_identity` сверьте со своим.
    pub fn open_message(
        &self,
        header: &Header,
        payload: &[u8],
    ) -> Result<(Envelope, Zeroizing<Vec<u8>>), CryptoError> {
        check_encrypted_header(header)?;
        if header.length as usize != payload.len() {
            return Err(CryptoError::HeaderMismatch);
        }
        let envelope = Envelope::parse(payload)?;
        let Some((nonce, sealed)) = payload[ENVELOPE_SIZE..].split_first_chunk::<NONCE_SIZE>()
        else {
            return Err(CryptoError::InvalidLength);
        };
        let key = self.key_from_sender(&envelope)?;
        let plaintext = key.open(nonce, &message_aad(header, &envelope), sealed)?;
        Ok((envelope, plaintext))
    }

    /// Шифрует тело `mailbox_entry` (§7.2.7). Возвращает `nonce24` и
    /// `ciphertext || tag`.
    pub fn seal_mailbox(
        &self,
        envelope: &Envelope,
        plaintext: &[u8],
    ) -> Result<([u8; NONCE_SIZE], Vec<u8>), CryptoError> {
        let nonce = random()?;
        let sealed = self.seal_mailbox_with_nonce(envelope, plaintext, &nonce)?;
        Ok((*nonce, sealed))
    }

    /// Расшифровывает `mailbox_entry`. `envelope.to_identity` берётся из своего
    /// `GET_MAILBOX.identity`. Шаги 1–3 из §7.2.7 выполняет вызывающий.
    pub fn open_mailbox(
        &self,
        envelope: &Envelope,
        nonce: &[u8; NONCE_SIZE],
        sealed: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        self.key_from_sender(envelope)?
            .open(nonce, &envelope.mailbox_aad(), sealed)
    }

    // Повтор nonce с тем же ключом раскрывает данные, поэтому не `pub`.
    fn seal_message_with_nonce(
        &self,
        mut header: Header,
        envelope: &Envelope,
        plaintext: &[u8],
        nonce: &[u8; NONCE_SIZE],
    ) -> Result<(Header, Vec<u8>), CryptoError> {
        check_encrypted_header(&header)?;
        let length = ENVELOPE_SIZE + NONCE_SIZE + plaintext.len() + TAG_SIZE;
        if length > MAX_PAYLOAD_LENGTH as usize {
            return Err(CryptoError::InvalidLength);
        }
        // LENGTH входит в AAD, поэтому заполняется до шифрования.
        header.length = length as u32;
        let sealed = self.key_to_recipient(envelope)?.seal(
            nonce,
            &message_aad(&header, envelope),
            plaintext,
        )?;
        Ok((header, [&envelope.serialize()[..], nonce, &sealed].concat()))
    }

    fn seal_mailbox_with_nonce(
        &self,
        envelope: &Envelope,
        plaintext: &[u8],
        nonce: &[u8; NONCE_SIZE],
    ) -> Result<Vec<u8>, CryptoError> {
        self.key_to_recipient(envelope)?
            .seal(nonce, &envelope.mailbox_aad(), plaintext)
    }

    fn key_to_recipient(&self, envelope: &Envelope) -> Result<AeadKey, CryptoError> {
        if envelope.from_device != self.public() {
            return Err(CryptoError::WrongDevice);
        }
        self.derive_key(&envelope.to_device)
    }

    /// `key_aead` одинаков в обе стороны, поэтому без этой проверки устройство
    /// приняло бы собственное сообщение, отражённое обратно.
    fn key_from_sender(&self, envelope: &Envelope) -> Result<AeadKey, CryptoError> {
        if envelope.to_device != self.public() {
            return Err(CryptoError::WrongDevice);
        }
        self.derive_key(&envelope.from_device)
    }

    /// `key_aead` из §4.6.
    fn derive_key(&self, peer: &[u8; 32]) -> Result<AeadKey, CryptoError> {
        let shared = self.0.diffie_hellman(&PublicKey::from(*peer));
        if !shared.was_contributory() {
            return Err(CryptoError::WeakDeviceKey);
        }
        let (mut prk, hkdf) = Hkdf::<Sha256>::extract(Some(&[0; 32]), shared.as_bytes());
        prk.as_mut_slice().zeroize();
        let mut key = AeadKey(Zeroizing::new([0; 32]));
        hkdf.expand(Domain::Aead.prefix(), key.0.as_mut_slice())
            .expect("32 bytes is a valid HKDF-SHA256 output length");
        Ok(key)
    }
}

fn check_encrypted_header(header: &Header) -> Result<(), CryptoError> {
    let flags = Flags::parse(header.flags.bits()).map_err(|_| CryptoError::HeaderMismatch)?;
    if !flags.contains(Flags::ENCRYPTED) {
        return Err(CryptoError::HeaderMismatch);
    }
    Ok(())
}

fn message_aad(header: &Header, envelope: &Envelope) -> [u8; HEADER_SIZE + ENVELOPE_SIZE] {
    let mut aad = [0; HEADER_SIZE + ENVELOPE_SIZE];
    aad[..HEADER_SIZE].copy_from_slice(&header.canonicalize_for_signature());
    aad[HEADER_SIZE..].copy_from_slice(&envelope.serialize());
    aad
}

struct AeadKey(Zeroizing<[u8; 32]>);

impl AeadKey {
    fn cipher(&self) -> XChaCha20Poly1305 {
        XChaCha20Poly1305::new((&*self.0).into())
    }

    fn seal(
        &self,
        nonce: &[u8; NONCE_SIZE],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        // Место под тег сразу: перевыделение оставило бы в куче копию текста.
        let mut buf = Vec::with_capacity(plaintext.len() + TAG_SIZE);
        buf.extend_from_slice(plaintext);
        self.cipher()
            .encrypt_in_place(&XNonce::from(*nonce), aad, &mut buf)
            .map_err(|_| CryptoError::InvalidLength)?;
        Ok(buf)
    }

    /// Тег сверяется за постоянное время до расшифровки (внутри библиотеки).
    fn open(
        &self,
        nonce: &[u8; NONCE_SIZE],
        aad: &[u8],
        sealed: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        let Some((ciphertext, tag)) = sealed.split_last_chunk::<TAG_SIZE>() else {
            return Err(CryptoError::InvalidLength);
        };
        let mut buf = Zeroizing::new(ciphertext.to_vec());
        self.cipher()
            .decrypt_inout_detached(
                &XNonce::from(*nonce),
                aad,
                buf.as_mut_slice().into(),
                &Tag::from(*tag),
            )
            .map_err(|_| CryptoError::BadTag)?;
        Ok(buf)
    }
}

#[cfg(test)]
mod tests;
