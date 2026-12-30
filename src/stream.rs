// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 rydin647

//! ZeroStream (ROADMAP-v2.md §6, v2.0 wave-4): real-time поверх
//! QUIC Datagrams (RFC 9221).
//!
//! Прототипный срез §6.2. Датаграммный канал [`DatagramChannel`] несёт
//! готовые кадры медиа (Opus/AV1 сами здесь не кодируются): потеря пакета
//! не блокирует поток, а защита от повторов — явный 8-байтовый nonce в
//! каждом пакете и скользящее окно на 1024 nonce, как в mesh
//! (SPEC.md §6.7). Неявный счётчик Noise для датаграмм не годится: он
//! сбился бы после первой же потери.
//!
//! Ключи канала выводятся из хэша рукопожатия Noise той же сессии
//! ([`SessionHandle::handshake_hash`](crate::transport::SessionHandle::handshake_hash)),
//! поэтому второго Noise-рукопожатия не нужно, а подменить датаграммы
//! чужой сессии нельзя: AAD включает заголовок, ключи — хэш и роль.
//!
//! [`StreamOpen`] — сигналинг слоя §6.2 (negotiation кодеков, bitrate,
//! SSRC-подобный `stream_id`): в v2-спеке он едет надёжным каналом,
//! здесь это сериализуемая структура. Топологии §6.3: 1:1 этим каналом;
//! mesh ≤4 — попарные каналы; SFU >4 — отдельная роль узла, вне прототипа.
//!
//! QUIC-сторона: датаграммы включены в `transport_config`
//! (`src/transport/quic.rs`), отправка и приём —
//! `QuicLink::{send_datagram, receive_datagram}`.

use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Key, Nonce,
};
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum StreamError {
    #[error("plaintext too large for one datagram")]
    PacketTooLarge,
    #[error("send nonce space exhausted")]
    NonceExhausted,
    #[error("datagram nonce was already seen")]
    Replay,
    #[error("datagram nonce is older than the replay window")]
    TooOld,
    #[error("datagram authentication failed")]
    BadTag,
    #[error("malformed stream packet: {0}")]
    Malformed(&'static str),
}

type Result<T> = std::result::Result<T, StreamError>;

/// Заголовок датаграммы: `stream_id: u32 BE || nonce: u64 BE`.
const HEADER_SIZE: usize = 12;
/// Тег AEAD в конце каждого пакета.
const TAG_SIZE: usize = 16;
/// Верхняя граница открытого текста в одном пакете: целиком укладывается
/// в минимальную QUIC-датаграмму на обычном Ethernet без фрагментации IP.
pub const MAX_PLAINTEXT: usize = 1200;
/// Пакет целиком: заголовок || ciphertext || тег.
pub const MAX_PACKET: usize = HEADER_SIZE + MAX_PLAINTEXT + TAG_SIZE;
/// Окно повторов в nonce — как mesh (SPEC.md §6.7): 1024 бита.
const WINDOW_BITS: usize = 1024;
const WINDOW_WORDS: usize = WINDOW_BITS / 64;

fn nonce_bytes(nonce: u64) -> [u8; 12] {
    let mut bytes = [0u8; 12];
    bytes[4..].copy_from_slice(&nonce.to_be_bytes());
    bytes
}

/// Скользящее окно виденных nonce отправителя, SPEC.md §6.7: бит `d`
/// означает, что nonce `highest - d` уже принимался. Окно обновляется
/// только после успешной проверки AEAD-тега — вызывающий обязан сначала
/// расшифровать, потом [`mark`](Self::mark).
#[derive(Debug, Clone)]
pub struct ReplayWindow {
    highest: Option<u64>,
    bits: [u64; WINDOW_WORDS],
}

impl Default for ReplayWindow {
    fn default() -> Self {
        Self::new()
    }
}

impl ReplayWindow {
    pub fn new() -> Self {
        Self {
            highest: None,
            bits: [0; WINDOW_WORDS],
        }
    }

    /// Можно ли принимать этот nonce: не виден и не старше окна.
    pub fn check(&self, nonce: u64) -> Result<()> {
        let Some(highest) = self.highest else {
            return Ok(());
        };
        if nonce > highest {
            return Ok(());
        }
        let distance = highest - nonce;
        if distance >= WINDOW_BITS as u64 {
            return Err(StreamError::TooOld);
        }
        if self.seen(distance) {
            return Err(StreamError::Replay);
        }
        Ok(())
    }

    /// Отмечает nonce принятым. Вызывать только после проверки тега.
    pub fn mark(&mut self, nonce: u64) {
        match self.highest {
            None => {
                self.highest = Some(nonce);
                self.bits = [0; WINDOW_WORDS];
                self.bits[0] = 1;
            }
            Some(highest) if nonce > highest => {
                let shift = nonce - highest;
                self.bits = if shift >= WINDOW_BITS as u64 {
                    [0; WINDOW_WORDS]
                } else {
                    shifted(&self.bits, shift as usize)
                };
                self.bits[0] |= 1;
                self.highest = Some(nonce);
            }
            Some(highest) => {
                let distance = (highest - nonce) as usize;
                if distance < WINDOW_BITS {
                    self.bits[distance / 64] |= 1 << (distance % 64);
                }
            }
        }
    }

    fn seen(&self, distance: u64) -> bool {
        let distance = distance as usize;
        self.bits[distance / 64] >> (distance % 64) & 1 == 1
    }
}

/// Сдвигает битовую карту к старшим индексам: виденный nonce после роста
/// `highest` на `shift` оказывается дальше от вершины окна.
fn shifted(bits: &[u64; WINDOW_WORDS], shift: usize) -> [u64; WINDOW_WORDS] {
    let word_shift = shift / 64;
    let bit_shift = (shift % 64) as u32;
    let mut out = [0u64; WINDOW_WORDS];
    for (at, word) in out.iter_mut().enumerate().skip(word_shift) {
        let from = at - word_shift;
        let mut value = bits[from] << bit_shift;
        if bit_shift > 0 && from > 0 {
            value |= bits[from - 1] >> (64 - bit_shift);
        }
        *word = value;
    }
    out
}

/// К кодеку §6.2. Сами кодеки (Opus/AV1) — на стороне приложения:
/// канал несёт уже закодированные кадры.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Codec {
    Opus = 1,
    Av1 = 2,
}

impl Codec {
    fn from_u8(byte: u8) -> Result<Self> {
        match byte {
            1 => Ok(Self::Opus),
            2 => Ok(Self::Av1),
            _ => Err(StreamError::Malformed("unknown codec")),
        }
    }
}

/// Предложение потока (§6.2): `stream_id` — SSRC-подобный идентификатор
/// в пределах канала, `bitrate_bps` — ожидаемый битрейт, размеры кадра
/// для видео (у аудио нули). На проводе поверх надёжного канала:
///
/// ```text
/// stream_id: u32 BE || codec: u8 || bitrate_bps: u32 BE
///           || width: u16 BE || height: u16 BE
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamOpen {
    pub stream_id: u32,
    pub codec: Codec,
    pub bitrate_bps: u32,
    pub width: u16,
    pub height: u16,
}

impl StreamOpen {
    pub const SIZE: usize = 13;

    pub fn to_bytes(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[..4].copy_from_slice(&self.stream_id.to_be_bytes());
        out[4] = self.codec as u8;
        out[5..9].copy_from_slice(&self.bitrate_bps.to_be_bytes());
        out[9..11].copy_from_slice(&self.width.to_be_bytes());
        out[11..].copy_from_slice(&self.height.to_be_bytes());
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != Self::SIZE {
            return Err(StreamError::Malformed("STREAM_OPEN is not 13 bytes"));
        }
        let u32_at = |at: usize| u32::from_be_bytes(bytes[at..at + 4].try_into().unwrap());
        let u16_at = |at: usize| u16::from_be_bytes(bytes[at..at + 2].try_into().unwrap());
        let open = Self {
            stream_id: u32_at(0),
            codec: Codec::from_u8(bytes[4])?,
            bitrate_bps: u32_at(5),
            width: u16_at(9),
            height: u16_at(11),
        };
        if open.bitrate_bps == 0 {
            return Err(StreamError::Malformed("bitrate must be positive"));
        }
        Ok(open)
    }
}

/// Датаграммный канал одной сессии: направление ключей задаётся ролью
/// в Noise-рукопожатии (`initiator` — кто открывал соединение).
#[derive(Debug)]
pub struct DatagramChannel {
    send_key: ChaCha20Poly1305,
    recv_key: ChaCha20Poly1305,
    /// Следующий явный nonce отправки; 0 запрещён (первый пакет — 1).
    send_nonce: u64,
    window: ReplayWindow,
}

impl DatagramChannel {
    /// Ключи выводятся из хэша рукопожатия сессии: blake3-KDF с разными
    /// контекстами направлений, вход — только хэш; `initiator` лишь
    /// назначает, какое направление «отправлять» этой стороне.
    pub fn derive(handshake_hash: &[u8; 32], initiator: bool) -> Self {
        let to_responder = blake3::derive_key(
            "zero-proto stream v1 initiator-to-responder",
            handshake_hash,
        );
        let to_initiator = blake3::derive_key(
            "zero-proto stream v1 responder-to-initiator",
            handshake_hash,
        );
        let (send, recv) = if initiator {
            (to_responder, to_initiator)
        } else {
            (to_initiator, to_responder)
        };
        Self {
            send_key: ChaCha20Poly1305::new(&Key::try_from(&send[..]).expect("32-byte key")),
            recv_key: ChaCha20Poly1305::new(&Key::try_from(&recv[..]).expect("32-byte key")),
            send_nonce: 1,
            window: ReplayWindow::new(),
        }
    }

    /// Шифрует кадр: `[stream_id][nonce][ciphertext||тег]`, заголовок —
    /// AAD, поэтому stream_id и nonce подменить нельзя.
    pub fn seal(&mut self, stream_id: u32, plaintext: &[u8]) -> Result<Vec<u8>> {
        if plaintext.len() > MAX_PLAINTEXT {
            return Err(StreamError::PacketTooLarge);
        }
        let nonce = self.send_nonce;
        self.send_nonce = nonce.checked_add(1).ok_or(StreamError::NonceExhausted)?;
        let mut packet = Vec::with_capacity(HEADER_SIZE + plaintext.len() + TAG_SIZE);
        packet.extend_from_slice(&stream_id.to_be_bytes());
        packet.extend_from_slice(&nonce.to_be_bytes());
        let ciphertext = self
            .send_key
            .encrypt(
                &Nonce::from(nonce_bytes(nonce)),
                Payload {
                    msg: plaintext,
                    aad: &packet,
                },
            )
            .map_err(|_| StreamError::BadTag)?;
        packet.extend_from_slice(&ciphertext);
        Ok(packet)
    }

    /// Принимает пакет: сначала окно повторов по открытому nonce, затем
    /// AEAD; окно продвигается только при верном теге (§6.7) — битый
    /// пакет окно не отравляет.
    pub fn open(&mut self, packet: &[u8]) -> Result<(u32, Vec<u8>)> {
        if packet.len() < HEADER_SIZE + TAG_SIZE {
            return Err(StreamError::Malformed("packet too short"));
        }
        let stream_id = u32::from_be_bytes(packet[..4].try_into().unwrap());
        let nonce = u64::from_be_bytes(packet[4..HEADER_SIZE].try_into().unwrap());
        if nonce == 0 {
            return Err(StreamError::Malformed("zero nonce"));
        }
        self.window.check(nonce)?;
        let plaintext = self
            .recv_key
            .decrypt(
                &Nonce::from(nonce_bytes(nonce)),
                Payload {
                    msg: &packet[HEADER_SIZE..],
                    aad: &packet[..HEADER_SIZE],
                },
            )
            .map_err(|_| StreamError::BadTag)?;
        self.window.mark(nonce);
        Ok((stream_id, plaintext))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair() -> (DatagramChannel, DatagramChannel) {
        let hash = [7u8; 32];
        (
            DatagramChannel::derive(&hash, true),
            DatagramChannel::derive(&hash, false),
        )
    }

    #[test]
    fn channel_roundtrips_both_directions() {
        let (mut alice, mut bob) = pair();
        let packet = alice.seal(7, "первый кадр".as_bytes()).unwrap();
        assert!(packet.len() <= MAX_PACKET);
        assert_eq!(
            bob.open(&packet).unwrap(),
            (7, "первый кадр".as_bytes().to_vec())
        );
        let packet = bob.seal(9, "ответный".as_bytes()).unwrap();
        assert_eq!(
            alice.open(&packet).unwrap(),
            (9, "ответный".as_bytes().to_vec())
        );
    }

    #[test]
    fn replayed_packet_is_rejected() {
        let (mut alice, mut bob) = pair();
        let packet = alice.seal(1, "кадр".as_bytes()).unwrap();
        bob.open(&packet).unwrap();
        assert_eq!(bob.open(&packet).unwrap_err(), StreamError::Replay);
    }

    #[test]
    fn out_of_order_within_the_window_is_accepted() {
        let (mut alice, mut bob) = pair();
        let packets: Vec<Vec<u8>> = (0..3)
            .map(|at| alice.seal(1, format!("кадр {at}").as_bytes()).unwrap())
            .collect();
        for at in [2, 0, 1] {
            let (stream, plain) = bob.open(&packets[at]).unwrap();
            assert_eq!(stream, 1);
            assert_eq!(plain, format!("кадр {at}").into_bytes());
        }
        assert_eq!(bob.open(&packets[1]).unwrap_err(), StreamError::Replay);
    }

    #[test]
    fn older_than_the_window_is_too_old() {
        let (mut alice, mut bob) = pair();
        let first = alice.seal(1, "старый".as_bytes()).unwrap();
        let mut last = Vec::new();
        for _ in 0..WINDOW_BITS {
            last = alice.seal(1, b"x").unwrap();
        }
        bob.open(&last).unwrap();
        assert_eq!(bob.open(&first).unwrap_err(), StreamError::TooOld);
    }

    #[test]
    fn tampered_packet_fails_and_does_not_poison_the_window() {
        let (mut alice, mut bob) = pair();
        let packet = alice.seal(1, "данные".as_bytes()).unwrap();
        let mut damaged = packet.clone();
        *damaged.last_mut().unwrap() ^= 1;
        assert_eq!(bob.open(&damaged).unwrap_err(), StreamError::BadTag);
        assert_eq!(
            bob.open(&packet).unwrap(),
            (1, "данные".as_bytes().to_vec())
        );
    }

    #[test]
    fn wrong_direction_and_wrong_session_fail() {
        let (mut alice, _bob) = pair();
        let packet = alice.seal(1, "кадр".as_bytes()).unwrap();
        assert_eq!(alice.open(&packet).unwrap_err(), StreamError::BadTag);
        let (mut stranger, _) = (
            DatagramChannel::derive(&[8u8; 32], false),
            DatagramChannel::derive(&[8u8; 32], true),
        );
        assert_eq!(stranger.open(&packet).unwrap_err(), StreamError::BadTag);
    }

    #[test]
    fn oversized_and_short_packets_are_refused() {
        let (mut alice, mut bob) = pair();
        assert_eq!(
            alice.seal(1, &vec![0u8; MAX_PLAINTEXT + 1]).unwrap_err(),
            StreamError::PacketTooLarge
        );
        assert!(matches!(
            bob.open(&[1, 2, 3]).unwrap_err(),
            StreamError::Malformed(_)
        ));
        let mut zero_nonce = vec![0u8; HEADER_SIZE + TAG_SIZE];
        zero_nonce[3] = 5;
        assert!(matches!(
            bob.open(&zero_nonce).unwrap_err(),
            StreamError::Malformed("zero nonce")
        ));
    }

    #[test]
    fn stream_open_roundtrips_and_validates() {
        let open = StreamOpen {
            stream_id: 0xA0B0_C0D0,
            codec: Codec::Av1,
            bitrate_bps: 2_500_000,
            width: 640,
            height: 360,
        };
        assert_eq!(StreamOpen::from_bytes(&open.to_bytes()).unwrap(), open);
        assert!(matches!(
            StreamOpen::from_bytes(&open.to_bytes()[..open.to_bytes().len() - 1]).unwrap_err(),
            StreamError::Malformed(_)
        ));
        let mut bad_codec = open.to_bytes();
        bad_codec[4] = 9;
        assert!(matches!(
            StreamOpen::from_bytes(&bad_codec).unwrap_err(),
            StreamError::Malformed("unknown codec")
        ));
        let audio = StreamOpen {
            codec: Codec::Opus,
            width: 0,
            height: 0,
            ..open
        };
        assert_eq!(StreamOpen::from_bytes(&audio.to_bytes()).unwrap(), audio);
    }

    #[test]
    fn window_survives_jumps_and_fills() {
        let mut window = ReplayWindow::new();
        window.mark(10);
        assert_eq!(window.check(10).unwrap_err(), StreamError::Replay);
        window.mark(2000);
        assert_eq!(window.check(10).unwrap_err(), StreamError::TooOld);
        window.mark(1999);
        assert_eq!(window.check(1999).unwrap_err(), StreamError::Replay);
        assert_eq!(window.check(2000).unwrap_err(), StreamError::Replay);
        window.check(2001).unwrap();
        window.check(977).unwrap();
        assert_eq!(window.check(976).unwrap_err(), StreamError::TooOld);
    }
}
