// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 rydin647

//! Noise_XX и нарезка фреймов на записи (SPEC.md v1.0.14, §6.3).
//!
//! ```text
//! record = length: u16 BE || noise_message
//! ```

use std::sync::Arc;

use snow::{Builder, HandshakeState, StatelessTransportState};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::{timeout_at, Instant};

use super::{TransportError, FRAME_TIMEOUT};
use crate::crypto::{DeviceKey, Domain};
use crate::frame::{
    Flags, Frame, FrameError, HEADER_SIZE, MAX_PAYLOAD_LENGTH, NOISE_TAG_SIZE, PROTOCOL_VERSION,
    SIGNATURE_SIZE,
};

const PROTOCOL: &str = "Noise_XX_25519_ChaChaPoly_SHA256";
/// Предел самого Noise, вместе с тегом.
pub(super) const MAX_NOISE_MESSAGE: usize = 65_535;
/// Столько открытого текста в каждой записи фрейма, кроме последней.
pub(super) const MAX_RECORD_TEXT: usize = MAX_NOISE_MESSAGE - NOISE_TAG_SIZE;

impl From<snow::Error> for TransportError {
    fn from(_: snow::Error) -> Self {
        Self::Noise
    }
}

pub(super) struct Handshake {
    state: HandshakeState,
    step: usize,
}

impl Handshake {
    /// Сколько байт Noise добавляет к payload сообщений 1, 2 и 3.
    const OVERHEAD: [usize; 3] = [32, 32 + 48 + 16, 48 + 16];

    pub fn new(device: &DeviceKey, initiator: bool) -> Result<Self, TransportError> {
        Self::build(device, initiator, None)
    }

    pub(super) fn build(
        device: &DeviceKey,
        initiator: bool,
        ephemeral: Option<&[u8; 32]>,
    ) -> Result<Self, TransportError> {
        let secret = device.secret();
        let params = PROTOCOL.parse().map_err(|_| TransportError::Noise)?;
        let mut builder = Builder::new(params)
            .prologue(Domain::Noise.prefix())?
            .local_private_key(&secret[..])?;
        if let Some(key) = ephemeral {
            builder = builder.fixed_ephemeral_key_for_testing_only(key);
        }
        let state = if initiator {
            builder.build_initiator()?
        } else {
            builder.build_responder()?
        };
        Ok(Self { state, step: 0 })
    }

    pub async fn send(
        &mut self,
        output: &mut (impl AsyncWrite + Unpin),
        payload: &[u8],
    ) -> Result<(), TransportError> {
        let mut record = vec![0; 2 + payload.len() + self.overhead()];
        let len = self.state.write_message(payload, &mut record[2..])?;
        record[..2].copy_from_slice(&(len as u16).to_be_bytes());
        output.write_all(&record).await?;
        output.flush().await?;
        Ok(())
    }

    pub async fn receive(
        &mut self,
        input: &mut (impl AsyncRead + Unpin),
        max_payload: usize,
    ) -> Result<Vec<u8>, TransportError> {
        let max = max_payload + self.overhead();
        let first = first_byte(input).await?;
        let record = read_record(input, first, max).await?;
        let mut payload = vec![0; record.len()];
        let len = self.state.read_message(&record, &mut payload)?;
        payload.truncate(len);
        Ok(payload)
    }

    fn overhead(&mut self) -> usize {
        let overhead = Self::OVERHEAD[self.step];
        self.step += 1;
        overhead
    }

    /// `device_x25519` собеседника. Известен после его сообщения с `s`.
    pub fn remote_static(&self) -> Result<[u8; 32], TransportError> {
        self.state
            .get_remote_static()
            .and_then(|key| key.try_into().ok())
            .ok_or(TransportError::Noise)
    }

    pub fn finish(self) -> Result<Noise, TransportError> {
        let handshake_hash: [u8; 32] = self
            .state
            .get_handshake_hash()
            .try_into()
            .map_err(|_| TransportError::Noise)?;
        let state = Arc::new(self.state.into_stateless_transport_mode()?);
        Ok(Noise {
            handshake_hash,
            send: Sender {
                state: state.clone(),
                nonce: 0,
            },
            receive: Receiver { state, nonce: 0 },
        })
    }
}

/// Два направления сессии: независимы, чтобы читать и писать одновременно.
pub(super) struct Noise {
    pub send: Sender,
    pub receive: Receiver,
    handshake_hash: [u8; 32],
}

impl Noise {
    /// Хэш рукопожатия Noise_XX этой сессии: к нему привязываются
    /// производные ключи датаграмм ZeroStream без второго Noise.
    pub(super) fn handshake_hash(&self) -> [u8; 32] {
        self.handshake_hash
    }
}

pub(super) struct Sender {
    state: Arc<StatelessTransportState>,
    nonce: u64,
}

impl Sender {
    pub async fn frame(
        &mut self,
        output: &mut (impl AsyncWrite + Unpin),
        frame: &[u8],
    ) -> Result<(), TransportError> {
        let mut record = vec![0; 2 + frame.len().min(MAX_RECORD_TEXT) + NOISE_TAG_SIZE];
        for text in frame.chunks(MAX_RECORD_TEXT) {
            let len = self
                .state
                .write_message(self.nonce, text, &mut record[2..])?;
            self.nonce += 1;
            record[..2].copy_from_slice(&(len as u16).to_be_bytes());
            output.write_all(&record[..2 + len]).await?;
        }
        output.flush().await?;
        Ok(())
    }
}

pub(super) struct Receiver {
    state: Arc<StatelessTransportState>,
    nonce: u64,
}

/// Фрейм, граница которого известна.
#[derive(Debug)]
pub(super) enum Received {
    /// [`Frame::parse`] его уже принял.
    Frame(Vec<u8>),
    /// Тело прочитано и отброшено.
    Invalid {
        error: FrameError,
        req_id: u32,
        /// `ERROR` или `RESPONSE=1`: отвечать ошибкой нельзя.
        is_reply: bool,
    },
}

impl Receiver {
    /// Читает один фрейм. Первый байт ждёт до `deadline`, остальные — не дольше
    /// [`FRAME_TIMEOUT`]. После ошибки сессию продолжать нельзя.
    pub async fn frame(
        &mut self,
        input: &mut (impl AsyncRead + Unpin),
        deadline: Instant,
    ) -> Result<Received, TransportError> {
        let first = timeout_at(deadline, first_byte(input))
            .await
            .map_err(|_| TransportError::SessionTimeout)??;
        timeout_at(Instant::now() + FRAME_TIMEOUT, self.rest(input, first))
            .await
            .map_err(|_| TransportError::FrameTimeout)?
    }

    async fn rest(
        &mut self,
        input: &mut (impl AsyncRead + Unpin),
        first: u8,
    ) -> Result<Received, TransportError> {
        let mut frame = self.record(input, first).await?;
        let header = *frame
            .first_chunk::<HEADER_SIZE>()
            .ok_or(TransportError::Record)?;
        let [version, typ, flags, _, r0, r1, r2, r3, _, _, _, _, l0, l1, l2, l3] = header;
        if version != PROTOCOL_VERSION {
            return Err(TransportError::Version(version));
        }
        let req_id = u32::from_be_bytes([r0, r1, r2, r3]);
        let length = u32::from_be_bytes([l0, l1, l2, l3]);
        let has = |flag: Flags| flags & flag.bits() != 0;
        let is_reply = typ == 0xFF || has(Flags::RESPONSE);
        if length > MAX_PAYLOAD_LENGTH {
            return Err(TransportError::TooLarge {
                length,
                req_id: if is_reply { 0 } else { req_id },
            });
        }

        // Размер берётся из самих байт: он нужен и для фрейма, который
        // `Header::parse` не примет.
        let signature = if has(Flags::HAS_SIGNATURE) {
            SIGNATURE_SIZE
        } else {
            0
        };
        let total = HEADER_SIZE + length as usize + signature;
        // Заведомо неверный фрейм дочитывается, но не хранится.
        let mut error = crate::frame::Header::parse(&header).err();
        let mut received = frame.len();
        if received != total.min(MAX_RECORD_TEXT) {
            return Err(TransportError::Record);
        }
        while received < total {
            let first = input.read_u8().await?;
            let text = self.record(input, first).await?;
            if text.len() != (total - received).min(MAX_RECORD_TEXT) {
                return Err(TransportError::Record);
            }
            received += text.len();
            if error.is_none() {
                frame.extend_from_slice(&text);
            }
        }
        if error.is_none() {
            error = Frame::parse(&frame).err();
        }
        Ok(match error {
            None => Received::Frame(frame),
            Some(error) => Received::Invalid {
                error,
                req_id,
                is_reply,
            },
        })
    }

    async fn record(
        &mut self,
        input: &mut (impl AsyncRead + Unpin),
        first: u8,
    ) -> Result<Vec<u8>, TransportError> {
        let record = read_record(input, first, MAX_NOISE_MESSAGE).await?;
        let mut text = vec![0; record.len()];
        let len = self.state.read_message(self.nonce, &record, &mut text)?;
        self.nonce += 1;
        text.truncate(len);
        Ok(text)
    }
}

/// Конец потока на границе записи — обычное закрытие, а не обрыв.
async fn first_byte(input: &mut (impl AsyncRead + Unpin)) -> Result<u8, TransportError> {
    let mut byte = [0];
    match input.read(&mut byte).await? {
        0 => Err(TransportError::Disconnected),
        _ => Ok(byte[0]),
    }
}

async fn read_record(
    input: &mut (impl AsyncRead + Unpin),
    first: u8,
    max: usize,
) -> Result<Vec<u8>, TransportError> {
    let len = usize::from(u16::from_be_bytes([first, input.read_u8().await?]));
    if len == 0 || len > max {
        return Err(TransportError::Record);
    }
    let mut record = vec![0; len];
    input.read_exact(&mut record).await?;
    Ok(record)
}
