// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 rydin647

//! Сессии zero:// (SPEC.md v1.0.14, §6.2, §6.3, §6.11): Noise_XX поверх QUIC и
//! TCP.
//!
//! [`Node`] — свой узел. [`Node::connect`] и [`Node::accept`] проводят
//! рукопожатие, проверяют манифест и устройство собеседника и возвращают
//! [`Session`]. Дальше она живёт сама: шлёт `PING`, отвечает на чужие, следит за
//! таймаутами, SEQ и сертификатом собеседника.
//!
//! О TCP знают только эти два метода, о QUIC — [`Node::connect_quic`] и
//! [`Node::accept_quic`]. [`Node::dial`] выбирает между ними сам. Остальное
//! работает с любым потоком байт через [`Node::connect_over`] и
//! [`Node::accept_over`]. Сессия начинается с HELLO (§6.3): собеседник без
//! него считается v1.0.
//!
//! Что модуль не делает: не проверяет подписи и AEAD-теги внутри фреймов и не
//! сверяет SEQ у `MSG_PRIVATE` и `MSG_FEED`. Там он принадлежит автору сообщения,
//! а окно автора можно двигать только после проверки подписи или тега (§4.3).

mod noise;
mod quic;
mod session;

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{lookup_host, TcpStream, ToSocketAddrs};
use tokio::time::timeout;

pub use crate::control::Negotiated;
pub use quic::{Carrier, Quic, QuicLink, MAX_STREAMS_PER_CONNECTION, QUIC_HEAD_START};
pub use session::{Message, Reply, Session, SessionHandle};

/// Куда открывать параллельную сессию к тому же собеседнику (§6.2, §7.2.9):
/// ещё stream того же QUIC-соединения или ещё одно TCP-соединение.
#[derive(Clone)]
pub enum ParallelPeer {
    Quic(QuicLink),
    Tcp(SocketAddr),
}

impl ParallelPeer {
    /// Открывает сессию к тому же собеседнику. Её HELLO и личность проверяет
    /// та же процедура, что и у основной сессии.
    pub async fn open(
        &self,
        node: &Arc<Node>,
        expected: Option<&IdentityPublicKey>,
    ) -> Result<Session, TransportError> {
        match self {
            Self::Quic(link) => node.connect_quic_stream(link, expected).await,
            Self::Tcp(addr) => node.connect(*addr, expected).await,
        }
    }

    pub fn remote_addr(&self) -> SocketAddr {
        match self {
            Self::Quic(link) => link.remote_addr(),
            Self::Tcp(addr) => *addr,
        }
    }
}

use crate::chain::Clock;
use crate::control::{ErrorCode, ErrorMessage};
use crate::crypto::{CryptoError, DeviceKey, IdentityPublicKey};
use crate::frame::FrameError;
use crate::identity::{IdentityError, IdentityState, MAX_IDENTITY_MANIFEST_SIZE};
use crate::peers::{Peers, PeersError, Remote};
use crate::seq::SeqCounter;
use noise::Handshake;

pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// От первого байта фрейма до последнего.
pub const FRAME_TIMEOUT: Duration = Duration::from_secs(30);
pub const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);
pub const SESSION_TIMEOUT: Duration = Duration::from_secs(90);

const MAX_AUTH: usize = 32 + MAX_IDENTITY_MANIFEST_SIZE;

/// Почему сессия не началась или закончилась.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TransportError {
    #[error("network error: {0}")]
    Io(io::ErrorKind),
    /// DNS не знает такого имени, или сам DNS недоступен.
    #[error("host name not found: check the address and the network")]
    HostNotFound,
    /// Собеседник закрыл соединение между фреймами.
    #[error("the peer closed the connection")]
    Disconnected,
    /// Собеседник закрыл сессию и назвал причину.
    #[error("the peer closed the session: {0}")]
    Rejected(ErrorMessage),
    #[error("the session is closed")]
    Closed,
    #[error("handshake took longer than 10 s")]
    HandshakeTimeout,
    #[error("a frame took longer than 30 s to arrive")]
    FrameTimeout,
    #[error("no frames for 90 s")]
    SessionTimeout,
    #[error("no reply within 30 s")]
    NoReply,
    /// Не тот протокол, подмена данных или чужой ключ шифрования.
    #[error("Noise message failed authentication")]
    Noise,
    /// Длина записи не соответствует §6.3.
    #[error("malformed record stream")]
    Record,
    #[error("unsupported protocol version {0:#04x}")]
    Version(u8),
    /// (0x06)
    #[error("frame of {length} bytes is too large")]
    TooLarge { length: u32, req_id: u32 },
    /// Ответил не тот узел, чей адрес мы открывали.
    #[error("connected to a different identity")]
    WrongIdentity,
    /// `auth` короче 32 байт или в нём недопустимый ключ.
    #[error("malformed identity in the handshake")]
    BadAuth,
    #[error(transparent)]
    Identity(#[from] IdentityError),
    /// Исходящий фрейм не принял бы собеседник.
    #[error(transparent)]
    Frame(#[from] FrameError),
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    /// Не удалось сохранить SEQ или watermark, поэтому продолжать небезопасно.
    #[error("cannot save protocol state: {0}")]
    State(io::ErrorKind),
}

impl From<io::Error> for TransportError {
    fn from(error: io::Error) -> Self {
        Self::Io(error.kind())
    }
}

impl From<PeersError> for TransportError {
    fn from(error: PeersError) -> Self {
        match error {
            PeersError::Identity(error) => Self::Identity(error),
            PeersError::Save(error) => Self::State(error.kind()),
        }
    }
}

impl TransportError {
    /// Что сообщить собеседнику перед разрывом. `None` — закрыть молча.
    fn report(&self) -> Option<ErrorMessage> {
        let (code, req_id) = match self {
            Self::TooLarge { req_id, .. } => (ErrorCode::TooLarge, *req_id),
            Self::Identity(error) => (ErrorCode::from(*error), 0),
            Self::BadAuth => (ErrorCode::BadRequest, 0),
            _ => return None,
        };
        Some(ErrorMessage::new(code, "", req_id))
    }
}

type ClockSource = Box<dyn Fn() -> Clock + Send + Sync>;

/// Свой узел: identity, ключ этого устройства и всё, что общее для сессий.
pub struct Node {
    identity: IdentityPublicKey,
    manifest: Vec<u8>,
    device: DeviceKey,
    seq: SeqCounter,
    peers: Peers,
    clock: ClockSource,
}

impl Node {
    /// `manifest` — свой `IDENTITY_MANIFEST` с подписью. Ошибка, если `device`
    /// по нему сейчас не действует: такому узлу никто не ответит.
    ///
    /// `clock` спрашивают при каждой проверке. Обычно это [`Clock::system`].
    pub fn new(
        identity: IdentityPublicKey,
        manifest: Vec<u8>,
        device: DeviceKey,
        seq: SeqCounter,
        peers: Peers,
        clock: impl Fn() -> Clock + Send + Sync + 'static,
    ) -> Result<Arc<Self>, IdentityError> {
        IdentityState::new(identity, &manifest, clock())?
            .active_device(&device.public(), clock())?;
        Ok(Arc::new(Self {
            identity,
            manifest,
            device,
            seq,
            peers,
            clock: Box::new(clock),
        }))
    }

    pub fn identity(&self) -> &IdentityPublicKey {
        &self.identity
    }

    pub fn peers(&self) -> &Peers {
        &self.peers
    }

    pub fn clock(&self) -> Clock {
        (self.clock)()
    }

    /// Соединяется по TCP. `expected` — identity из адреса `zero://`: ответит
    /// другой узел — соединение закроется, и он не узнает, кто звонил. С `None`
    /// подойдёт любой, но его watermark не сохранится.
    pub async fn connect(
        self: &Arc<Self>,
        addr: impl ToSocketAddrs,
        expected: Option<&IdentityPublicKey>,
    ) -> Result<Session, TransportError> {
        let connect = async {
            // Отдельно от `connect`: ошибку DNS по `ErrorKind` не узнать.
            let found = lookup_host(addr).await;
            let addrs: Vec<_> = found.map_err(|_| TransportError::HostNotFound)?.collect();
            if addrs.is_empty() {
                return Err(TransportError::HostNotFound);
            }
            Ok(TcpStream::connect(&addrs[..]).await?)
        };
        let stream = timeout(HANDSHAKE_TIMEOUT, connect)
            .await
            .map_err(|_| TransportError::HandshakeTimeout)??;
        stream.set_nodelay(true)?;
        let addr = stream.peer_addr()?;
        self.connect_over(stream, Some(addr), expected).await
    }

    /// Принимает входящее соединение. Держите ограниченное число одновременных
    /// вызовов: до конца рукопожатия собеседник неизвестен.
    pub async fn accept(self: &Arc<Self>, stream: TcpStream) -> Result<Session, TransportError> {
        stream.set_nodelay(true)?;
        let addr = stream.peer_addr()?;
        self.accept_over(stream, Some(addr)).await
    }

    /// То же, что [`connect`](Self::connect), поверх готового потока. `addr` —
    /// адрес собеседника, если он есть.
    pub async fn connect_over(
        self: &Arc<Self>,
        mut stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
        addr: Option<SocketAddr>,
        expected: Option<&IdentityPublicKey>,
    ) -> Result<Session, TransportError> {
        let handshake = async {
            let mut noise = Handshake::new(&self.device, true)?;
            noise.send(&mut stream, &[]).await?;
            let auth = noise.receive(&mut stream, MAX_AUTH).await?;
            let remote = self.authenticate(&auth, noise.remote_static()?, expected)?;
            noise.send(&mut stream, &self.auth()).await?;
            Ok::<_, TransportError>((noise.finish()?, remote))
        };
        let (noise, remote) = timeout(HANDSHAKE_TIMEOUT, handshake)
            .await
            .map_err(|_| TransportError::HandshakeTimeout)??;
        Session::start(self.clone(), stream, noise, remote, addr, true)
    }

    /// То же, что [`accept`](Self::accept), поверх готового потока.
    pub async fn accept_over(
        self: &Arc<Self>,
        mut stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
        addr: Option<SocketAddr>,
    ) -> Result<Session, TransportError> {
        let handshake = async {
            let mut noise = Handshake::new(&self.device, false)?;
            noise.receive(&mut stream, 0).await?;
            noise.send(&mut stream, &self.auth()).await?;
            let auth = noise.receive(&mut stream, MAX_AUTH).await?;
            let remote = self.authenticate(&auth, noise.remote_static()?, None);
            Ok::<_, TransportError>((noise.finish()?, remote))
        };
        let (mut noise, remote) = timeout(HANDSHAKE_TIMEOUT, handshake)
            .await
            .map_err(|_| TransportError::HandshakeTimeout)??;
        if let Some(message) = remote.as_ref().err().and_then(TransportError::report) {
            let frame = session::error_frame(&message, self.next_seq()?)?;
            session::hang_up(&mut stream, &mut noise.send, &frame).await;
        }
        let remote = remote?;
        Session::start(self.clone(), stream, noise, remote, addr, false)
    }

    fn auth(&self) -> Vec<u8> {
        [self.identity.as_bytes(), &self.manifest[..]].concat()
    }

    fn authenticate(
        &self,
        auth: &[u8],
        device: [u8; 32],
        expected: Option<&IdentityPublicKey>,
    ) -> Result<Remote, TransportError> {
        let (identity, manifest) = auth.split_first_chunk().ok_or(TransportError::BadAuth)?;
        let identity =
            IdentityPublicKey::from_bytes(identity).map_err(|_| TransportError::BadAuth)?;
        if expected.is_some_and(|expected| *expected != identity) {
            return Err(TransportError::WrongIdentity);
        }
        let pinned = expected.is_some();
        Ok(self
            .peers
            .authenticate(identity, manifest, device, pinned, self.clock())?)
    }

    fn next_seq(&self) -> Result<u32, TransportError> {
        self.seq
            .next()
            .map_err(|error| TransportError::State(error.kind()))
    }
}

#[cfg(test)]
pub(crate) mod tests;
