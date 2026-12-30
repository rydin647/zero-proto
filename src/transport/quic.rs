// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 rydin647

//! QUIC (SPEC.md v1.0.14, §6.2): один stream — одна сессия.
//!
//! Без бита `PARALLEL_STREAMS` на соединении ровно один stream. С ним
//! инициатор открывает ещё streams того же соединения, и каждый — отдельная
//! сессия со своим Noise_XX и HELLO: потеря пакета в одном stream не держит
//! остальные. QUIC не бывает без TLS, но TLS здесь ничего не доказывает:
//! сертификат одноразовый и не проверяется. Собеседника, как и в TCP,
//! проверяет Noise_XX, который идёт внутри stream.

use std::future::Future;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::{pin, Pin};
use std::sync::Arc;
use std::task::{ready, Context, Poll};
use std::time::Duration;

use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{
    ClientConfig, Connection, ConnectionError, Endpoint, Incoming, ReadError, RecvStream,
    SendStream, ServerConfig, TransportConfig, VarInt,
};
use rcgen::{CertificateParams, KeyPair, PKCS_ED25519};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::Resumption;
use rustls::crypto::{ring, CryptoProvider};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::server::NoServerSessionStorage;
use rustls::version::TLS13;
use rustls::{DigitallySignedStruct, SignatureScheme};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{lookup_host, TcpStream, ToSocketAddrs};
use tokio::time::timeout;

use super::{Node, Session, TransportError, HANDSHAKE_TIMEOUT, SESSION_TIMEOUT};
use crate::crypto::IdentityPublicKey;

/// На столько QUIC опережает TCP, если собеседник умеет и то и другое.
pub const QUIC_HEAD_START: Duration = Duration::from_millis(500);
/// Одновременных bidirectional streams на соединении (§6.2): первый — основная
/// сессия, остальные — параллельные сессии для чанков при согласованном HELLO.
pub const MAX_STREAMS_PER_CONNECTION: u32 = 8;
/// Сколько ещё ждать QUIC, когда TCP уже отказал.
const LAST_CHANCE: Duration = Duration::from_secs(2);
const CLOSE_TIMEOUT: Duration = Duration::from_millis(200);
const ALPN: &[u8] = b"zero/1";

/// Чем соединились.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Carrier {
    Quic,
    Tcp,
}

/// UDP-сокет для QUIC: и для входящих соединений, и для исходящих.
#[derive(Clone)]
pub struct Quic {
    endpoint: Endpoint,
}

impl Quic {
    /// Принимает соединения на `addr` и умеет соединяться сам.
    pub fn bind(addr: SocketAddr) -> io::Result<Self> {
        let mut endpoint = Endpoint::server(server_config()?, addr)?;
        endpoint.set_default_client_config(client_config()?);
        Ok(Self { endpoint })
    }

    /// Только для исходящих соединений, на случайном порту.
    pub fn client() -> io::Result<Self> {
        // Сокет IPv6 умеет и IPv4, но IPv6 в системе может не быть.
        let endpoint = Endpoint::client((Ipv6Addr::UNSPECIFIED, 0).into())
            .or_else(|_| Endpoint::client((Ipv4Addr::UNSPECIFIED, 0).into()));
        let mut endpoint = endpoint?;
        endpoint.set_default_client_config(client_config()?);
        Ok(Self { endpoint })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.endpoint.local_addr()
    }

    /// Следующее входящее соединение для [`Node::accept_quic`]. `None` после
    /// [`close`](Self::close).
    pub async fn accept(&self) -> Option<Incoming> {
        self.endpoint.accept().await
    }

    /// Закрывает все соединения. Без этого при выходе из программы собеседник
    /// может не узнать о закрытии и ждать до таймаута.
    pub async fn close(&self) {
        self.endpoint.close(VarInt::from_u32(0), b"");
        let _ = timeout(CLOSE_TIMEOUT, self.endpoint.wait_idle()).await;
    }

    async fn open(&self, addr: SocketAddr) -> io::Result<(QuicLink, Stream)> {
        // Имя нужно только библиотеке, в сеть оно не попадает.
        let connecting = self.endpoint.connect(addr, "zero");
        let connection = connecting.map_err(io::Error::other)?.await?;
        let link = QuicLink {
            connection: connection.clone(),
        };
        let stream = link.open_stream().await?;
        Ok((link, stream))
    }
}

/// QUIC-соединение, по которому можно открыть ещё streams. Живёт, пока жив
/// хотя бы один его stream или этот объект.
#[derive(Clone)]
pub struct QuicLink {
    connection: Connection,
}

impl QuicLink {
    pub fn remote_addr(&self) -> SocketAddr {
        remote_addr(&self.connection)
    }

    /// Датаграмма без подтверждения и повторов (RFC 9221): потерянный
    /// пакет поток не останавливает. Ошибка — у собеседника без поддержки
    /// датаграмм или при закрытом соединении.
    pub fn send_datagram(&self, data: Vec<u8>) -> io::Result<()> {
        self.connection
            .send_datagram(data.into())
            .map_err(io::Error::other)
    }

    pub async fn receive_datagram(&self) -> io::Result<Vec<u8>> {
        self.connection
            .read_datagram()
            .await
            .map(|data| data.to_vec())
            .map_err(io::Error::other)
    }

    async fn open_stream(&self) -> io::Result<Stream> {
        let (send, recv) = self.connection.open_bi().await?;
        Ok(Stream::new(self.connection.clone(), send, recv))
    }

    async fn accept_stream(&self) -> io::Result<Stream> {
        let (send, recv) = self.connection.accept_bi().await?;
        Ok(Stream::new(self.connection.clone(), send, recv))
    }
}

fn remote_addr(connection: &Connection) -> SocketAddr {
    // У сокета IPv6 адрес IPv4 записан как `::ffff:192.0.2.1`.
    let addr = connection.remote_address();
    SocketAddr::new(addr.ip().to_canonical(), addr.port())
}

impl Node {
    /// То же, что [`connect`](Self::connect), но по QUIC. Соединение можно
    /// использовать и для параллельных streams: см. [`connect_quic_link`].
    pub async fn connect_quic(
        self: &Arc<Self>,
        quic: &Quic,
        addr: SocketAddr,
        expected: Option<&IdentityPublicKey>,
    ) -> Result<Session, TransportError> {
        let (session, _link) = self.connect_quic_link(quic, addr, expected).await?;
        Ok(session)
    }

    /// Соединяется по QUIC и отдаёт соединение: по нему открываются ещё
    /// streams для параллельной загрузки (§6.2).
    pub async fn connect_quic_link(
        self: &Arc<Self>,
        quic: &Quic,
        addr: SocketAddr,
        expected: Option<&IdentityPublicKey>,
    ) -> Result<(Session, QuicLink), TransportError> {
        let opened = timeout(HANDSHAKE_TIMEOUT, quic.open(addr)).await;
        let (link, stream) = opened.map_err(|_| TransportError::HandshakeTimeout)??;
        let addr = link.remote_addr();
        let session = self.connect_over(stream, Some(addr), expected).await?;
        Ok((session, link))
    }

    /// Ещё одна сессия — ещё один stream того же QUIC-соединения.
    pub async fn connect_quic_stream(
        self: &Arc<Self>,
        link: &QuicLink,
        expected: Option<&IdentityPublicKey>,
    ) -> Result<Session, TransportError> {
        let opened = timeout(HANDSHAKE_TIMEOUT, link.open_stream()).await;
        let stream = opened.map_err(|_| TransportError::HandshakeTimeout)??;
        self.connect_over(stream, Some(link.remote_addr()), expected)
            .await
    }

    /// То же, что [`accept`](Self::accept), но по QUIC.
    pub async fn accept_quic(
        self: &Arc<Self>,
        incoming: Incoming,
    ) -> Result<Session, TransportError> {
        let (session, _link) = self.accept_quic_link(incoming).await?;
        Ok(session)
    }

    /// Принимает первую сессию соединения и отдаёт соединение: от него
    /// принимаются параллельные streams — см. [`accept_quic_stream`].
    pub async fn accept_quic_link(
        self: &Arc<Self>,
        incoming: Incoming,
    ) -> Result<(Session, QuicLink), TransportError> {
        let open = async {
            let connection = incoming.await?;
            let link = QuicLink { connection };
            let stream = link.accept_stream().await?;
            Ok::<_, io::Error>((link, stream))
        };
        let opened = timeout(HANDSHAKE_TIMEOUT, open).await;
        let (link, stream) = opened.map_err(|_| TransportError::HandshakeTimeout)??;
        let session = self.accept_over(stream, Some(link.remote_addr())).await?;
        Ok((session, link))
    }

    /// Следующая сессия на том же соединении. `None`, когда соединение
    /// закрыто и streams больше не будет. Держите вызывающий цикл в отдельной
    /// задаче: ожидание следующего stream не должно задерживать первую сессию.
    pub async fn accept_quic_stream(
        self: &Arc<Self>,
        link: &QuicLink,
    ) -> Option<Result<Session, TransportError>> {
        let stream = link.accept_stream().await.ok()?;
        Some(self.accept_over(stream, Some(link.remote_addr())).await)
    }

    /// Соединяется по QUIC, а если UDP не проходит — по TCP на том же порту
    /// (§6.2). Рукопожатие Noise идёт только в том соединении, которое
    /// открылось первым.
    pub async fn dial(
        self: &Arc<Self>,
        quic: &Quic,
        addr: impl ToSocketAddrs,
        expected: Option<&IdentityPublicKey>,
    ) -> Result<(Session, Carrier), TransportError> {
        let (session, carrier, _link) = self.dial_link(quic, addr, expected).await?;
        Ok((session, carrier))
    }

    /// То же, что [`dial`](Self::dial), но при QUIC отдаёт также соединение
    /// для параллельных streams.
    pub async fn dial_link(
        self: &Arc<Self>,
        quic: &Quic,
        addr: impl ToSocketAddrs,
        expected: Option<&IdentityPublicKey>,
    ) -> Result<(Session, Carrier, Option<QuicLink>), TransportError> {
        let open = async {
            let found = lookup_host(addr).await;
            let addrs: Vec<_> = found.map_err(|_| TransportError::HostNotFound)?.collect();
            let first = *addrs.first().ok_or(TransportError::HostNotFound)?;
            Ok::<_, TransportError>(race(quic.open(first), TcpStream::connect(&addrs[..])).await?)
        };
        let opened = timeout(HANDSHAKE_TIMEOUT, open).await;
        match opened.map_err(|_| TransportError::HandshakeTimeout)?? {
            Winner::Quic((link, stream)) => {
                let addr = link.remote_addr();
                let session = self.connect_over(stream, Some(addr), expected).await?;
                Ok((session, Carrier::Quic, Some(link)))
            }
            Winner::Tcp(stream) => {
                stream.set_nodelay(true)?;
                let addr = stream.peer_addr()?;
                let session = self.connect_over(stream, Some(addr), expected).await?;
                Ok((session, Carrier::Tcp, None))
            }
        }
    }
}

enum Winner<Q, T> {
    Quic(Q),
    Tcp(T),
}

/// QUIC начинает первым. TCP вступает, когда QUIC отказал или промолчал
/// [`QUIC_HEAD_START`]. Если не вышло ни то ни другое, ошибка — от TCP: он
/// отличает закрытый порт от молчания, а QUIC нет.
async fn race<Q, T>(
    quic: impl Future<Output = io::Result<Q>>,
    tcp: impl Future<Output = io::Result<T>>,
) -> io::Result<Winner<Q, T>> {
    let (mut quic, mut tcp) = (pin!(quic), pin!(tcp));
    match timeout(QUIC_HEAD_START, &mut quic).await {
        Ok(Ok(quic)) => return Ok(Winner::Quic(quic)),
        Ok(Err(_)) => return tcp.await.map(Winner::Tcp),
        Err(_) => {}
    }
    tokio::select! {
        result = &mut quic => match result {
            Ok(quic) => Ok(Winner::Quic(quic)),
            Err(_) => tcp.await.map(Winner::Tcp),
        },
        result = &mut tcp => match result {
            Ok(tcp) => Ok(Winner::Tcp(tcp)),
            Err(error) => match timeout(LAST_CHANCE, quic).await {
                Ok(Ok(quic)) => Ok(Winner::Quic(quic)),
                _ => Err(error),
            },
        },
    }
}

// ----------------------------------------------------------------- поток

type Delivered = Pin<Box<dyn Future<Output = ()> + Send + Sync>>;

/// Единственный поток соединения, который ведёт себя как TCP-сокет.
struct Stream {
    send: SendStream,
    recv: RecvStream,
    /// Ждёт, пока собеседник подтвердит последние байты.
    delivered: Option<Delivered>,
    /// Соединение живёт, пока жив поток.
    _connection: Connection,
}

impl Stream {
    fn new(connection: Connection, send: SendStream, recv: RecvStream) -> Self {
        Self {
            send,
            recv,
            delivered: None,
            _connection: connection,
        }
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match ready!(self.recv.poll_read_buf(cx, buf)) {
            // Соединение закрыли целиком, а не один поток: собеседник или
            // [`Quic::close`].
            Err(ReadError::ConnectionLost(
                ConnectionError::ApplicationClosed(_) | ConnectionError::LocallyClosed,
            )) => Poll::Ready(Ok(())),
            Err(ReadError::ConnectionLost(ConnectionError::TimedOut)) => {
                Poll::Ready(Err(io::ErrorKind::TimedOut.into()))
            }
            result => Poll::Ready(result.map_err(Into::into)),
        }
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.send)
            .poll_write(cx, data)
            .map_err(Into::into)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_flush(cx)
    }

    /// Соединение после этого закроют, а вместе с ним пропало бы всё, что ещё в
    /// пути. Поэтому ждёт подтверждения.
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.delivered.is_none() {
            // Поток уже остановлен собеседником: досылать нечего.
            let _ = self.send.finish();
            let stopped = self.send.stopped();
            self.delivered = Some(Box::pin(async {
                let _ = stopped.await;
            }));
        }
        let delivered = self.delivered.as_mut().expect("just set");
        delivered.as_mut().poll(cx).map(Ok)
    }
}

// ------------------------------------------------------------- настройки

/// Буфер приёма датаграмм ZeroStream на соединении (RFC 9221).
/// Собеседник без датаграмм просто не станет их слать.
const DATAGRAM_RECEIVE_BUFFER: usize = 256 * 1024;

fn transport_config() -> Arc<TransportConfig> {
    let mut config = TransportConfig::default();
    let idle = SESSION_TIMEOUT.try_into().expect("90 s fits");
    config
        .max_concurrent_bidi_streams(VarInt::from_u32(MAX_STREAMS_PER_CONNECTION))
        .max_concurrent_uni_streams(VarInt::from_u32(0))
        .datagram_receive_buffer_size(Some(DATAGRAM_RECEIVE_BUFFER))
        // За живостью следит сама сессия (§6.11).
        .max_idle_timeout(Some(idle));
    Arc::new(config)
}

/// Сертификат новый при каждом запуске: по постоянному узел узнавали бы.
fn server_config() -> io::Result<ServerConfig> {
    let key = KeyPair::generate_for(&PKCS_ED25519).map_err(io::Error::other)?;
    let cert = CertificateParams::default().self_signed(&key);
    let cert = cert.map_err(io::Error::other)?.der().clone();
    let key = PrivatePkcs8KeyDer::from(key.serialize_der());
    let mut tls = rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&TLS13])
        .map_err(io::Error::other)?
        .with_no_client_auth()
        .with_single_cert(vec![cert], key.into())
        .map_err(io::Error::other)?;
    tls.alpn_protocols = vec![ALPN.to_vec()];
    // Возобновление сессий выключено, а с ним и 0-RTT.
    tls.session_storage = Arc::new(NoServerSessionStorage {});
    tls.send_tls13_tickets = 0;
    let tls = QuicServerConfig::try_from(tls).map_err(io::Error::other)?;
    let mut config = ServerConfig::with_crypto(Arc::new(tls));
    config.transport_config(transport_config());
    Ok(config)
}

fn client_config() -> io::Result<ClientConfig> {
    let mut tls = rustls::ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&TLS13])
        .map_err(io::Error::other)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyCertificate))
        .with_no_client_auth();
    tls.alpn_protocols = vec![ALPN.to_vec()];
    tls.enable_sni = false;
    tls.resumption = Resumption::disabled();
    let tls = QuicClientConfig::try_from(tls).map_err(io::Error::other)?;
    let mut config = ClientConfig::new(Arc::new(tls));
    config.transport_config(transport_config());
    Ok(config)
}

/// `ring`, а не `aws-lc-rs`: тот дольше и труднее собирается в Termux. В `ring`
/// нет постквантовых алгоритмов, поэтому rustls его не советует, но здесь TLS
/// ничего и не защищает.
#[expect(deprecated)]
fn provider() -> Arc<CryptoProvider> {
    Arc::new(ring::default_provider())
}

/// Принимает любой сертификат: собеседника проверит Noise_XX (§6.2).
#[derive(Debug)]
struct AnyCertificate;

impl ServerCertVerifier for AnyCertificate {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
mod tests;
