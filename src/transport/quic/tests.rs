// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 rydin647

use std::future::pending;
use std::sync::Mutex;

use tokio::net::{TcpListener, UdpSocket};
use tokio::time::{sleep, Instant};

use super::*;
use crate::frame::{Flags, FrameType, MAX_PAYLOAD_LENGTH};
use crate::transport::tests::{a, b};

fn localhost() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

/// Сервер и его адрес.
fn server() -> (Quic, SocketAddr) {
    let quic = Quic::bind(localhost()).unwrap();
    let addr = quic.local_addr().unwrap();
    (quic, addr)
}

async fn pair() -> (Session, Session, (Quic, Quic)) {
    let (quic, addr) = server();
    let client = Quic::client().unwrap();
    let (alice, bob) = (a().node(), b().node());
    let expected = b().id();
    let (alice, bob) = tokio::join!(alice.connect_quic(&client, addr, Some(&expected)), async {
        bob.accept_quic(quic.accept().await.unwrap()).await
    });
    (alice.unwrap(), bob.unwrap(), (client, quic))
}

#[tokio::test]
async fn session_over_quic() {
    let (mut alice, mut bob, _quic) = pair().await;
    assert_eq!(*alice.handle().identity(), b().id());
    assert_eq!(*bob.handle().identity(), a().id());

    // Адрес IPv4, даже если сокет IPv6.
    let observed = alice.handle().ping(true).await.unwrap().observed.unwrap();
    assert!(observed.is_ipv4() && observed.ip().is_loopback());
    assert!(alice.handle().remote_addr().unwrap().is_ipv4());

    // Самый большой фрейм туда и обратно.
    let data = vec![0x5A; MAX_PAYLOAD_LENGTH as usize];
    let (asker, answerer) = (alice.handle().clone(), bob.handle().clone());
    let exchange = async {
        let id = asker.request(FrameType::ChunkReq, Flags::empty(), &data);
        id.await.unwrap()
    };
    let (id, message) = tokio::join!(exchange, bob.receive());
    assert_eq!(message.unwrap().as_bytes()[16..], data);
    let reply = answerer.respond(id, FrameType::ChunkData, Flags::empty(), &data);
    let (sent, message) = tokio::join!(reply, alice.receive());
    sent.unwrap();
    assert_eq!(message.unwrap().as_bytes()[16..], data);
}

/// Соединение закрывают сразу после последнего фрейма, но он доходит.
#[tokio::test]
async fn last_frame_is_not_lost() {
    for _ in 0..20 {
        let (alice, mut bob, _quic) = pair().await;
        let data = vec![7; 300_000];
        let handle = alice.handle().clone();
        let send = async move {
            let request = handle.request(FrameType::ChunkReq, Flags::empty(), &data);
            request.await.unwrap();
            alice.close().await;
        };
        let ((), message) = tokio::join!(send, bob.receive());
        assert_eq!(message.unwrap().as_bytes().len(), 300_016);
        let end = bob.receive().await;
        assert_eq!(end.unwrap_err(), TransportError::Disconnected);
    }
}

#[tokio::test]
async fn dropped_session_looks_closed() {
    let (alice, mut bob, _quic) = pair().await;
    drop(alice);
    let started = Instant::now();
    let end = bob.receive().await;
    assert_eq!(end.unwrap_err(), TransportError::Disconnected);
    assert!(started.elapsed() < Duration::from_secs(1));
}

/// Бросить `Quic` без сессии мало: собеседник ждал бы 90 с.
#[tokio::test]
async fn closing_the_endpoint_ends_its_sessions() {
    let (_alice, mut bob, (client, _server)) = pair().await;
    client.close().await;
    let end = tokio::time::timeout(Duration::from_secs(1), bob.receive()).await;
    assert_eq!(end.unwrap().unwrap_err(), TransportError::Disconnected);
}

#[tokio::test]
async fn identity_is_checked_by_noise() {
    let (quic, addr) = server();
    let client = Quic::client().unwrap();
    let (alice, bob) = (a().node(), b().node());
    let wrong = a().id();
    let (left, right) = tokio::join!(alice.connect_quic(&client, addr, Some(&wrong)), async {
        bob.accept_quic(quic.accept().await.unwrap()).await
    });
    assert_eq!(left.err(), Some(TransportError::WrongIdentity));
    assert_eq!(right.err(), Some(TransportError::Disconnected));
}

/// Отказ отвечающего узла доходит до инициатора, хотя соединение тут же
/// закрывается.
#[tokio::test]
async fn refusal_is_not_lost() {
    for _ in 0..20 {
        let (quic, addr) = server();
        let client = Quic::client().unwrap();
        // Для Боба время уже ушло за срок сертификата Алисы.
        let late = Arc::new(std::sync::atomic::AtomicU64::new(
            crate::transport::tests::DAY,
        ));
        let (alice, bob) = (a().node(), b().node_at(late.clone()));
        let accept = async {
            let incoming = quic.accept().await.unwrap();
            late.store(u64::MAX / 2, std::sync::atomic::Ordering::Relaxed);
            bob.accept_quic(incoming).await.err()
        };
        let expected = b().id();
        let (session, refused) =
            tokio::join!(alice.connect_quic(&client, addr, Some(&expected)), accept);
        assert!(matches!(refused, Some(TransportError::Identity(_))));
        let mut session = session.unwrap();
        session.receive().await.unwrap();
        let error = session.receive().await.unwrap_err();
        let TransportError::Rejected(message) = error else {
            panic!("{error:?}");
        };
        assert_eq!(message.code, 0x07);
    }
}

/// Второй stream того же соединения — вторая независимая сессия.
#[tokio::test]
async fn second_stream_is_another_session() {
    let (quic, addr) = server();
    let client = Quic::client().unwrap();
    let (alice, bob) = (a().node(), b().node());
    let expected = b().id();
    let (left, right) = tokio::join!(
        alice.connect_quic_link(&client, addr, Some(&expected)),
        async { bob.accept_quic_link(quic.accept().await.unwrap()).await }
    );
    let ((first_a, link_a), (mut first_b, link_b)) = (left.unwrap(), right.unwrap());

    let (second_a, second_b) = tokio::join!(
        alice.connect_quic_stream(&link_a, Some(&expected)),
        bob.accept_quic_stream(&link_b)
    );
    let (second_a, mut second_b) = (second_a.unwrap(), second_b.unwrap().unwrap());

    // HELLO на второй сессии согласован так же, как на первой.
    for _ in 0..1000 {
        if second_a.handle().negotiated().is_some() && second_b.handle().negotiated().is_some() {
            break;
        }
        sleep(Duration::from_millis(1)).await;
    }
    let negotiated = second_a.handle().negotiated().unwrap();
    assert_eq!(negotiated.minor, 1);
    assert!(negotiated.parallel_streams());

    // Вторая сессия живёт, пока первая молчит, и наоборот.
    second_a.handle().ping(false).await.unwrap();
    let id = first_a
        .handle()
        .request(FrameType::ChunkReq, Flags::empty(), b"first")
        .await
        .unwrap();
    let message = first_b.receive().await.unwrap();
    assert_eq!(message.as_bytes()[16..], b"first"[..]);
    let id2 = second_a
        .handle()
        .request(FrameType::ChunkReq, Flags::empty(), b"second")
        .await
        .unwrap();
    let message = second_b.receive().await.unwrap();
    assert_eq!(message.as_bytes()[16..], b"second"[..]);
    assert_eq!(id % 2, 1);
    assert_eq!(id2 % 2, 1);
}

/// Streams на соединении ограничены, unidirectional запрещены в обе стороны.
#[tokio::test]
async fn streams_are_capped_and_uni_forbidden() {
    let (quic, addr) = server();
    let client = Quic::client().unwrap();
    let (left, right) = tokio::join!(
        async {
            client
                .endpoint
                .connect(addr, "zero")
                .unwrap()
                .await
                .unwrap()
        },
        async { quic.accept().await.unwrap().await.unwrap() }
    );
    let mut streams = Vec::new();
    for _ in 0..MAX_STREAMS_PER_CONNECTION {
        streams.push(left.open_bi().await.unwrap());
    }
    let wait = Duration::from_millis(100);
    assert!(timeout(wait, left.open_bi()).await.is_err());
    assert!(timeout(wait, left.open_uni()).await.is_err());
    assert!(timeout(wait, right.open_uni()).await.is_err());
    // Датаграммы включены (ZeroStream, RFC 9221): размер согласован обеими сторонами.
    assert!(left.max_datagram_size().is_some());
    // TLS: ни имени сервера, ни опознаваемого сертификата.
    let data = right.handshake_data().unwrap();
    let data = data
        .downcast::<quinn::crypto::rustls::HandshakeData>()
        .unwrap();
    assert_eq!(data.protocol.as_deref(), Some(ALPN));
    assert_eq!(data.server_name, None);
    drop(streams);
}

fn certificate(connection: &Connection) -> Vec<u8> {
    let identity = connection.peer_identity().unwrap();
    let certs = identity.downcast::<Vec<CertificateDer<'static>>>().unwrap();
    certs[0].to_vec()
}

#[tokio::test]
async fn certificate_is_new_every_time() {
    let mut seen = Vec::new();
    for _ in 0..2 {
        let (quic, addr) = server();
        let client = Quic::client().unwrap();
        let connecting = client.endpoint.connect(addr, "zero").unwrap();
        let (left, _right) = tokio::join!(async { connecting.await.unwrap() }, async {
            quic.accept().await.unwrap().await.unwrap()
        });
        seen.push(certificate(&left));
    }
    assert_ne!(seen[0], seen[1]);
}

/// Обе стороны просят 90 с, иначе молчащая сессия не дожила бы до `PING`.
#[test]
fn idle_timeout_outlives_the_keepalive() {
    let config = format!("{:?}", transport_config());
    assert!(config.contains("max_idle_timeout: Some(90000)"), "{config}");
}

// ---------------------------------------------------------- QUIC или TCP

async fn answer(after: u64, ok: bool) -> io::Result<()> {
    sleep(Duration::from_millis(after)).await;
    ok.then_some(())
        .ok_or(io::ErrorKind::ConnectionRefused.into())
}

/// Кто победил и на какой миллисекунде.
async fn winner(
    quic: impl Future<Output = io::Result<()>>,
    tcp: impl Future<Output = io::Result<()>>,
) -> (Option<Carrier>, u64) {
    let started = Instant::now();
    let winner = match race(quic, tcp).await {
        Ok(Winner::Quic(())) => Some(Carrier::Quic),
        Ok(Winner::Tcp(())) => Some(Carrier::Tcp),
        Err(error) => {
            assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);
            None
        }
    };
    (winner, started.elapsed().as_millis() as u64)
}

#[tokio::test(start_paused = true)]
async fn race_rules() {
    let (quic, tcp) = (Some(Carrier::Quic), Some(Carrier::Tcp));
    // TCP быстрее, но QUIC успел за полсекунды.
    assert_eq!(
        winner(answer(490, true), answer(0, true)).await,
        (quic, 490)
    );
    // QUIC молчит: TCP начинает на 500-й.
    assert_eq!(winner(pending(), answer(100, true)).await, (tcp, 600));
    // QUIC отказал: ждать нечего.
    assert_eq!(
        winner(answer(50, false), answer(100, true)).await,
        (tcp, 150)
    );
    // Оба в пути, QUIC пришёл раньше.
    assert_eq!(
        winner(answer(700, true), answer(300, true)).await,
        (quic, 700)
    );
    assert_eq!(
        winner(answer(700, false), answer(300, true)).await,
        (tcp, 800)
    );
    // TCP отказал, а QUIC ещё может успеть, но недолго.
    assert_eq!(
        winner(answer(2400, true), answer(0, false)).await,
        (quic, 2400)
    );
    assert_eq!(winner(pending(), answer(0, false)).await, (None, 2500));
    assert_eq!(winner(answer(0, false), answer(0, false)).await.0, None);
    assert_eq!(QUIC_HEAD_START.as_millis(), 500);
}

#[tokio::test]
async fn dial_prefers_quic_and_falls_back() {
    let (alice, bob) = (a().node(), b().node());
    let expected = b().id();
    let client = Quic::client().unwrap();
    let log = Arc::new(Mutex::new(Vec::new()));

    // QUIC и TCP на одном порту, как у настоящего узла.
    let listener = TcpListener::bind(localhost()).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let quic = Quic::bind(addr).unwrap();
    let accept = async {
        let session = bob.accept_quic(quic.accept().await.unwrap()).await;
        log.lock().unwrap().push(session.is_ok());
        session
    };
    let (dialed, _bob) = tokio::join!(alice.dial(&client, addr, Some(&expected)), accept);
    let (session, carrier) = dialed.unwrap();
    assert_eq!(carrier, Carrier::Quic);
    session.handle().ping(false).await.unwrap();

    // UDP-порт занят тем, кто молчит.
    drop(quic);
    let listener = TcpListener::bind(localhost()).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let _silent = UdpSocket::bind(addr).await.unwrap();
    let accept = async { bob.accept(listener.accept().await.unwrap().0).await };
    let (dialed, _bob) = tokio::join!(alice.dial(&client, addr, Some(&expected)), accept);
    let (session, carrier) = dialed.unwrap();
    assert_eq!(carrier, Carrier::Tcp);
    session.handle().ping(false).await.unwrap();

    // Никого.
    drop(listener);
    let refused = alice.dial(&client, addr, Some(&expected)).await.err();
    let expected_error = TransportError::Io(io::ErrorKind::ConnectionRefused);
    assert_eq!(refused, Some(expected_error));
    let unknown = alice.dial(&client, "no-such-host.invalid:1", None).await;
    assert_eq!(unknown.err(), Some(TransportError::HostNotFound));
}

#[tokio::test]
async fn datagrams_carry_stream_packets() {
    use crate::stream::DatagramChannel;

    let (quic, addr) = server();
    let client = Quic::client().unwrap();
    let alice_node = a().node();
    let bob_node = b().node();
    let expected = b().id();
    let (alice_side, bob_side) = tokio::join!(
        alice_node.connect_quic_link(&client, addr, Some(&expected)),
        async {
            bob_node
                .accept_quic_link(quic.accept().await.unwrap())
                .await
        }
    );
    let (alice, alice_link) = alice_side.unwrap();
    let (bob, bob_link) = bob_side.unwrap();

    // У пары одна сессия Noise: хэш один, роли противоположны.
    assert_eq!(
        alice.handle().handshake_hash(),
        bob.handle().handshake_hash()
    );
    assert_ne!(alice.handle().initiator(), bob.handle().initiator());

    let mut alice_stream =
        DatagramChannel::derive(&alice.handle().handshake_hash(), alice.handle().initiator());
    let mut bob_stream =
        DatagramChannel::derive(&bob.handle().handshake_hash(), bob.handle().initiator());

    let packet = alice_stream.seal(7, "кадр".as_bytes()).unwrap();
    alice_link.send_datagram(packet).unwrap();
    let received = bob_link.receive_datagram().await.unwrap();
    assert_eq!(
        bob_stream.open(&received).unwrap(),
        (7, "кадр".as_bytes().to_vec())
    );

    let packet = bob_stream.seal(7, "ответ".as_bytes()).unwrap();
    bob_link.send_datagram(packet).unwrap();
    let received = alice_link.receive_datagram().await.unwrap();
    assert_eq!(
        alice_stream.open(&received).unwrap(),
        (7, "ответ".as_bytes().to_vec())
    );
}
