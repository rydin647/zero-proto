// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 rydin647

use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::Mutex;

use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::net::TcpListener;
use tokio::time::{sleep, Instant};

use super::noise::{Noise, Received, MAX_RECORD_TEXT};
use super::*;
use crate::chain::ChainError;
use crate::control::{
    ErrorCode, ErrorMessage, Hello, Ping, Pong, FEATURE_PARALLEL_STREAMS, FEATURE_PUSH_SUBSCRIBE,
};
use crate::crypto::{DeviceCert, IdentityKey, MAX_DEVICE_CERT_LIFETIME};
use crate::frame::{Flags, Frame, FrameType, Header, MAX_PAYLOAD_LENGTH};
use crate::identity::IdentityManifest;
use crate::peers::lock;

const SPEC: &str = include_str!("../../SPEC.md");
const T0: u64 = 1_767_225_600;
const YEAR_HALF: u64 = MAX_DEVICE_CERT_LIFETIME;

const PING: &str = "01010000000000010000000100000009000000000000000001";
const PONG: &str = "010210000000000100000001000000080000000000000001";

fn unhex(text: &str) -> Vec<u8> {
    let digits: Vec<_> = text.chars().filter_map(|c| c.to_digit(16)).collect();
    digits.chunks(2).map(|d| (d[0] * 16 + d[1]) as u8).collect()
}

/// Общие часы всех узлов теста. По умолчанию — через сутки после `T0`.
pub(crate) static DAY: u64 = T0 + 86_400;

pub(crate) struct Party {
    pub(crate) key: IdentityKey,
    device: DeviceKey,
    cert: DeviceCert,
    manifest: Vec<u8>,
}

impl Party {
    pub(crate) fn new(identity: u8, device: u8) -> Self {
        let key = IdentityKey::from_seed(&[identity; 32]);
        let device = DeviceKey::from_bytes(&[device; 32]);
        let cert = key
            .issue_device_cert(device.public(), T0, T0 + YEAR_HALF)
            .unwrap();
        let manifest = IdentityManifest::first(T0, vec![cert]).sign(&key).unwrap();
        Self {
            key,
            device,
            cert,
            manifest,
        }
    }

    pub(crate) fn id(&self) -> IdentityPublicKey {
        self.key.public()
    }

    fn auth(&self) -> Vec<u8> {
        [self.id().as_bytes(), &self.manifest[..]].concat()
    }

    fn revoked(&self) -> Vec<u8> {
        let first = IdentityManifest::first(T0, vec![self.cert]);
        let mut next = first.next(T0 + 1).unwrap();
        next.revoke(self.device.public(), T0 + 1);
        next.sign(&self.key).unwrap()
    }

    pub(crate) fn node(&self) -> Arc<Node> {
        self.node_at(Arc::new(AtomicU64::new(DAY)))
    }

    pub(crate) fn node_at(&self, time: Arc<AtomicU64>) -> Arc<Node> {
        let next = AtomicU32::new(1);
        let seq = SeqCounter::new(move || {
            let start = next.fetch_add(100, Ordering::Relaxed);
            Ok(start..start + 100)
        });
        Node::new(
            self.id(),
            self.manifest.clone(),
            DeviceKey::from_bytes(&self.device.secret()),
            seq,
            Peers::new([], |_, _| Ok(())),
            move || Clock::new(time.load(Ordering::Relaxed), false),
        )
        .unwrap()
    }
}

pub(crate) fn a() -> Party {
    Party::new(0xA1, 0xA2)
}

pub(crate) fn b() -> Party {
    Party::new(0xB1, 0xB2)
}

pub(crate) async fn pair(a: &Arc<Node>, b: &Arc<Node>) -> (Session, Session) {
    let (left, right) = duplex(1 << 20);
    let (a, b) = tokio::join!(
        a.connect_over(left, None, Some(b.identity())),
        b.accept_over(right, Some("192.0.2.7:4000".parse().unwrap())),
    );
    (a.unwrap(), b.unwrap())
}

/// Собеседник, который говорит на Noise правильно, а дальше шлёт что угодно.
struct Raw<S = DuplexStream> {
    stream: S,
    noise: Noise,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Raw<S> {
    /// Инициатор с ключами `party`, но с любым `auth`.
    async fn connect(party: &Party, mut stream: S, auth: &[u8]) -> Self {
        let mut hs = Handshake::new(&party.device, true).unwrap();
        hs.send(&mut stream, &[]).await.unwrap();
        hs.receive(&mut stream, MAX_AUTH).await.unwrap();
        hs.send(&mut stream, auth).await.unwrap();
        let noise = hs.finish().unwrap();
        Self { stream, noise }
    }

    async fn send(&mut self, frame: &[u8]) {
        self.noise
            .send
            .frame(&mut self.stream, frame)
            .await
            .unwrap();
    }

    async fn receive(&mut self) -> Result<Vec<u8>, TransportError> {
        let deadline = Instant::now() + Duration::from_secs(1000);
        match self.noise.receive.frame(&mut self.stream, deadline).await? {
            Received::Frame(frame) => Ok(frame),
            other => panic!("{other:?}"),
        }
    }

    async fn error(&mut self) -> (u8, u32) {
        let bytes = self.receive().await.unwrap();
        let frame = Frame::parse(&bytes).unwrap();
        let Frame::Plain { header, payload } = frame else {
            panic!("{frame:?}");
        };
        assert_eq!(header.typ, FrameType::Error);
        let error = ErrorMessage::parse(payload).unwrap();
        assert_eq!(header.req_id, error.related_req_id);
        assert_eq!(
            header.flags.contains(Flags::RESPONSE),
            error.related_req_id != 0
        );
        (error.code, error.related_req_id)
    }

    /// Сессия жива и ничего лишнего не прислала.
    async fn check_alive(&mut self, seq: u32) {
        self.send(&frame(0x01, 0, 0x7001, seq, &[0; 9])).await;
        let pong = self.receive().await.unwrap();
        assert_eq!(pong[1], 0x02);
        assert_eq!(pong[4..8], 0x7001u32.to_be_bytes());
    }
}

impl Raw {
    async fn open(node: &Arc<Node>) -> (Self, Session) {
        Self::open_with(node, 1 << 20).await
    }

    async fn open_with(node: &Arc<Node>, buffer: usize) -> (Self, Session) {
        let (left, right) = duplex(buffer);
        let (party, auth) = (a(), a().auth());
        let (raw, session) = tokio::join!(
            Self::connect(&party, left, &auth),
            node.accept_over(right, None)
        );
        (raw, session.unwrap())
    }
}

/// Заголовок без проверок.
fn frame(typ: u8, flags: u8, req_id: u32, seq: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![1, typ, flags, 0];
    out.extend(req_id.to_be_bytes());
    out.extend(seq.to_be_bytes());
    out.extend((payload.len() as u32).to_be_bytes());
    out.extend(payload);
    out
}

fn text(message: &Message) -> (FrameType, u32, Vec<u8>) {
    match message.frame().unwrap() {
        Frame::Plain { header, payload } => (header.typ, header.req_id, payload.to_vec()),
        other => panic!("{other:?}"),
    }
}

// ------------------------------------------------------------ рукопожатие

#[tokio::test]
async fn spec_vector() {
    let section = SPEC.split("### 9.15.").nth(1).unwrap();
    let section = section.split("## 10.").next().unwrap();
    let block = |label: &str| {
        let body = section.split(label).nth(1).unwrap();
        let hex: Vec<_> = body
            .lines()
            .skip(1)
            .map_while(|line| line.strip_prefix("  "))
            .collect();
        unhex(&hex.concat())
    };
    let sent = |bytes: &[u8]| -> Vec<u8> {
        assert_eq!(bytes[..2], (bytes.len() as u16 - 2).to_be_bytes());
        bytes[2..].to_vec()
    };
    let (a, b) = (a(), b());
    let mut alice = Handshake::build(&a.device, true, Some(&[0xE1; 32])).unwrap();
    let mut bob = Handshake::build(&b.device, false, Some(&[0xE2; 32])).unwrap();

    let mut wire = Vec::new();
    alice.send(&mut wire, &[]).await.unwrap();
    assert_eq!(sent(&wire), block("Сообщение 1"));
    bob.receive(&mut &wire[..], 0).await.unwrap();

    let mut wire = Vec::new();
    bob.send(&mut wire, &b.auth()).await.unwrap();
    assert_eq!(sent(&wire), block("Сообщение 2"));
    let auth = alice.receive(&mut &wire[..], MAX_AUTH).await.unwrap();
    assert_eq!(auth, b.auth());
    assert_eq!(alice.remote_static().unwrap(), b.device.public());

    let mut wire = Vec::new();
    alice.send(&mut wire, &a.auth()).await.unwrap();
    assert_eq!(sent(&wire), block("Сообщение 3"));
    let auth = bob.receive(&mut &wire[..], MAX_AUTH).await.unwrap();
    assert_eq!(auth, a.auth());
    assert_eq!(bob.remote_static().unwrap(), a.device.public());

    let (mut alice, mut bob) = (alice.finish().unwrap(), bob.finish().unwrap());
    let mut wire = Vec::new();
    let ping = unhex(PING);
    alice.send.frame(&mut wire, &ping).await.unwrap();
    assert_eq!(wire, block("PING из §9.2"));
    let mut wire = Vec::new();
    bob.send.frame(&mut wire, &unhex(PONG)).await.unwrap();
    assert_eq!(wire, block("PONG (0102"));
}

#[test]
fn constants_match_the_specification() {
    let table = SPEC.split("### A.5. Constants").nth(1).unwrap();
    for (name, value) in [
        ("MAX_NOISE_MESSAGE", noise::MAX_NOISE_MESSAGE as u64),
        ("HANDSHAKE_TIMEOUT", HANDSHAKE_TIMEOUT.as_secs()),
        ("FRAME_TIMEOUT", FRAME_TIMEOUT.as_secs()),
        ("KEEPALIVE_INTERVAL", KEEPALIVE_INTERVAL.as_secs()),
        ("SESSION_TIMEOUT", SESSION_TIMEOUT.as_secs()),
    ] {
        let line = table.lines().find(|line| line.starts_with(name)).unwrap();
        let digits: String = line.chars().filter(char::is_ascii_digit).collect();
        assert_eq!(digits, value.to_string(), "{name}");
    }
    assert!(SPEC.contains("payload = auth, длина ≤ 3315 B"));
    assert_eq!(32 + 48 + 16 + MAX_AUTH, 3315);
    assert!(SPEC.contains("payload = auth, длина ≤ 3283 B"));
    assert_eq!(48 + 16 + MAX_AUTH, 3283);
}

#[tokio::test(start_paused = true)]
async fn both_sides_know_each_other() {
    let (a, b) = (a(), b());
    let (left, right) = pair(&a.node(), &b.node()).await;
    assert_eq!(left.handle().identity(), &b.id());
    assert_eq!(left.handle().device(), &b.device.public());
    assert_eq!(right.handle().identity(), &a.id());
    assert_eq!(right.handle().device(), &a.device.public());
}

/// Манифест на 16 устройств и 32 отзыва помещается в рукопожатие.
#[tokio::test(start_paused = true)]
async fn largest_manifest_fits() {
    let mut party = a();
    let mut manifest = IdentityManifest::first(T0, vec![party.cert]);
    for n in 0..32 {
        manifest.revoke([n + 100; 32], T0);
    }
    manifest.devices = vec![party.cert; 16];
    for (n, cert) in manifest.devices.iter_mut().enumerate().skip(1) {
        let device = DeviceKey::from_bytes(&[n as u8; 32]).public();
        *cert = party.key.issue_device_cert(device, T0, T0 + 1).unwrap();
    }
    party.manifest = manifest.sign(&party.key).unwrap();
    assert_eq!(party.auth().len(), MAX_AUTH);
    pair(&party.node(), &b().node()).await;
    pair(&b().node(), &party.node()).await;
}

/// Звонящий не раскрывает себя узлу с чужим identity или без сертификата.
#[tokio::test(start_paused = true)]
async fn caller_stays_anonymous_until_the_callee_is_verified() {
    let (caller, bob, mallory) = (a().node(), b(), Party::new(0xC1, 0xC2));
    // Манифест Боба, но ключ Noise свой.
    let mut stolen = b().auth();
    let cases = [
        (mallory.auth(), TransportError::WrongIdentity),
        (stolen.clone(), IdentityError::DeviceUnknown.into()),
        (vec![0; 31], TransportError::BadAuth),
        (vec![0; 40], TransportError::BadAuth),
        (
            {
                *stolen.last_mut().unwrap() ^= 1;
                stolen
            },
            IdentityError::Crypto(CryptoError::BadSignature).into(),
        ),
    ];
    for (auth, expected) in cases {
        let (left, mut right) = duplex(1 << 16);
        let fake = async {
            let mut hs = Handshake::new(&mallory.device, false).unwrap();
            hs.receive(&mut right, 0).await.unwrap();
            hs.send(&mut right, &auth).await.unwrap();
            right.read_u8().await.map_err(|e| e.kind())
        };
        let bob = bob.id();
        let (result, third) = tokio::join!(caller.connect_over(left, None, Some(&bob)), fake);
        assert_eq!(result.err(), Some(expected));
        assert_eq!(third, Err(io::ErrorKind::UnexpectedEof));
    }
}

/// Отвечающий узел называет причину отказа, и звонящий её видит.
#[tokio::test(start_paused = true)]
async fn callee_reports_why_it_refused() {
    let bob = b();
    let alice = a();
    let node = bob.node();
    node.peers()
        .update(&alice.id(), &alice.revoked(), Clock::Trusted(DAY))
        .unwrap();
    let mut forged = alice.auth();
    *forged.last_mut().unwrap() ^= 1;
    for (auth, code, error) in [
        (alice.auth(), 0x0A, IdentityError::DeviceRevoked.into()),
        (b().auth(), 0x0C, IdentityError::DeviceUnknown.into()),
        (
            forged,
            0x02,
            IdentityError::Crypto(CryptoError::BadSignature).into(),
        ),
        (vec![], 0x05, TransportError::BadAuth),
    ] {
        let (left, right) = duplex(1 << 16);
        let caller = async {
            let mut raw = Raw::connect(&alice, left, &auth).await;
            let reported = raw.error().await;
            assert_eq!(raw.receive().await, Err(TransportError::Disconnected));
            reported
        };
        let (reported, result) = tokio::join!(caller, node.accept_over(right, None));
        assert_eq!(reported, (code, 0));
        assert_eq!(result.err(), Some(error));
    }

    // То же через обычный узел: рукопожатие для него уже закончилось.
    let (left, right) = duplex(1 << 16);
    let caller = async {
        let id = bob.id();
        let node = alice.node();
        let mut session = node.connect_over(left, None, Some(&id)).await.unwrap();
        let first = session.receive().await.unwrap();
        assert_eq!(text(&first).0, FrameType::Error);
        session.receive().await.unwrap_err()
    };
    let (reason, _) = tokio::join!(caller, node.accept_over(right, None));
    let expected = ErrorMessage::new(ErrorCode::KeyRevoked, "", 0);
    assert_eq!(reason, TransportError::Rejected(expected));
}

#[tokio::test(start_paused = true)]
async fn handshake_garbage() {
    let node = b().node();
    let one = |bytes: Vec<u8>| {
        let node = node.clone();
        async move {
            let (mut left, right) = duplex(1 << 16);
            left.write_all(&bytes).await.unwrap();
            left.shutdown().await.unwrap();
            node.accept_over(right, None).await.err().unwrap()
        }
    };
    let eof = TransportError::Io(io::ErrorKind::UnexpectedEof);
    assert_eq!(one(vec![]).await, TransportError::Disconnected);
    assert_eq!(one(vec![0]).await, eof);
    assert_eq!(one(vec![0, 0]).await, TransportError::Record);
    assert_eq!(one([&[0, 32][..], &[1; 31]].concat()).await, eof);
    assert_eq!(
        one([&[0, 31][..], &[1; 31]].concat()).await,
        TransportError::Noise
    );
    // 33 байта: в первом сообщении не может быть payload.
    assert_eq!(
        one([&[0, 33][..], &[1; 33]].concat()).await,
        TransportError::Record
    );
    assert_eq!(
        one(b"GET / HTTP/1.1\r\n".to_vec()).await,
        TransportError::Record
    );
    let mut third = [&[0, 32][..], &[1; 32]].concat();
    third.extend([0, 100]);
    third.extend([1; 100]);
    assert_eq!(one(third).await, TransportError::Noise);
}

#[tokio::test(start_paused = true)]
async fn handshake_timeout() {
    let (_silent, right) = duplex(1 << 16);
    let start = Instant::now();
    let error = b().node().accept_over(right, None).await.err();
    assert_eq!(error, Some(TransportError::HandshakeTimeout));
    assert_eq!(start.elapsed(), HANDSHAKE_TIMEOUT);

    let (left, _silent) = duplex(1 << 16);
    let error = a().node().connect_over(left, None, None).await.err();
    assert_eq!(error, Some(TransportError::HandshakeTimeout));
}

#[test]
fn own_device_must_be_certified() {
    let party = a();
    let node = |device: DeviceKey, now| {
        let seq = SeqCounter::new(|| Ok(1..2));
        let peers = Peers::new([], |_, _| Ok(()));
        let clock = move || Clock::Trusted(now);
        Node::new(
            party.id(),
            party.manifest.clone(),
            device,
            seq,
            peers,
            clock,
        )
        .err()
    };
    let own = || DeviceKey::from_bytes(&[0xA2; 32]);
    assert_eq!(node(own(), DAY), None);
    assert_eq!(node(b().device, DAY), Some(IdentityError::DeviceUnknown));
    let late = T0 + YEAR_HALF + 1;
    assert_eq!(node(own(), late), Some(IdentityError::DeviceInactive));
}

// ----------------------------------------------------------------- фреймы

#[tokio::test(start_paused = true)]
async fn requests_and_responses() {
    let (mut left, mut right) = pair(&a().node(), &b().node()).await;
    let none = Flags::empty();
    let get = FrameType::GetResource;
    let first = left.handle().request(get, none, b"one").await.unwrap();
    assert_eq!(first % 2, 1);
    let received = right.receive().await.unwrap();
    assert_eq!(text(&received), (get, first, b"one".to_vec()));

    let data = FrameType::DataResponse;
    let handle = right.handle().clone();
    handle.respond(first, data, none, b"1").await.unwrap();
    let received = left.receive().await.unwrap();
    assert_eq!(text(&received), (data, first, b"1".to_vec()));
    assert_eq!(received.frame().unwrap().header().flags, Flags::RESPONSE);

    let second = left.handle().request(get, none, b"").await.unwrap();
    assert_eq!(second, first.wrapping_add(2));
    let theirs = handle.request(get, none, b"").await.unwrap();
    assert_eq!(theirs % 2, 0);
    assert_eq!(text(&left.receive().await.unwrap()).1, theirs);

    right.receive().await.unwrap();
    let missing = ErrorCode::NotFound;
    handle.error(second, missing, "no").await.unwrap();
    let (typ, req_id, payload) = text(&left.receive().await.unwrap());
    assert_eq!((typ, req_id), (FrameType::Error, second));
    assert_eq!(
        ErrorMessage::parse(&payload),
        Some(ErrorMessage::new(missing, "no", second))
    );
}

/// Размеры вокруг границ записи, до самого большого фрейма.
#[tokio::test(start_paused = true)]
async fn frame_sizes() {
    let (left, mut right) = pair(&a().node(), &b().node()).await;
    let edge = MAX_RECORD_TEXT - 16;
    let max = MAX_PAYLOAD_LENGTH as usize;
    let sizes = [
        0,
        1,
        edge - 1,
        edge,
        edge + 1,
        2 * MAX_RECORD_TEXT - 16,
        max,
    ];
    let send = async {
        for size in sizes {
            let payload = vec![size as u8; size];
            let typ = FrameType::ChunkReq;
            left.handle()
                .request(typ, Flags::empty(), &payload)
                .await
                .unwrap();
        }
    };
    let receive = async {
        for size in sizes {
            let payload = text(&right.receive().await.unwrap()).2;
            assert!(payload.len() == size && payload.iter().all(|b| *b == size as u8));
        }
    };
    tokio::join!(send, receive);
    let too_large = vec![0; max + 1];
    let result = left
        .handle()
        .request(FrameType::ChunkReq, Flags::empty(), &too_large)
        .await;
    assert_eq!(
        result,
        Err(TransportError::Frame(FrameError::TooLarge(max + 1)))
    );
}

#[tokio::test(start_paused = true)]
async fn signed_frame_survives_the_trip() {
    let alice = a();
    let (left, mut right) = pair(&alice.node(), &b().node()).await;
    let payload = b"post";
    let build = |seq| {
        let header = Header {
            version: 1,
            typ: FrameType::MsgFeed,
            flags: Flags::HAS_SIGNATURE,
            ttl: 0,
            req_id: 0,
            seq,
            length: 4,
        };
        let signature = alice.key.sign_frame(&header, payload).unwrap();
        Frame::Signed {
            header,
            payload,
            signature,
        }
        .serialize()
    };
    left.handle().send(build).await.unwrap();
    let message = right.receive().await.unwrap();
    let Frame::Signed {
        header,
        payload,
        signature,
    } = message.frame().unwrap()
    else {
        panic!("not signed");
    };
    alice
        .id()
        .verify_frame(&header, payload, &signature)
        .unwrap();
}

#[tokio::test(start_paused = true)]
async fn refuses_to_send_what_the_peer_would_reject() {
    let (left, _right) = pair(&a().node(), &b().node()).await;
    let handle = left.handle();
    let mesh = |_| {
        let mut bytes = frame(0x20, 0x04, 1, 1, &[]);
        bytes[3] = 15;
        Ok(bytes)
    };
    assert_eq!(
        handle.send(mesh).await,
        Err(FrameError::VariantMismatch(0x04).into())
    );
    let unknown = handle.send(|_| Ok(frame(0x55, 0, 1, 1, &[]))).await;
    assert_eq!(unknown, Err(FrameError::UnknownType(0x55).into()));
    let trailing = handle
        .send(|_| Ok([frame(0x20, 0, 1, 1, &[]), vec![0]].concat()))
        .await;
    assert!(matches!(trailing, Err(TransportError::Frame(_))));
}

/// Ошибка в одном фрейме не рвёт сессию.
#[tokio::test(start_paused = true)]
async fn bad_frames_are_answered() {
    let (mut raw, mut session) = Raw::open(&b().node()).await;
    let mut mesh = frame(0x20, 0x04, 5, 90, &[]);
    mesh[3] = 1;
    let fragment = {
        let mut meta = vec![0, 0, 0, 1, 0, 0, 0, 1];
        meta.extend([0; 28]);
        meta.push(7);
        frame(0x20, 0x44, 5, 91, &meta)
    };
    let bad_fragment = frame(0x20, 0x44, 5, 89, &[0; 40]);
    let mut ttl = frame(0x20, 0, 5, 92, &[]);
    ttl[3] = 1;
    // Подпись заявлена при флаге, который с ней несовместим: 64 байта всё равно есть.
    let both = [frame(0x20, 0x0A, 5, 93, b"xy"), vec![0; 64]].concat();
    let long_unknown = frame(0x55, 0, 5, 94, &vec![0; 200_000]);
    let cases = [
        (long_unknown, 0x04),
        (frame(0x20, 0x80, 5, 95, &[]), 0x04),
        (both, 0x05),
        (mesh, 0x05),
        (fragment, 0x05),
        (bad_fragment, 0x05),
        (ttl, 0x05),
        (frame(0x20, 0x20, 5, 96, &[]), 0x05),
        // Плохие PING.
        (frame(0x01, 0, 5, 97, &[0; 8]), 0x05),
        (frame(0x01, 0x01, 5, 98, &[0; 9]), 0x05),
        (frame(0x02, 0, 5, 99, &[0; 8]), 0x05),
        // Адрес собеседника у этого потока неизвестен.
        (frame(0x01, 0, 5, 100, &[1, 0, 0, 0, 0, 0, 0, 0, 0]), 0x04),
        // Чётный REQ_ID — наш, инициатор им пользоваться не может.
        (frame(0x20, 0, 6, 101, &[]), 0x05),
    ];
    for (bytes, code) in cases {
        raw.send(&bytes).await;
        let req_id = u32::from(bytes[7]);
        assert_eq!(raw.error().await, (code, req_id), "{:02x?}", &bytes[..16]);
    }
    raw.check_alive(200).await;

    // REQ_ID пересланного сообщения выбирал автор.
    let feed = [frame(0x31, 0x08, 6, 102, b"p"), vec![0; 64]].concat();
    raw.send(&feed).await;
    assert_eq!(session.receive().await.unwrap().as_bytes(), feed);
}

/// Ответ ошибкой на ошибку зациклил бы два узла.
#[tokio::test(start_paused = true)]
async fn replies_are_never_answered_with_errors() {
    let (mut raw, mut session) = Raw::open(&b().node()).await;
    for bytes in [
        frame(0x55, 0x10, 5, 1, &[]),
        frame(0xFF, 0x80, 5, 2, &[]),
        frame(0xFF, 0, 5, 3, &[]),
        frame(0xFF, 0x01, 0, 4, &[1, 0, 0, 0, 0, 0, 0]),
        frame(0x02, 0x10, 5, 5, &[]),
        frame(0x02, 0x10, 5, 6, &[0; 8]),
        frame(0x01, 0x10, 5, 7, &[0; 9]),
        // Повтор SEQ в ответе.
        frame(0x23, 0x10, 5, 6, &[]),
    ] {
        raw.send(&bytes).await;
    }
    raw.check_alive(8).await;

    // `REQ_ID = 0` чётный, как у запросов этого узла, но это не запрос.
    let unsolicited = frame(0xFF, 0, 0, 9, &[7, 0, 0, 0, 0, 0, 0]);
    raw.send(&unsolicited).await;
    assert_eq!(session.receive().await.unwrap().as_bytes(), unsolicited);
    // После ERROR сессия продолжалась, поэтому он не причина разрыва.
    raw.check_alive(10).await;
    drop(raw);
    assert_eq!(session.receive().await, Err(TransportError::Disconnected));
}

#[tokio::test(start_paused = true)]
async fn seq_is_checked_across_sessions() {
    let node = b().node();
    let (mut raw, mut session) = Raw::open(&node).await;
    let data = |seq| frame(0x20, 0, 5, seq, &[]);
    raw.send(&data(2000)).await;
    session.receive().await.unwrap();
    raw.send(&data(2000)).await;
    assert_eq!(raw.error().await, (0x08, 5));

    let (mut second, _session) = Raw::open(&node).await;
    second.send(&data(2000)).await;
    assert_eq!(second.error().await, (0x08, 5));
    second.send(&data(976)).await;
    assert_eq!(second.error().await, (0x09, 5));

    // SEQ сообщения принадлежит автору, его проверит приложение.
    let feed = [frame(0x31, 0x08, 5, 2000, b"p"), vec![0; 64]].concat();
    raw.send(&feed).await;
    session.receive().await.unwrap();
}

/// Ошибки, после которых граница фрейма неизвестна.
#[tokio::test(start_paused = true)]
async fn fatal_errors_close_the_session() {
    let node = b().node();
    let mut version = frame(0x01, 0, 5, 1, &[0; 9]);
    version[0] = 2;
    let mut large = frame(0x20, 0, 5, 1, &[]);
    large[12..16].copy_from_slice(&(MAX_PAYLOAD_LENGTH + 1).to_be_bytes());
    let mut large_reply = large.clone();
    large_reply[2] = 0x10;
    let length = MAX_PAYLOAD_LENGTH + 1;
    let long = |extra: usize| [frame(0x20, 0, 5, 1, &[]), vec![0; extra]].concat();
    let mut short = frame(0x20, 0, 5, 1, &[0; 10]);
    short.pop();
    for (bytes, error, reported) in [
        (version, TransportError::Version(2), None),
        (
            large,
            TransportError::TooLarge { length, req_id: 5 },
            Some((0x06, 5)),
        ),
        (
            large_reply,
            TransportError::TooLarge { length, req_id: 0 },
            Some((0x06, 0)),
        ),
        (long(1), TransportError::Record, None),
        (vec![1; 15], TransportError::Record, None),
        (short, TransportError::Record, None),
    ] {
        let (mut raw, mut session) = Raw::open(&node).await;
        raw.send(&bytes).await;
        assert_eq!(session.receive().await, Err(error));
        if let Some(reported) = reported {
            assert_eq!(raw.error().await, reported);
        }
        assert_eq!(raw.receive().await, Err(TransportError::Disconnected));
    }

    // Вторая запись фрейма не той длины.
    let whole = frame(0x20, 0, 5, 1, &vec![0; MAX_RECORD_TEXT]);
    let (mut raw, mut session) = Raw::open(&node).await;
    raw.send(&whole[..MAX_RECORD_TEXT]).await;
    raw.send(&whole[MAX_RECORD_TEXT..][..15]).await;
    assert_eq!(session.receive().await, Err(TransportError::Record));

    // Подмена байта в шифротексте.
    let (mut raw, mut session) = Raw::open(&node).await;
    let mut record = Vec::new();
    let sender = &mut raw.noise.send;
    sender
        .frame(&mut record, &frame(0x20, 0, 5, 1, &[]))
        .await
        .unwrap();
    record[10] ^= 1;
    raw.stream.write_all(&record).await.unwrap();
    assert_eq!(session.receive().await, Err(TransportError::Noise));

    // Обрыв посреди записи и пустая запись.
    for (bytes, error) in [
        (&[0, 50, 1][..], io::ErrorKind::UnexpectedEof.into()),
        (&[0, 0][..], None),
    ] {
        let error = error.map_or(TransportError::Record, TransportError::Io);
        let (mut raw, mut session) = Raw::open(&node).await;
        raw.stream.write_all(bytes).await.unwrap();
        drop(raw);
        assert_eq!(session.receive().await, Err(error));
    }
}

// ---------------------------------------------------------------- таймеры

#[tokio::test(start_paused = true)]
async fn ping_measures_and_observes() {
    let (left, right) = pair(&a().node(), &b().node()).await;
    let reply = left.handle().ping(false).await.unwrap();
    assert_eq!(reply.observed, None);
    let reply = left.handle().ping(true).await.unwrap();
    assert_eq!(reply.observed, "192.0.2.7:4000".parse().ok());
    // У левого узла адреса собеседника нет.
    assert_eq!(
        right.handle().ping(true).await,
        Err(TransportError::NoReply)
    );
    assert!(right.handle().ping(false).await.is_ok());
}

/// Собеседник отвечает не тем `nonce` или не отвечает вовсе.
#[tokio::test(start_paused = true)]
async fn wrong_pong_is_not_accepted() {
    let (mut raw, session) = Raw::open(&b().node()).await;
    let answer = async {
        let mut seq = 0;
        for (delta, observed) in [(0, None), (1, None), (0, "192.0.2.1:1".parse().ok())] {
            let bytes = raw.receive().await.unwrap();
            let ping = Ping::parse(&bytes[16..]).unwrap();
            let nonce = ping.nonce.wrapping_add(delta);
            let req_id = u32::from_be_bytes(bytes[4..8].try_into().unwrap());
            assert_eq!(req_id % 2, 0);
            seq += 1;
            let pong = Pong { nonce, observed }.serialize();
            raw.send(&frame(0x02, 0x10, req_id, seq, &pong)).await;
        }
        raw
    };
    let ask = async {
        let first = session.handle().ping(false).await.is_ok();
        let second = session.handle().ping(false).await;
        let third = session.handle().ping(false).await;
        (first, second, third)
    };
    let (_raw, results) = tokio::join!(answer, ask);
    let error = Err(TransportError::NoReply);
    assert_eq!(results, (true, error.clone(), error.clone()));

    let start = Instant::now();
    assert_eq!(session.handle().ping(false).await, error);
    assert_eq!(start.elapsed(), Duration::from_secs(30));
    assert_eq!(session.handle().waiting_pings(), 0);
}

#[tokio::test(start_paused = true)]
async fn keepalive_holds_an_idle_session() {
    let (mut left, right) = pair(&a().node(), &b().node()).await;
    let idle = timeout(Duration::from_secs(3600), left.receive()).await;
    assert!(idle.is_err(), "{idle:?}");
    assert!(right.handle().ping(false).await.is_ok());
}

#[tokio::test(start_paused = true)]
async fn ping_every_30_seconds_then_timeout_at_90() {
    let (mut raw, mut session) = Raw::open(&b().node()).await;
    let start = Instant::now();
    for n in 1..=2 {
        let bytes = raw.receive().await.unwrap();
        assert_eq!(bytes[1], 0x01);
        assert_eq!(start.elapsed(), KEEPALIVE_INTERVAL * n);
    }
    // Нерабочий фрейм сессию не продлевает.
    raw.send(&frame(0x55, 0x10, 5, 1, &[])).await;
    assert_eq!(session.receive().await, Err(TransportError::SessionTimeout));
    assert_eq!(start.elapsed(), SESSION_TIMEOUT);
}

#[tokio::test(start_paused = true)]
async fn own_traffic_postpones_the_ping() {
    let (mut raw, session) = Raw::open(&b().node()).await;
    sleep(Duration::from_secs(20)).await;
    let get = FrameType::GetResource;
    session
        .handle()
        .request(get, Flags::empty(), &[])
        .await
        .unwrap();
    assert_eq!(raw.receive().await.unwrap()[1], 0x20);
    let start = Instant::now();
    assert_eq!(raw.receive().await.unwrap()[1], 0x01);
    assert_eq!(start.elapsed(), KEEPALIVE_INTERVAL);
}

#[tokio::test(start_paused = true)]
async fn slow_frame_times_out() {
    let (mut raw, mut session) = Raw::open(&b().node()).await;
    sleep(Duration::from_secs(50)).await;
    let start = Instant::now();
    // По байту раз в 5 секунд: данные идут, но фрейм не заканчивается.
    let drip = async {
        for byte in [0, 200, 1, 2, 3, 4, 5, 6, 7, 8] {
            raw.stream.write_all(&[byte]).await.unwrap();
            sleep(Duration::from_secs(5)).await;
        }
    };
    tokio::select! {
        () = drip => panic!("no timeout"),
        result = session.receive() => assert_eq!(result, Err(TransportError::FrameTimeout)),
    }
    assert_eq!(start.elapsed(), FRAME_TIMEOUT);
}

/// Отсчёт 30 секунд общий для всех записей фрейма.
#[tokio::test(start_paused = true)]
async fn frame_timeout_covers_every_record() {
    let (mut raw, mut session) = Raw::open(&b().node()).await;
    let start = Instant::now();
    let whole = frame(0x20, 0, 5, 1, &vec![0; 3 * MAX_RECORD_TEXT]);
    let drip = async {
        for record in whole.chunks(MAX_RECORD_TEXT) {
            raw.send(record).await;
            sleep(Duration::from_secs(16)).await;
        }
    };
    tokio::select! {
        () = drip => panic!("no timeout"),
        result = session.receive() => assert_eq!(result, Err(TransportError::FrameTimeout)),
    }
    assert_eq!(start.elapsed(), FRAME_TIMEOUT);
}

/// Сертификат истёк, а сессия всё ещё открыта.
#[tokio::test(start_paused = true)]
async fn expired_certificate_ends_the_session() {
    let time = Arc::new(AtomicU64::new(DAY));
    let (mut raw, mut session) = Raw::open(&b().node_at(time.clone())).await;
    time.store(T0 + YEAR_HALF + 1, Ordering::Relaxed);
    let start = Instant::now();
    let error = IdentityError::DeviceInactive.into();
    assert_eq!(session.receive().await, Err(error));
    assert_eq!(start.elapsed(), Duration::from_secs(30));
    // Перед ERROR мог уйти плановый PING.
    let mut last = raw.receive().await.unwrap();
    if last[1] == 0x01 {
        last = raw.receive().await.unwrap();
    }
    assert_eq!((last[1], last[16]), (0xFF, 0x07));
    assert_eq!(raw.receive().await, Err(TransportError::Disconnected));
}

/// Отзыв, полученный другим путём, закрывает сессию отозванного устройства.
#[tokio::test(start_paused = true)]
async fn revocation_ends_the_session() {
    let (alice, node) = (a(), b().node());
    let (mut left, mut right) = pair(&alice.node(), &node).await;
    node.peers()
        .update(&alice.id(), &alice.revoked(), Clock::Trusted(DAY))
        .unwrap();
    let error = IdentityError::DeviceRevoked.into();
    assert_eq!(right.receive().await, Err(error));
    left.receive().await.unwrap();
    let expected = ErrorMessage::new(ErrorCode::KeyRevoked, "", 0);
    assert_eq!(
        left.receive().await,
        Err(TransportError::Rejected(expected))
    );
}

// --------------------------------------------------------------- закрытие

#[tokio::test(start_paused = true)]
async fn close_delivers_the_queue() {
    let (left, mut right) = pair(&a().node(), &b().node()).await;
    let handle = left.handle().clone();
    let get = FrameType::GetResource;
    handle.request(get, Flags::empty(), b"last").await.unwrap();
    let start = Instant::now();
    left.close().await;
    // Собеседник видит конец потока и закрывает свою сторону сразу.
    assert_eq!(start.elapsed(), Duration::ZERO);
    assert_eq!(text(&right.receive().await.unwrap()).2, b"last");
    assert_eq!(right.receive().await, Err(TransportError::Disconnected));
    let late = handle.request(get, Flags::empty(), &[]).await;
    assert_eq!(late, Err(TransportError::Closed));
    assert_eq!(handle.ping(false).await, Err(TransportError::Closed));
}

/// Один фрейм ещё пишется, второй ждёт в очереди: `close` дошлёт оба.
#[tokio::test(start_paused = true)]
async fn close_flushes_a_busy_queue() {
    let (left, right) = duplex(1024);
    let (a, b) = (a().node(), b().node());
    let (left, right) = tokio::join!(a.connect_over(left, None, None), b.accept_over(right, None));
    let (left, mut right) = (left.unwrap(), right.unwrap());
    let send = async {
        for n in 1..=5 {
            left.handle()
                .request(FrameType::ChunkReq, Flags::empty(), &vec![n; 50_000])
                .await
                .unwrap();
        }
        left.close().await;
    };
    let receive = async {
        for n in 1..=5 {
            assert_eq!(text(&right.receive().await.unwrap()).2, vec![n; 50_000]);
        }
        right.receive().await
    };
    let ((), end) = tokio::join!(send, receive);
    assert_eq!(end, Err(TransportError::Disconnected));
}

/// Приложение долго не забирало фреймы. Это не тишина в канале: отсчёт 90
/// секунд начинается, когда чтение продолжилось.
#[tokio::test(start_paused = true)]
async fn slow_receiver_is_not_a_dead_peer() {
    let (mut raw, mut session) = Raw::open(&b().node()).await;
    for seq in 1..=2 {
        raw.send(&frame(0x20, 0, 5, seq, &[])).await;
    }
    sleep(Duration::from_secs(300)).await;
    session.receive().await.unwrap();
    session.receive().await.unwrap();
    let start = Instant::now();
    assert_eq!(session.receive().await, Err(TransportError::SessionTimeout));
    assert_eq!(start.elapsed(), SESSION_TIMEOUT);
}

/// Собеседник шлёт PING, но сам ничего не читает.
#[tokio::test(start_paused = true)]
async fn peer_that_never_reads_is_dropped() {
    let (mut raw, mut session) = Raw::open_with(&b().node(), 1024).await;
    let start = Instant::now();
    let big = vec![0; 100_000];
    let typ = FrameType::ChunkReq;
    let request = session.handle().request(typ, Flags::empty(), &big);
    request.await.unwrap();
    let pings = async {
        for seq in 1..=u32::MAX {
            raw.send(&frame(0x01, 0, 5, seq, &[0; 9])).await;
            sleep(Duration::from_secs(20)).await;
        }
    };
    tokio::select! {
        () = pings => unreachable!(),
        result = session.receive() => assert_eq!(result, Err(TransportError::SessionTimeout)),
    }
    assert_eq!(start.elapsed(), SESSION_TIMEOUT);
}

/// Входящее соединение не оставляет следа на диске, а исходящее оставляет.
#[tokio::test(start_paused = true)]
async fn only_the_caller_saves_a_watermark() {
    let saved = Arc::new(Mutex::new(Vec::new()));
    let node = |party: Party, name: &'static str| {
        let saved = saved.clone();
        let save = move |_: &IdentityPublicKey, _: &_| {
            lock(&saved).push(name);
            Ok(())
        };
        let (id, seq) = (party.id(), SeqCounter::new(|| Ok(1..1000)));
        let clock = || Clock::Trusted(DAY);
        let peers = Peers::new([], save);
        Node::new(id, party.manifest, party.device, seq, peers, clock).unwrap()
    };
    pair(&node(a(), "caller"), &node(b(), "callee")).await;
    assert_eq!(*lock(&saved), ["caller"]);
}

#[tokio::test(start_paused = true)]
async fn dropping_the_session_closes_it() {
    let (left, mut right) = pair(&a().node(), &b().node()).await;
    let _handle = left.handle().clone();
    drop(left);
    assert_eq!(right.receive().await, Err(TransportError::Disconnected));
}

/// Кто ждёт PONG, узнаёт об обрыве сразу.
#[tokio::test(start_paused = true)]
async fn ping_fails_when_the_session_dies() {
    let (raw, session) = Raw::open(&b().node()).await;
    let start = Instant::now();
    let kill = async {
        sleep(Duration::from_secs(1)).await;
        drop(raw);
    };
    let (result, ()) = tokio::join!(session.handle().ping(false), kill);
    assert_eq!(result, Err(TransportError::Disconnected));
    assert_eq!(start.elapsed(), Duration::from_secs(1));
}

/// Собеседник перестал читать: закрытие не зависает.
#[tokio::test(start_paused = true)]
async fn close_does_not_wait_forever() {
    let (left, right) = duplex(4096);
    let (node, alice) = (b().node(), a());
    let auth = alice.auth();
    let (_raw, session) = tokio::join!(
        Raw::connect(&alice, left, &auth),
        node.accept_over(right, None)
    );
    let session = session.unwrap();
    let typ = FrameType::ChunkReq;
    let big = vec![0; 100_000];
    session
        .handle()
        .request(typ, Flags::empty(), &big)
        .await
        .unwrap();
    let start = Instant::now();
    session.close().await;
    assert_eq!(start.elapsed(), Duration::from_secs(5));
}

/// Оба узла шлют PING, не дожидаясь ответов, через узкий канал.
#[tokio::test(start_paused = true)]
async fn mutual_flood_does_not_deadlock() {
    let (left, right) = duplex(256);
    let (a, b) = (a().node(), b().node());
    let (left, right) = tokio::join!(a.connect_over(left, None, None), b.accept_over(right, None));
    let (left, right) = (left.unwrap(), right.unwrap());
    let flood = |handle: SessionHandle| async move {
        for n in 0..2000u32 {
            let nonce = [&[0][..], &u64::from(n).to_be_bytes()].concat();
            handle
                .request(FrameType::Ping, Flags::empty(), &nonce)
                .await
                .unwrap();
        }
    };
    tokio::join!(flood(left.handle().clone()), flood(right.handle().clone()));
    assert!(left.handle().ping(false).await.is_ok());
}

/// Состояние SEQ не сохранилось: отправлять дальше нельзя.
#[tokio::test(start_paused = true)]
async fn lost_seq_storage_stops_sending() {
    let party = a();
    let seq = SeqCounter::new(|| Err(io::ErrorKind::StorageFull.into()));
    let peers = Peers::new([], |_, _| Ok(()));
    let node = Node::new(
        party.id(),
        party.manifest.clone(),
        a().device,
        seq,
        peers,
        || Clock::Trusted(DAY),
    );
    // HELLO — первый фрейм инициатора: без SEQ сессия не начнётся вовсе.
    let (left, right) = duplex(1 << 16);
    let bob = b().node();
    let node = node.unwrap();
    let (result, _) = tokio::join!(
        node.connect_over(left, None, Some(bob.identity())),
        bob.accept_over(right, None)
    );
    let error = TransportError::State(io::ErrorKind::StorageFull);
    assert_eq!(result.err(), Some(error));
}

#[tokio::test(start_paused = true)]
async fn unsaved_watermark_fails_the_connection() {
    let party = a();
    let peers = Peers::new([], |_, _| Err(io::ErrorKind::StorageFull.into()));
    let seq = SeqCounter::new(|| Ok(1..1000));
    let clock = || Clock::Trusted(DAY);
    let node = Node::new(
        party.id(),
        party.manifest.clone(),
        a().device,
        seq,
        peers,
        clock,
    );
    let (left, right) = duplex(1 << 16);
    let (bob, id) = (b().node(), b().id());
    let node = node.unwrap();
    let (result, _) = tokio::join!(
        node.connect_over(left, None, Some(&id)),
        bob.accept_over(right, None)
    );
    let error = TransportError::State(io::ErrorKind::StorageFull);
    assert_eq!(result.err(), Some(error));
}

/// Старый манифест при уже известном новом: решает новый (§6.3).
#[tokio::test(start_paused = true)]
async fn stale_manifest_in_the_handshake() {
    let (alice, bob, node) = (a(), b(), a().node());
    let first = IdentityManifest::first(T0, vec![bob.cert]);
    let next = first.next(T0 + 1).unwrap().sign(&bob.key).unwrap();
    let clock = Clock::Trusted(DAY);
    node.peers().update(&bob.id(), &next, clock).unwrap();
    pair(&node, &bob.node()).await;

    let fork = IdentityManifest::first(T0 + 2, vec![bob.cert]);
    let forked = alice.node();
    forked
        .peers()
        .update(&bob.id(), &fork.sign(&bob.key).unwrap(), clock)
        .unwrap();
    let (left, right) = duplex(1 << 16);
    let (id, bob) = (bob.id(), bob.node());
    let (result, _) = tokio::join!(
        forked.connect_over(left, None, Some(&id)),
        bob.accept_over(right, None)
    );
    let error = IdentityError::from(ChainError::ForkDetected);
    assert_eq!(result.err(), Some(error.into()));
}

// --------------------------------------------------------- настоящий TCP

#[tokio::test]
async fn over_tcp() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (a, b) = (a().node(), b().node());
    let server = async {
        let (stream, _) = listener.accept().await.unwrap();
        b.accept(stream).await.unwrap()
    };
    let (left, mut right) = tokio::join!(a.connect(addr, Some(b.identity())), server);
    let left = left.unwrap();
    assert_eq!(left.handle().remote_addr(), Some(addr));
    let reply = left.handle().ping(true).await.unwrap();
    assert_eq!(reply.observed, right.handle().remote_addr());

    let payload = vec![7; 3_000_000];
    let send = left
        .handle()
        .request(FrameType::ChunkReq, Flags::empty(), &payload);
    let (sent, received) = tokio::join!(send, right.receive());
    sent.unwrap();
    assert_eq!(text(&received.unwrap()).2, payload);
    left.close().await;
    assert_eq!(right.receive().await, Err(TransportError::Disconnected));

    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = closed.local_addr().unwrap();
    drop(closed);
    let refused = TransportError::Io(io::ErrorKind::ConnectionRefused);
    assert_eq!(a.connect(addr, None).await.err(), Some(refused));
}

/// `.invalid` не существует никогда (RFC 2606).
#[tokio::test]
async fn unknown_host_is_named() {
    let node = a().node();
    for host in ["nosuch.invalid:7777", "nosuch.invalid"] {
        let error = node.connect(host, None).await.err();
        assert_eq!(error, Some(TransportError::HostNotFound), "{host}");
    }
}

/// ERROR доходит, хотя собеседник в это время шлёт свои данные. Если закрыть
/// сокет, не дочитав их, TCP ответил бы RST и ERROR мог бы пропасть.
#[tokio::test]
async fn refusal_over_tcp_is_not_lost() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (alice, bob) = (a(), b().node());
    bob.peers()
        .update(&alice.id(), &alice.revoked(), Clock::Trusted(DAY))
        .unwrap();
    let node = alice.node();
    let server = async {
        let (stream, _) = listener.accept().await.unwrap();
        bob.accept(stream).await.err()
    };
    let client = async {
        let mut session = node.connect(addr, None).await.unwrap();
        let typ = FrameType::ChunkReq;
        let big = vec![0; 4_000_000];
        let _ = session.handle().request(typ, Flags::empty(), &big).await;
        let first = text(&session.receive().await.unwrap());
        (first.0, first.2[0], session.receive().await)
    };
    let (refused, (typ, code, end)) = tokio::join!(server, client);
    assert_eq!(refused, Some(IdentityError::DeviceRevoked.into()));
    assert_eq!((typ, code), (FrameType::Error, 0x0A));
    assert!(matches!(end, Err(TransportError::Rejected(_))), "{end:?}");
}

/// То же для ERROR посреди работающей сессии.
#[tokio::test]
async fn last_error_over_tcp_is_not_lost() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stream = TcpStream::connect(listener.local_addr().unwrap());
    let ((accepted, _), stream) = tokio::try_join!(listener.accept(), stream).unwrap();
    let (alice, auth, bob) = (a(), a().auth(), b().node());
    let (mut raw, session) =
        tokio::join!(Raw::connect(&alice, stream, &auth), bob.accept(accepted));
    let mut session = session.unwrap();
    let mut large = frame(0x20, 0, 5, 1, &[]);
    large[12..16].copy_from_slice(&u32::MAX.to_be_bytes());
    raw.send(&large).await;
    raw.stream.write_all(&vec![0; 4_000_000]).await.unwrap();
    assert!(session.receive().await.is_err());
    sleep(Duration::from_millis(200)).await;
    assert_eq!(raw.error().await, (0x06, 5));
}

/// Одновременные отправители не портят поток и не теряют фреймов.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_senders() {
    let (left, mut right) = pair(&a().node(), &b().node()).await;
    let seen = Arc::new(Mutex::new(Vec::new()));
    for task in 0..8u8 {
        let handle = left.handle().clone();
        tokio::spawn(async move {
            for n in 0..50 {
                let payload = vec![task; 1000 * n];
                let typ = FrameType::ChunkReq;
                handle.request(typ, Flags::empty(), &payload).await.unwrap();
            }
        });
    }
    for _ in 0..400 {
        let payload = text(&right.receive().await.unwrap()).2;
        assert!(payload.windows(2).all(|w| w[0] == w[1]));
        lock(&seen).push(payload.len());
    }
    let expected: usize = (0..50).map(|n| 1000 * n * 8).sum();
    assert_eq!(lock(&seen).iter().sum::<usize>(), expected);
}

/// Ждёт, пока обе стороны договорятся HELLO.
async fn await_hello(left: &Session, right: &Session) -> (Negotiated, Negotiated) {
    for _ in 0..1000 {
        if let (Some(a), Some(b)) = (left.handle().negotiated(), right.handle().negotiated()) {
            return (a, b);
        }
        sleep(Duration::from_millis(1)).await;
    }
    panic!("HELLO not negotiated");
}

#[tokio::test(start_paused = true)]
async fn hello_agreed_between_nodes() {
    let (mut left, mut right) = pair(&a().node(), &b().node()).await;
    let (a, b) = await_hello(&left, &right).await;
    let expected = Negotiated {
        minor: 1,
        features: FEATURE_PARALLEL_STREAMS | FEATURE_PUSH_SUBSCRIBE,
    };
    assert_eq!(a, expected);
    assert_eq!(b, expected);
    // HELLO не дошёл до приложения: следующий кадр — обычный запрос.
    left.handle()
        .request(FrameType::GetResource, Flags::empty(), &[])
        .await
        .unwrap();
    let (typ, _, _) = text(&right.receive().await.unwrap());
    assert_eq!(typ, FrameType::GetResource);
    // Второй HELLO в согласованной сессии — ошибка, но сессия продолжается.
    left.handle()
        .request(FrameType::Hello, Flags::empty(), &Hello::ours().serialize())
        .await
        .unwrap();
    let (typ, _, payload) = text(&left.receive().await.unwrap());
    assert_eq!(typ, FrameType::Error);
    assert_eq!(ErrorMessage::parse(&payload).unwrap().code, 0x05);
}

#[tokio::test(start_paused = true)]
async fn hello_absent_means_baseline() {
    let (mut raw, mut session) = Raw::open(&b().node()).await;
    // Первый кадр — обычный запрос, без HELLO: собеседник старой версии.
    raw.send(&frame(0x20, 0, 1, 1, &[])).await;
    let (typ, _, _) = text(&session.receive().await.unwrap());
    assert_eq!(typ, FrameType::GetResource);
    assert_eq!(session.handle().negotiated(), Some(Negotiated::BASELINE));
}

/// Собеседник-отвечающий заданной версии: читает HELLO и отвечает ошибкой `code`.
async fn fake_responder(
    party: &Party,
    mut stream: DuplexStream,
    code: ErrorCode,
) -> Raw<DuplexStream> {
    let mut hs = Handshake::new(&party.device, false).unwrap();
    hs.receive(&mut stream, 0).await.unwrap();
    hs.send(&mut stream, &party.auth()).await.unwrap();
    hs.receive(&mut stream, MAX_AUTH).await.unwrap();
    let mut raw = Raw {
        stream,
        noise: hs.finish().unwrap(),
    };
    let hello = raw.receive().await.unwrap();
    let req_id = match Frame::parse(&hello).unwrap() {
        Frame::Plain { header, payload } => {
            assert_eq!(header.typ, FrameType::Hello);
            assert!(!header.flags.contains(Flags::RESPONSE));
            assert_eq!(Hello::parse(payload), Some(Hello::ours()));
            header.req_id
        }
        other => panic!("{other:?}"),
    };
    let error = ErrorMessage::new(code, "", req_id).serialize();
    raw.send(&frame(0xFF, 0x10, req_id, 1, &error)).await;
    raw
}

#[tokio::test(start_paused = true)]
async fn hello_refused_means_baseline() {
    let alice = a();
    let bob = b();
    let (left, right) = duplex(1 << 16);
    let fake = fake_responder(&bob, right, ErrorCode::NotSupported);
    let node = alice.node();
    let id = bob.id();
    let (session, mut raw) = tokio::join!(node.connect_over(left, None, Some(&id)), fake);
    let session = session.unwrap();
    for _ in 0..1000 {
        if session.handle().negotiated() == Some(Negotiated::BASELINE) {
            break;
        }
        sleep(Duration::from_millis(1)).await;
    }
    assert_eq!(session.handle().negotiated(), Some(Negotiated::BASELINE));
    // Сессия жива по правилам v1.0: запрос уходит следующим кадром.
    session
        .handle()
        .request(FrameType::GetResource, Flags::empty(), &[])
        .await
        .unwrap();
    let next = raw.receive().await.unwrap();
    assert_eq!(next[1], 0x20);
}

#[tokio::test(start_paused = true)]
async fn hello_version_rejected_closes_the_session() {
    let alice = a();
    let bob = b();
    let (left, right) = duplex(1 << 16);
    let fake = fake_responder(&bob, right, ErrorCode::VersionUnsupported);
    let node = alice.node();
    let id = bob.id();
    let (session, _raw) = tokio::join!(node.connect_over(left, None, Some(&id)), fake);
    let mut session = session.unwrap();
    assert!(session.receive().await.is_err());
}

#[tokio::test(start_paused = true)]
async fn hello_incompatible_version_closes_the_session() {
    let (mut raw, mut session) = Raw::open(&b().node()).await;
    let alien = Hello {
        min_version: 2,
        max_version: 2,
        features: 0,
    };
    raw.send(&frame(0x03, 0, 1, 1, &alien.serialize())).await;
    assert_eq!(raw.error().await, (0x13, 1));
    assert!(session.receive().await.is_err());
}

#[tokio::test(start_paused = true)]
async fn hello_compressed_is_bad_request() {
    let (mut raw, mut session) = Raw::open(&b().node()).await;
    // HELLO со сжатием не принимается (§6.3), но сессия этим не кончается.
    raw.send(&frame(0x03, 0x01, 1, 1, &Hello::ours().serialize()))
        .await;
    assert_eq!(raw.error().await, (0x05, 1));
    raw.send(&frame(0x20, 0, 1, 2, &[])).await;
    let (typ, _, _) = text(&session.receive().await.unwrap());
    assert_eq!(typ, FrameType::GetResource);
    assert_eq!(session.handle().negotiated(), Some(Negotiated::BASELINE));
}
