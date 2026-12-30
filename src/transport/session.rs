// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 rydin647

//! Работающая сессия: одна задача tokio, в ней три цикла — чтение, запись и
//! перепроверка собеседника.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::pin::pin;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use tokio::io::{split, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::time::{sleep, sleep_until, timeout, Instant};

use super::noise::{Noise, Received, Receiver, Sender};
use super::{Node, TransportError, KEEPALIVE_INTERVAL, SESSION_TIMEOUT};
use crate::control::{ErrorCode, ErrorMessage, Hello, Negotiated, Ping, Pong};
use crate::crypto::{random, IdentityPublicKey};
use crate::frame::{Flags, Frame, FrameError, FrameType, Header, PROTOCOL_VERSION};
use crate::peers::{lock, Remote};

/// Номер сессии в этом процессе: покойным подпискам нужно узнавать свои записи.
static NEXT_SESSION_ID: AtomicU64 = AtomicU64::new(1);

/// Как часто сверять сертификат собеседника (§6.11).
const RECHECK_INTERVAL: Duration = Duration::from_secs(30);
const REPLY_TIMEOUT: Duration = Duration::from_secs(30);
/// Сколько ждать отправки последних фреймов при закрытии.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(5);
/// Один фрейм бывает размером 16 MiB, а собеседник может быть кем угодно.
const QUEUE: usize = 1;
/// Ответы самого транспорта: `PONG` и `ERROR`. Они маленькие.
const CONTROL_QUEUE: usize = 32;

/// Принятый фрейм.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message(Vec<u8>);

impl Message {
    /// Подпись или AEAD-тег ещё не проверены.
    pub fn frame(&self) -> Result<Frame<'_>, FrameError> {
        Frame::parse(&self.0)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// Ответ на [`SessionHandle::ping`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reply {
    pub round_trip: Duration,
    /// Наш адрес, каким его видит собеседник. Ему решать, говорить ли правду.
    pub observed: Option<SocketAddr>,
}

/// Открытая сессия. Закрывается вместе с этим значением, даже если остались
/// копии [`SessionHandle`].
pub struct Session {
    handle: SessionHandle,
    incoming: mpsc::Receiver<Message>,
    task: JoinHandle<()>,
}

/// Отправляющая сторона сессии. Дешёвая копия для других задач.
#[derive(Clone)]
pub struct SessionHandle {
    link: Arc<Link>,
    frames: mpsc::Sender<Vec<u8>>,
}

impl SessionHandle {
    /// Уникален среди сессий этого процесса за всё его время.
    pub fn id(&self) -> u64 {
        self.link.id
    }

    /// Хэш рукопожатия Noise этой сессии — вход ключей ZeroStream.
    pub fn handshake_hash(&self) -> [u8; 32] {
        self.link.handshake_hash
    }

    /// Эта сторона открывала сессию (инициатор Noise_XX/HELLO).
    pub fn initiator(&self) -> bool {
        self.link.initiator
    }
}

/// Договорённость HELLO (§6.3): ещё не решено, решено или общей версии нет.
#[derive(Clone, Copy)]
enum NegState {
    Undecided,
    Agreed(Negotiated),
    Rejected,
}

/// Общее для трёх циклов и всех [`SessionHandle`].
struct Link {
    id: u64,
    node: Arc<Node>,
    remote: Remote,
    addr: Option<SocketAddr>,
    initiator: bool,
    /// Хэш рукопожатия Noise этой сессии (для ZeroStream).
    handshake_hash: [u8; 32],
    /// Следующий `REQ_ID`, шаг 2 (§4.7).
    next_req_id: AtomicU32,
    /// Кто ждёт `PONG`: `REQ_ID` → адресат.
    pings: Mutex<HashMap<u32, oneshot::Sender<Pong>>>,
    /// Результат HELLO: `None` в [`SessionHandle::negotiated`] — ещё не решено.
    negotiated: Mutex<NegState>,
    /// `REQ_ID` нашего HELLO у инициатора: по нему узнаётся отказ v1.0-у peer'а.
    hello_req_id: Option<u32>,
    control: mpsc::Sender<Control>,
    reason: OnceLock<TransportError>,
}

enum Control {
    Pong(u32, Pong),
    Hello(u32, Hello),
    Error(ErrorMessage),
    /// Последний фрейм сессии. `None`: дослать очередь и закрыть.
    Finish(Option<ErrorMessage>),
}

impl Session {
    pub(super) fn start(
        node: Arc<Node>,
        stream: impl AsyncRead + AsyncWrite + Send + 'static,
        noise: Noise,
        remote: Remote,
        addr: Option<SocketAddr>,
        initiator: bool,
    ) -> Result<Self, TransportError> {
        let offset = u32::from_be_bytes(*random()?);
        let (control, control_queue) = mpsc::channel(CONTROL_QUEUE);
        let (frames, frame_queue) = mpsc::channel(QUEUE);
        let (deliver, incoming) = mpsc::channel(QUEUE);
        let first = offset & !1 | u32::from(initiator);
        let link = Arc::new(Link {
            id: NEXT_SESSION_ID.fetch_add(1, Ordering::Relaxed),
            node,
            remote,
            addr,
            initiator,
            handshake_hash: noise.handshake_hash(),
            next_req_id: AtomicU32::new(first),
            pings: Mutex::default(),
            negotiated: Mutex::new(NegState::Undecided),
            hello_req_id: initiator.then_some(first),
            control,
            reason: OnceLock::new(),
        });
        // HELLO — первый фрейм инициатора (§6.3): он уже в очереди раньше
        // любого фрейма приложения, которое ещё не получило сессию.
        if initiator {
            let frame = plain(
                FrameType::Hello,
                Flags::empty(),
                first,
                link.node.next_seq()?,
                &Hello::ours().serialize(),
            )?;
            frames.try_send(frame).map_err(|_| TransportError::Closed)?;
        }
        let queues = (control_queue, frame_queue);
        let task = tokio::spawn(link.clone().run(stream, noise, queues, deliver));
        Ok(Self {
            handle: SessionHandle { link, frames },
            incoming,
            task,
        })
    }

    pub fn handle(&self) -> &SessionHandle {
        &self.handle
    }

    /// Следующий фрейм собеседника, кроме `PING` и `PONG`: на них сессия
    /// отвечает сама. Ошибка означает, что сессия закончилась.
    ///
    /// На запрос без ответа собеседник вправе ждать, поэтому на незнакомые
    /// отвечайте [`SessionHandle::error`]. Пока фрейм не забран, следующий не
    /// читается: так медленный получатель притормаживает отправителя.
    pub async fn receive(&mut self) -> Result<Message, TransportError> {
        self.incoming
            .recv()
            .await
            .ok_or_else(|| self.handle.link.reason())
    }

    /// Досылает очередь и закрывает соединение.
    pub async fn close(mut self) {
        self.incoming.close();
        // Ошибка здесь — паника задачи, соединение тогда уже закрыто.
        let _ = self.task.await;
    }
}

impl SessionHandle {
    /// Наш узел.
    pub fn node(&self) -> &Arc<Node> {
        &self.link.node
    }

    pub fn identity(&self) -> &IdentityPublicKey {
        self.link.remote.identity()
    }

    pub fn device(&self) -> &[u8; 32] {
        &self.link.remote.device
    }

    pub fn remote_addr(&self) -> Option<SocketAddr> {
        self.link.addr
    }

    /// Что согласовано HELLO (§6.3): `minor = 0` — собеседник без HELLO (v1.0).
    /// `None` — собеседник пока ничего не прислал и решения ещё нет.
    pub fn negotiated(&self) -> Option<Negotiated> {
        self.link.negotiation()
    }

    /// Отправляет запрос без подписи и возвращает его `REQ_ID`. Ответы придут в
    /// [`Session::receive`] с тем же `REQ_ID`.
    pub async fn request(
        &self,
        typ: FrameType,
        flags: Flags,
        payload: &[u8],
    ) -> Result<u32, TransportError> {
        let req_id = self.link.next_req_id();
        self.send(|seq| plain(typ, flags, req_id, seq, payload))
            .await?;
        Ok(req_id)
    }

    /// Отвечает на запрос. Флаг `RESPONSE` добавится сам.
    pub async fn respond(
        &self,
        req_id: u32,
        typ: FrameType,
        flags: Flags,
        payload: &[u8],
    ) -> Result<(), TransportError> {
        self.send(|seq| plain(typ, flags | Flags::RESPONSE, req_id, seq, payload))
            .await
    }

    pub async fn error(
        &self,
        req_id: u32,
        code: ErrorCode,
        message: &str,
    ) -> Result<(), TransportError> {
        let message = ErrorMessage::new(code, message, req_id);
        self.send(|seq| error_frame(&message, seq)).await
    }

    /// Отправляет готовый фрейм: подписанный, зашифрованный или чужой.
    ///
    /// `build` получает SEQ, потому что его защищают подпись и AEAD. Для
    /// пересылки чужого фрейма верните его байты, не глядя на SEQ. Номер выдаётся,
    /// когда в очереди есть место, поэтому застрявшая сессия не держит старых.
    pub async fn send(
        &self,
        build: impl FnOnce(u32) -> Result<Vec<u8>, FrameError>,
    ) -> Result<(), TransportError> {
        let slot = self.frames.reserve().await;
        let slot = slot.map_err(|_| self.link.reason())?;
        let frame = build(self.link.node.next_seq()?)?;
        let flags = Frame::parse(&frame)?.header().flags;
        if flags.intersects(MESH_ONLY) {
            return Err(FrameError::VariantMismatch(flags.bits()).into());
        }
        slot.send(frame);
        Ok(())
    }

    /// Проверяет связь. С `observe` собеседник назовёт адрес, с которого нас
    /// видит (§6.5).
    pub async fn ping(&self, observe: bool) -> Result<Reply, TransportError> {
        let nonce = u64::from_be_bytes(*random()?);
        let req_id = self.link.next_req_id();
        let (sender, pong) = oneshot::channel();
        lock(&self.link.pings).insert(req_id, sender);
        // Удаляет запись и тогда, когда вызывающий бросил этот future.
        let _cleanup = Waiting(&self.link, req_id);

        let payload = Ping { nonce, observe }.serialize();
        let started = Instant::now();
        let exchange = async {
            self.send(|seq| plain(FrameType::Ping, Flags::empty(), req_id, seq, &payload))
                .await?;
            pong.await.map_err(|_| self.link.reason())
        };
        let pong = timeout(REPLY_TIMEOUT, exchange)
            .await
            .map_err(|_| TransportError::NoReply)??;
        if pong.nonce != nonce || pong.observed.is_some() != observe {
            return Err(TransportError::NoReply);
        }
        Ok(Reply {
            round_trip: started.elapsed(),
            observed: pong.observed,
        })
    }
}

#[cfg(test)]
impl SessionHandle {
    pub(super) fn waiting_pings(&self) -> usize {
        lock(&self.link.pings).len()
    }
}

struct Waiting<'a>(&'a Link, u32);

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        lock(&self.0.pings).remove(&self.1);
    }
}

/// Флаги, которым нечего делать в TCP (§6.3).
const MESH_ONLY: Flags = Flags::MESH_TRANSIT.union(Flags::FRAGMENTED);

impl Link {
    async fn run(
        self: Arc<Self>,
        stream: impl AsyncRead + AsyncWrite,
        noise: Noise,
        (control, frames): (mpsc::Receiver<Control>, mpsc::Receiver<Vec<u8>>),
        deliver: mpsc::Sender<Message>,
    ) {
        let (mut input, output) = split(stream);
        let mut write = pin!(self.write(output, noise.send, control, frames));
        let (reason, can_write) = tokio::select! {
            error = &mut write => (error, false),
            error = self.read(&mut input, noise.receive, &deliver) => (error, true),
            error = self.watch() => (error, true),
            () = deliver.closed() => (TransportError::Closed, true),
        };
        let last = reason.report();
        let finish = can_write && (last.is_some() || reason == TransportError::Closed);
        // Причина — раньше, чем её начнут спрашивать.
        let _ = self.reason.set(reason);
        lock(&self.pings).clear();
        drop(deliver);
        if finish && self.control.try_send(Control::Finish(last)).is_ok() {
            let _ = timeout(CLOSE_TIMEOUT, async {
                write.await;
                drain(&mut input).await;
            })
            .await;
        }
    }

    async fn read(
        &self,
        input: &mut (impl AsyncRead + Unpin),
        mut noise: Receiver,
        deliver: &mpsc::Sender<Message>,
    ) -> TransportError {
        // Последний ERROR, если после него ничего не приходило.
        let mut last_error = None;
        let mut deadline = Instant::now() + SESSION_TIMEOUT;
        loop {
            let (error, req_id, is_reply, typ) = match noise.frame(input, deadline).await {
                Ok(Received::Frame(bytes)) => {
                    let message = Message(bytes);
                    let (header, result) = match message.frame() {
                        Ok(frame) => (*frame.header(), self.handle(&frame)),
                        Err(error) => return error.into(),
                    };
                    match result {
                        Ok(Handled::Done) => {
                            last_error = None;
                            deadline = Instant::now() + SESSION_TIMEOUT;
                            continue;
                        }
                        Ok(Handled::Deliver(error)) => {
                            last_error = error;
                            if deliver.send(message).await.is_err() {
                                return TransportError::Closed;
                            }
                            // Время, пока получатель был занят, не в счёт.
                            deadline = Instant::now() + SESSION_TIMEOUT;
                            continue;
                        }
                        Err(code) => {
                            let is_reply = header.typ == FrameType::Error
                                || header.flags.contains(Flags::RESPONSE);
                            (code, header.req_id, is_reply, header.typ)
                        }
                    }
                }
                Ok(Received::Invalid {
                    error,
                    req_id,
                    is_reply,
                }) => (error.into(), req_id, is_reply, FrameType::Error),
                Err(error @ (TransportError::Disconnected | TransportError::Io(_))) => {
                    return last_error.map_or(error, TransportError::Rejected);
                }
                Err(error) => return error,
            };
            last_error = None;
            // Общей minor-версии нет (§6.3): отвечающий прощается ошибкой 0x13,
            // инициатор просто закрывается.
            if error == ErrorCode::VersionUnsupported {
                if typ == FrameType::Hello {
                    self.reply(Control::Finish(Some(ErrorMessage::new(error, "", req_id))));
                }
                return TransportError::Closed;
            }
            if !is_reply {
                self.reply(Control::Error(ErrorMessage::new(error, "", req_id)));
            }
        }
    }

    /// Проверяет фрейм по правилам §6.3 и отвечает на управляющие.
    fn handle(&self, frame: &Frame) -> Result<Handled, ErrorCode> {
        let header = frame.header();
        let response = header.flags.contains(Flags::RESPONSE);
        if header.flags.intersects(MESH_ONLY) {
            return Err(ErrorCode::BadRequest);
        }
        // Заголовок этих двух составил автор, а не собеседник.
        if !matches!(header.typ, FrameType::MsgPrivate | FrameType::MsgFeed) {
            // Запросы инициатора нечётные.
            let ours = (header.req_id % 2 == 1) == self.initiator;
            if ours && !response && header.typ != FrameType::Error {
                return Err(ErrorCode::BadRequest);
            }
            lock(&self.remote.window).accept(header.seq)?;
        }

        let payload = match (header.typ, frame) {
            (
                FrameType::Ping | FrameType::Pong | FrameType::Hello | FrameType::Error,
                Frame::Plain { payload, .. },
            ) if !header.flags.contains(Flags::COMPRESSED) => *payload,
            (FrameType::Ping | FrameType::Pong | FrameType::Hello | FrameType::Error, _) => {
                return Err(ErrorCode::BadRequest)
            }
            _ => {
                // Обычный фрейм первым: собеседник HELLO не шлёт, он v1.0 (§6.3).
                self.baseline();
                return Ok(Handled::Deliver(None));
            }
        };
        match header.typ {
            FrameType::Ping if !response => {
                self.baseline();
                let ping = Ping::parse(payload).ok_or(ErrorCode::BadRequest)?;
                let observed = self.addr.filter(|_| ping.observe);
                if ping.observe && observed.is_none() {
                    return Err(ErrorCode::NotSupported);
                }
                let nonce = ping.nonce;
                self.reply(Control::Pong(header.req_id, Pong { nonce, observed }));
                Ok(Handled::Done)
            }
            FrameType::Pong if response => {
                self.baseline();
                let pong = Pong::parse(payload).ok_or(ErrorCode::BadRequest)?;
                if let Some(waiting) = lock(&self.pings).remove(&header.req_id) {
                    // Вызывающий мог уже перестать ждать.
                    let _ = waiting.send(pong);
                }
                Ok(Handled::Done)
            }
            FrameType::Error => {
                let error = ErrorMessage::parse(payload).ok_or(ErrorCode::BadRequest)?;
                if self.initiator
                    && self.hello_req_id == Some(error.related_req_id)
                    && matches!(*lock(&self.negotiated), NegState::Undecided)
                {
                    // v1.0-собеседник: HELLO для него незнакомый TYPE (§6.3).
                    if error.code == ErrorCode::NotSupported as u8 {
                        *lock(&self.negotiated) = NegState::Agreed(Negotiated::BASELINE);
                        return Ok(Handled::Done);
                    }
                    if error.code == ErrorCode::VersionUnsupported as u8 {
                        *lock(&self.negotiated) = NegState::Rejected;
                        return Err(ErrorCode::VersionUnsupported);
                    }
                }
                self.baseline();
                Ok(Handled::Deliver(Some(error)))
            }
            FrameType::Hello => {
                let hello = Hello::parse(payload).ok_or(ErrorCode::BadRequest)?;
                let mut state = lock(&self.negotiated);
                // HELLO уместен только первым фреймом и только в своей роли:
                // инициатор ждёт ответ, отвечающий — запрос (§6.3).
                if !matches!(*state, NegState::Undecided) || self.initiator != response {
                    return Err(ErrorCode::BadRequest);
                }
                match hello.negotiate() {
                    Ok(negotiated) => {
                        *state = NegState::Agreed(negotiated);
                        if !self.initiator {
                            // Очередь контроля в записи идёт первой, поэтому
                            // ответ уйдёт раньше прочих фреймов отвечающего.
                            self.reply(Control::Hello(header.req_id, Hello::ours()));
                        }
                        Ok(Handled::Done)
                    }
                    Err(code) => {
                        *state = NegState::Rejected;
                        Err(code)
                    }
                }
            }
            _ => Err(ErrorCode::BadRequest),
        }
    }

    /// Не ждёт места в очереди. Иначе два узла, которые только шлют и не
    /// читают, остановили бы друг друга навсегда.
    fn reply(&self, control: Control) {
        let _ = self.control.try_send(control);
    }

    async fn write(
        &self,
        mut output: impl AsyncWrite + Unpin,
        mut noise: Sender,
        mut control: mpsc::Receiver<Control>,
        mut frames: mpsc::Receiver<Vec<u8>>,
    ) -> TransportError {
        let error: Result<(), TransportError> = async {
            let mut keepalive = Instant::now() + KEEPALIVE_INTERVAL;
            let finish = loop {
                let frame = tokio::select! {
                    biased;
                    Some(control) = control.recv() => match control {
                        Control::Pong(req_id, pong) => {
                            let seq = self.node.next_seq()?;
                            let payload = pong.serialize();
                            plain(FrameType::Pong, Flags::RESPONSE, req_id, seq, &payload)?
                        }
                        Control::Hello(req_id, hello) => {
                            let seq = self.node.next_seq()?;
                            let payload = hello.serialize();
                            plain(FrameType::Hello, Flags::RESPONSE, req_id, seq, &payload)?
                        }
                        Control::Error(message) => error_frame(&message, self.node.next_seq()?)?,
                        Control::Finish(message) => break message,
                    },
                    Some(frame) = frames.recv() => frame,
                    () = sleep_until(keepalive) => {
                        let ping = Ping { nonce: 0, observe: false }.serialize();
                        let (req_id, seq) = (self.next_req_id(), self.node.next_seq()?);
                        plain(FrameType::Ping, Flags::empty(), req_id, seq, &ping)?
                    }
                };
                // Собеседник, который столько не читает, для нас потерян.
                timeout(SESSION_TIMEOUT, noise.frame(&mut output, &frame))
                    .await
                    .map_err(|_| TransportError::SessionTimeout)??;
                keepalive = Instant::now() + KEEPALIVE_INTERVAL;
            };
            match finish {
                Some(message) => {
                    let frame = error_frame(&message, self.node.next_seq()?)?;
                    noise.frame(&mut output, &frame).await?;
                }
                None => {
                    frames.close();
                    while let Some(frame) = frames.recv().await {
                        noise.frame(&mut output, &frame).await?;
                    }
                }
            }
            output.shutdown().await?;
            Ok(())
        }
        .await;
        error.err().unwrap_or(TransportError::Closed)
    }

    async fn watch(&self) -> TransportError {
        loop {
            sleep(RECHECK_INTERVAL).await;
            let clock = self.node.clock();
            if let Err(error) = self.node.peers.recheck(&self.remote, clock) {
                return error.into();
            }
        }
    }

    fn negotiation(&self) -> Option<Negotiated> {
        match *lock(&self.negotiated) {
            NegState::Agreed(negotiated) => Some(negotiated),
            _ => None,
        }
    }

    /// Первый фрейм собеседника — не HELLO: он v1.0 (§6.3).
    fn baseline(&self) {
        let mut state = lock(&self.negotiated);
        if matches!(*state, NegState::Undecided) {
            *state = NegState::Agreed(Negotiated::BASELINE);
        }
    }

    fn next_req_id(&self) -> u32 {
        self.next_req_id.fetch_add(2, Ordering::Relaxed)
    }

    fn reason(&self) -> TransportError {
        self.reason.get().cloned().unwrap_or(TransportError::Closed)
    }
}

enum Handled {
    Done,
    /// Отдать приложению. У `ERROR` — ещё и разобранное содержимое.
    Deliver(Option<ErrorMessage>),
}

fn plain(
    typ: FrameType,
    flags: Flags,
    req_id: u32,
    seq: u32,
    payload: &[u8],
) -> Result<Vec<u8>, FrameError> {
    let header = Header {
        version: PROTOCOL_VERSION,
        typ,
        flags,
        ttl: 0,
        req_id,
        seq,
        length: u32::try_from(payload.len()).map_err(|_| FrameError::TooLarge(payload.len()))?,
    };
    Frame::Plain { header, payload }.serialize()
}

/// `ERROR` без запроса имеет `REQ_ID = 0` и не является ответом.
pub(super) fn error_frame(message: &ErrorMessage, seq: u32) -> Result<Vec<u8>, FrameError> {
    let flags = if message.related_req_id == 0 {
        Flags::empty()
    } else {
        Flags::RESPONSE
    };
    let payload = message.serialize();
    plain(
        FrameType::Error,
        flags,
        message.related_req_id,
        seq,
        &payload,
    )
}

/// Отправляет последний фрейм и закрывает соединение. Собеседнику уже нельзя
/// верить, поэтому неудача значения не имеет.
pub(super) async fn hang_up(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    noise: &mut Sender,
    frame: &[u8],
) {
    let _ = timeout(CLOSE_TIMEOUT, async {
        if noise.frame(stream, frame).await.is_ok() && stream.shutdown().await.is_ok() {
            drain(stream).await;
        }
    })
    .await;
}

/// Дочитывает входящие байты: если закрыть сокет с непрочитанными, TCP отправит
/// RST, и собеседник может потерять то, что мы послали последним.
async fn drain(input: &mut (impl AsyncRead + Unpin)) {
    let mut buffer = [0; 4096];
    while matches!(input.read(&mut buffer).await, Ok(1..)) {}
}
