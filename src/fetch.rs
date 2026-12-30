// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 rydin647

//! Обмен контентом поверх сессии (SPEC.md v1.0.14, §5.5, §5.7, §7.2.4–7.2.5):
//! ответы на запросы из [`Store`] и загрузка страниц и файлов в него.
//!
//! Скачанному верят только после проверки. Размер, MIME и `merkle_root`
//! страницы подписаны владельцем, поэтому каждый чанк доказывает своё место в
//! ней сам. У файла по хэшу подписи нет: размер подтверждён, лишь когда сошлись
//! все чанки.

use std::collections::{HashMap, VecDeque};
use std::time::Duration;

use thiserror::Error;
use tokio::sync::mpsc;
use tokio::time::{sleep, timeout_at, Instant};

use crate::chain::ChainError;
use crate::control::{ErrorCode, ErrorMessage, Negotiated};
use crate::crypto::{ct_eq, merkle_leaf, verify_merkle_proof, Hash, IdentityPublicKey};
use crate::exchange::{ChunkData, ChunkRequest, GetResource, Subscription};
use crate::frame::{Flags, Frame, FrameError, FrameType, Header, PROTOCOL_VERSION};
use crate::identity::IdentityError;
use crate::peers::lock;
use crate::resource::{
    Content, DataResponse, ImmutableManifest, Published, ResourceError, ResourceManifest,
};
use crate::storage::{Partial, Store, StoreError};
use crate::transport::{Message, Node, ParallelPeer, Session, SessionHandle, TransportError};
use crate::uri::Target;

/// Сколько ждать ответа. Один чанк на медленной сети идёт до `FRAME_TIMEOUT`.
pub const REPLY_TIMEOUT: Duration = Duration::from_secs(60);
/// Сколько чанков запрашивать сразу: иначе скорость упёрлась бы в задержку.
const WINDOW: usize = 8;
/// Параллельных сессий для чанков сверх основной (§6.2).
const PARALLEL_WORKERS: usize = 4;
/// Сколько чанков может быть назначено или ждать своей очереди сборки вперёд
/// от следующего по порядку: ограничивает память при быстром обгоне медленного.
const PARALLEL_WINDOW: u32 = 16;
/// Сколько ждать HELLO основной и каждой параллельной сессии.
const NEGOTIATE_WAIT: Duration = Duration::from_secs(2);

// -------------------------------------------------------------- раздача

/// Чем закончился [`answer`].
#[derive(Debug)]
pub enum Answer {
    Sent(FrameType),
    Refused(ErrorCode),
    /// Собеседник получил «не найдено», но виновато хранилище.
    Failed(StoreError),
    /// Фрейм не требовал ответа.
    Ignored,
}

/// Отвечает на запрос собеседника. На запросы, которых узел не знает, приходит
/// `NOT_SUPPORTED`, так что на каждый фрейм достаточно этого вызова.
///
/// Отдаётся всё, что есть в `store`: скачанное храните отдельно.
pub async fn answer(
    store: &Store,
    handle: &SessionHandle,
    message: &Message,
) -> Result<Answer, TransportError> {
    let frame = message.frame()?;
    let header = *frame.header();
    // `MSG_FEED` ответа не ждёт (§7.1), а на ответы не отвечают (§6.3).
    if header.flags.contains(Flags::RESPONSE)
        || matches!(header.typ, FrameType::Error | FrameType::MsgFeed)
    {
        return Ok(Answer::Ignored);
    }
    let reply = match (header.typ, payload(&frame)) {
        (FrameType::GetResource | FrameType::ChunkReq, None) => Err(ErrorCode::NotSupported.into()),
        (FrameType::GetResource, Some(payload)) => match GetResource::parse(payload) {
            Ok(query) => blocking(store, move |store| resource(store, query)).await,
            Err(_) => Err(ErrorCode::BadRequest.into()),
        },
        (FrameType::ChunkReq, Some(payload)) => match ChunkRequest::parse(payload) {
            Ok(request) => blocking(store, move |store| chunk(store, request)).await,
            Err(_) => Err(ErrorCode::BadRequest.into()),
        },
        _ => Err(ErrorCode::NotSupported.into()),
    };
    match reply {
        Ok((typ, payload)) => {
            handle
                .respond(header.req_id, typ, Flags::empty(), &payload)
                .await?;
            Ok(Answer::Sent(typ))
        }
        Err(Refusal(code, reason)) => {
            handle.error(header.req_id, code, "").await?;
            Ok(reason.map_or(Answer::Refused(code), Answer::Failed))
        }
    }
}

// ------------------------------------------------------------ подписки

/// Кому и куда слать push о новых версиях (§7.2.10). Подписка живёт только
/// пока жива сессия подписчика: при её конце вызывающий зовёт
/// [`remove_session`](Subscriptions::remove_session).
type SubKey = ([u8; 32], Hash);
type SubTargets = HashMap<SubKey, HashMap<u64, Subscriber>>;

pub struct Subscriptions {
    targets: std::sync::Mutex<SubTargets>,
}

struct Subscriber {
    handle: SessionHandle,
    last_sequence: u64,
}

impl Subscriptions {
    pub fn new() -> Self {
        Self {
            targets: std::sync::Mutex::new(HashMap::new()),
        }
    }

    /// Подписывает сессию. `last_sequence` — версия, которую подписчик уже
    /// получил: push уйдёт только на более новую.
    fn register(
        &self,
        identity: [u8; 32],
        path_hash: Hash,
        handle: SessionHandle,
        last_sequence: u64,
    ) {
        lock(&self.targets)
            .entry((identity, path_hash))
            .or_default()
            .insert(
                handle.id(),
                Subscriber {
                    handle,
                    last_sequence,
                },
            );
    }

    fn unregister(&self, identity: [u8; 32], path_hash: Hash, session_id: u64) {
        let mut targets = lock(&self.targets);
        let key = (identity, path_hash);
        if let Some(sessions) = targets.get_mut(&key) {
            sessions.remove(&session_id);
            if sessions.is_empty() {
                targets.remove(&key);
            }
        }
    }

    /// Снимает все подписки сессии. Звать при её конце, иначе записи копятся.
    pub fn remove_session(&self, session_id: u64) {
        let mut targets = lock(&self.targets);
        targets.retain(|_, sessions| {
            sessions.remove(&session_id);
            !sessions.is_empty()
        });
    }

    /// Ресурсы, на которые есть хоть один подписчик. Для поллинга своего
    /// хранилища в поисках новых версий (см. `notify`).
    pub fn keys(&self) -> Vec<([u8; 32], Hash)> {
        lock(&self.targets).keys().copied().collect()
    }

    /// Сообщает подписчикам о версии манифеста `wire`. Версию не новее уже
    /// отправленной не шлёт; сессию, которой отправить не удалось, снимает.
    pub async fn notify(&self, identity: &[u8; 32], path_hash: &Hash, wire: &[u8]) {
        let Some(sequence) = ResourceManifest::sequence_of(wire) else {
            return;
        };
        let key = (*identity, *path_hash);
        let targets: Vec<(u64, SessionHandle)> = {
            let mut targets = lock(&self.targets);
            let Some(sessions) = targets.get_mut(&key) else {
                return;
            };
            sessions
                .values_mut()
                .filter(|s| sequence > s.last_sequence)
                .map(|s| {
                    s.last_sequence = sequence;
                    (s.handle.id(), s.handle.clone())
                })
                .collect()
        };
        for (session_id, handle) in targets {
            if push_manifest(&handle, wire).await.is_err() {
                self.unregister(*identity, *path_hash, session_id);
            }
        }
    }
}

impl Default for Subscriptions {
    fn default() -> Self {
        Self::new()
    }
}

/// Незапрошенный `RESOURCE_MANIFEST`: `RESPONSE=0`, `REQ_ID=0` (§7.2.10).
async fn push_manifest(handle: &SessionHandle, wire: &[u8]) -> Result<(), TransportError> {
    handle
        .send(|seq| {
            let header = Header {
                version: PROTOCOL_VERSION,
                typ: FrameType::ResourceManifest,
                flags: Flags::empty(),
                ttl: 0,
                req_id: 0,
                seq,
                length: u32::try_from(wire.len()).map_err(|_| FrameError::TooLarge(wire.len()))?,
            };
            Frame::Plain {
                header,
                payload: wire,
            }
            .serialize()
        })
        .await
}

/// Отвечает на `SUBSCRIBE`/`UNSUBSCRIBE`, остальное отдаёт [`answer`].
pub async fn answer_subscribed(
    store: &Store,
    subscriptions: &Subscriptions,
    handle: &SessionHandle,
    message: &Message,
) -> Result<Answer, TransportError> {
    let frame = message.frame()?;
    let header = *frame.header();
    if !matches!(header.typ, FrameType::Subscribe | FrameType::Unsubscribe) {
        return answer(store, handle, message).await;
    }
    let refuse = |code: ErrorCode| async move {
        handle.error(header.req_id, code, "").await?;
        Ok(Answer::Refused(code))
    };
    if !handle
        .negotiated()
        .is_some_and(|negotiated| negotiated.push_subscribe())
    {
        return refuse(ErrorCode::NotSupported).await;
    }
    let Some(payload) = payload(&frame) else {
        return refuse(ErrorCode::BadRequest).await;
    };
    let Ok(subscription) = Subscription::parse(payload) else {
        return refuse(ErrorCode::BadRequest).await;
    };
    match header.typ {
        FrameType::Subscribe => {
            let query = GetResource::Mutable {
                identity: subscription.identity,
                path_hash: subscription.path_hash,
            };
            match resource(store, query) {
                Ok((FrameType::ResourceManifest, wire)) => {
                    let sequence = ResourceManifest::sequence_of(&wire).unwrap_or(0);
                    subscriptions.register(
                        subscription.identity,
                        subscription.path_hash,
                        handle.clone(),
                        sequence,
                    );
                    handle
                        .respond(
                            header.req_id,
                            FrameType::ResourceManifest,
                            Flags::empty(),
                            &wire,
                        )
                        .await?;
                    Ok(Answer::Sent(FrameType::ResourceManifest))
                }
                Ok(_) => refuse(ErrorCode::BadRequest).await,
                Err(Refusal(code, reason)) => {
                    handle.error(header.req_id, code, "").await?;
                    Ok(reason.map_or(Answer::Refused(code), Answer::Failed))
                }
            }
        }
        _ => {
            subscriptions.unregister(subscription.identity, subscription.path_hash, handle.id());
            handle
                .respond(header.req_id, FrameType::SubscribeAck, Flags::empty(), &[])
                .await?;
            Ok(Answer::Sent(FrameType::SubscribeAck))
        }
    }
}

/// Код для собеседника и, если виноваты мы сами, причина для своего лога.
struct Refusal(ErrorCode, Option<StoreError>);

impl From<ErrorCode> for Refusal {
    fn from(code: ErrorCode) -> Self {
        Self(code, None)
    }
}

type Reply = Result<(FrameType, Vec<u8>), Refusal>;

fn resource(store: &Store, query: GetResource) -> Reply {
    let failed = |error| Refusal(ErrorCode::NotFound, Some(error));
    match query {
        GetResource::Mutable {
            identity,
            path_hash,
        } => match store.manifest(&identity, &path_hash) {
            Ok(Some(wire)) => Ok((FrameType::ResourceManifest, wire)),
            Ok(None) => Err(ErrorCode::NotFound.into()),
            Err(StoreError::Resource(ResourceError::Chain(ChainError::ForkDetected))) => {
                Err(ErrorCode::ForkDetected.into())
            }
            Err(error) => Err(failed(error)),
        },
        GetResource::Immutable { merkle_root } => {
            let stored = store.content(&merkle_root).map_err(failed)?;
            let mut stored = stored.ok_or(ErrorCode::NotFound)?;
            if stored.content().chunk_count() > 1 {
                let manifest = stored.manifest().and_then(|m| Ok(m.serialize()?));
                return Ok((FrameType::ImmutableManifest, manifest.map_err(failed)?));
            }
            let chunk = stored.chunk(0).map_err(failed)?;
            let (data, _) = chunk.ok_or(ErrorCode::NotFound)?;
            let response = DataResponse {
                mime: stored.content().mime.clone(),
                chunk_index: 0,
                chunk_count: 1,
                data: &data,
            };
            let payload = response.serialize().map_err(|e| failed(e.into()))?;
            Ok((FrameType::DataResponse, payload))
        }
    }
}

fn chunk(store: &Store, request: ChunkRequest) -> Reply {
    let failed = |error| Refusal(ErrorCode::ChunkNotFound, Some(error));
    let stored = store.content(&request.merkle_root).map_err(failed)?;
    let mut stored = stored.ok_or(ErrorCode::ChunkNotFound)?;
    let chunk = stored.chunk(request.index).map_err(failed)?;
    let (data, proof) = chunk.ok_or(ErrorCode::ChunkNotFound)?;
    let response = ChunkData {
        merkle_root: request.merkle_root,
        index: request.index,
        data: &data,
        proof: request.wants_proof.then_some(proof),
    };
    let payload = response.serialize().map_err(|e| failed(e.into()))?;
    Ok((FrameType::ChunkData, payload))
}

// ------------------------------------------------------------- загрузка

#[derive(Debug, Error)]
pub enum FetchError {
    #[error(transparent)]
    Transport(#[from] TransportError),
    #[error("no reply within 60 s")]
    NoReply,
    /// Собеседник ответил ошибкой.
    #[error("the peer answered: {0}")]
    Refused(ErrorMessage),
    /// (0x05) Ответ не соответствует запросу.
    #[error("the peer broke the protocol: {0}")]
    BadResponse(&'static str),
    /// Манифест не прошёл проверку, или ресурс удалён.
    #[error(transparent)]
    Resource(ResourceError),
    /// Владельцу страницы больше нельзя верить (§5.8).
    #[error(transparent)]
    Identity(#[from] IdentityError),
    /// (0x12) Подделан или испорчен чанк: виноват тот, кто его прислал.
    #[error("chunk {0} does not match the signed manifest")]
    BadChunk(u32),
    /// (0x12) Неверен чанк или сам манифест без подписи. Отправителя чанка не
    /// наказывайте, пока манифест не подтвердит другой узел (§5.5).
    #[error("chunk {0} does not match the unsigned manifest; try another peer")]
    UnprovenChunk(u32),
    #[error("content of {size} bytes is over the limit of {limit}")]
    TooLarge { size: u64, limit: u64 },
    #[error(transparent)]
    Store(StoreError),
}

impl From<ResourceError> for FetchError {
    fn from(error: ResourceError) -> Self {
        Self::Resource(error)
    }
}

impl From<StoreError> for FetchError {
    fn from(error: StoreError) -> Self {
        match error {
            StoreError::Resource(error) => Self::Resource(error),
            error => Self::Store(error),
        }
    }
}

/// Скачанная страница или файл. Данные лежат в хранилище под `merkle_root`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fetched {
    pub content: Content,
    /// Версия страницы. У файла по хэшу версий нет.
    pub sequence: Option<u64>,
    /// Узел пропустил несколько версий страницы: покажите «принято через
    /// разрыв» (§8.6).
    pub over_gap: bool,
}

/// Чем проверять чанки.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    content: Content,
    /// Есть только у манифеста без подписи.
    leaves: Option<Vec<Hash>>,
    /// Из подписанного манифеста. Без неё размер не доказан.
    content_hash: Option<Hash>,
}

impl From<&Published> for Source {
    fn from(published: &Published) -> Self {
        Self {
            content: published.content.clone(),
            leaves: None,
            content_hash: Some(published.content_hash),
        }
    }
}

impl From<ImmutableManifest> for Source {
    fn from(manifest: ImmutableManifest) -> Self {
        Self {
            content: manifest.content,
            leaves: manifest.leaves,
            content_hash: None,
        }
    }
}

impl Source {
    /// Описание содержимого: корень дерева, размер и MIME.
    pub fn content(&self) -> &Content {
        &self.content
    }

    /// Проверяет чанк и возвращает его хэш.
    fn check(&self, index: u32, chunk: &ChunkData) -> Result<Hash, FetchError> {
        let (leaf, root) = (merkle_leaf(chunk.data), &self.content.merkle_root);
        let count = self.content.chunk_count() as u32;
        let genuine = match (&self.leaves, &chunk.proof) {
            (Some(leaves), _) => leaves.get(index as usize).is_some_and(|l| ct_eq(l, &leaf)),
            (None, Some(proof)) => verify_merkle_proof(&leaf, index, count, proof, root),
            (None, None) => return Err(FetchError::BadResponse("no Merkle proof")),
        };
        if !genuine {
            return Err(match self.content_hash {
                Some(_) => FetchError::BadChunk(index),
                None => FetchError::UnprovenChunk(index),
            });
        }
        // Чанк настоящий, значит, неверен размер в манифесте.
        if self.content.chunk_len(index) != Some(chunk.data.len()) {
            return Err(ResourceError::Malformed("content_size contradicts the chunks").into());
        }
        Ok(leaf)
    }
}

/// Скачивает страницу или файл `target` в `store`.
///
/// Страница запрашивается всегда, чтобы увидеть новую версию, а содержимое — если
/// его ещё нет. Файлы больше `limit` байт не скачиваются. `progress` получает
/// число готовых чанков и их общее число.
///
/// Прерванная загрузка продолжится со следующего вызова.
pub async fn fetch(
    session: &mut Session,
    store: &Store,
    target: &Target,
    limit: u64,
    progress: impl FnMut(u32, u32),
) -> Result<Fetched, FetchError> {
    fetch_inner(session, None, store, target, limit, progress).await
}

/// То же, но чанки при согласованном бите `PARALLEL_STREAMS` качаются
/// параллельно следующими сессиями (`peer` — streams того же QUIC-соединения
/// или отдельные TCP-соединения к тому же узлу).
pub async fn fetch_parallel(
    session: &mut Session,
    peer: Option<&ParallelPeer>,
    store: &Store,
    target: &Target,
    limit: u64,
    progress: impl FnMut(u32, u32),
) -> Result<Fetched, FetchError> {
    fetch_inner(session, peer, store, target, limit, progress).await
}

async fn fetch_inner(
    session: &mut Session,
    peer: Option<&ParallelPeer>,
    store: &Store,
    target: &Target,
    limit: u64,
    progress: impl FnMut(u32, u32),
) -> Result<Fetched, FetchError> {
    // Параллельные сессии обязаны отвечать identity из адреса, если он есть.
    let expected = match target {
        Target::Mutable { identity, .. } => Some(*identity),
        Target::Immutable { .. } => None,
    };
    let whole_file = |content| Fetched {
        content,
        sequence: None,
        over_gap: false,
    };
    let (source, sequence, over_gap) = match target {
        Target::Mutable { identity, path } => {
            let node = session.handle().node().clone();
            let wire = request_page(session, identity, &path.hash()).await?;
            let accepted = accept_manifest(store, &node, identity, &path.hash(), &wire).await?;
            (accepted.source, Some(accepted.sequence), accepted.over_gap)
        }
        Target::Immutable { merkle_root } => {
            if let Some(content) = cached(store, merkle_root).await? {
                return Ok(whole_file(content));
            }
            match request_file(session, merkle_root).await? {
                File::Manifest(manifest) => (manifest.into(), None, false),
                File::Whole(content, data) => {
                    check_limit(&content, limit)?;
                    let content = blocking(store, move |store| {
                        let mut part = store.download(&content, Some(&[content.merkle_root]))?;
                        if part.next_index() == 0 {
                            part.push(&data, content.merkle_root)?;
                        }
                        Ok::<_, StoreError>(part.finish(None)?.content().clone())
                    })
                    .await?;
                    return Ok(whole_file(content));
                }
            }
        }
    };
    download_content(
        session,
        peer,
        expected.as_ref(),
        store,
        &source,
        limit,
        progress,
    )
    .await?;
    Ok(Fetched {
        content: source.content,
        sequence,
        over_gap,
    })
}

async fn cached(store: &Store, merkle_root: &Hash) -> Result<Option<Content>, StoreError> {
    let merkle_root = *merkle_root;
    blocking(store, move |store| {
        let stored = store.content(&merkle_root)?;
        if stored.is_some() {
            // Влияет только на порядок вытеснения.
            let _ = store.touch(&merkle_root);
        }
        Ok(stored.map(|stored| stored.content().clone()))
    })
    .await
}

fn check_limit(content: &Content, limit: u64) -> Result<(), FetchError> {
    let size = content.size;
    if size > limit {
        return Err(FetchError::TooLarge { size, limit });
    }
    Ok(())
}

/// Запрашивает последнюю версию манифеста. Отвечать может любой узел, поэтому
/// результат ещё не проверен: отдайте его в [`Store::accept`].
pub async fn request_page(
    session: &mut Session,
    identity: &IdentityPublicKey,
    path_hash: &Hash,
) -> Result<Vec<u8>, FetchError> {
    let query = GetResource::Mutable {
        identity: *identity.as_bytes(),
        path_hash: *path_hash,
    };
    let reply = ask(session, query).await?;
    match reply.body()? {
        (FrameType::ResourceManifest, wire) => Ok(wire.to_vec()),
        _ => Err(FetchError::BadResponse("expected RESOURCE_MANIFEST")),
    }
}

/// Принятый манифест страницы и его содержимое (§5.3).
pub struct Accepted {
    pub source: Source,
    /// Последняя принятая версия.
    pub sequence: u64,
    /// Узел пропустил несколько версий: покажите «принято через разрыв» (§8.6).
    pub over_gap: bool,
}

/// Проверяет манифест владельца и запоминает его в хранилище.
pub async fn accept_manifest(
    store: &Store,
    node: &Node,
    identity: &IdentityPublicKey,
    path_hash: &Hash,
    wire: &[u8],
) -> Result<Accepted, FetchError> {
    let clock = node.clock();
    node.peers().check(identity)?;
    let (identity, path_hash, wire) = (*identity, *path_hash, wire.to_vec());
    let accept = move |store: &Store| store.accept(&identity, &path_hash, &wire, clock);
    let (state, _) = blocking(store, accept).await?;
    let (sequence, over_gap) = (
        state.watermark().max_sequence,
        state.watermark().gap.is_some(),
    );
    let source = Source::from(state.current(clock)?);
    Ok(Accepted {
        source,
        sequence,
        over_gap,
    })
}

/// Скачивает содержимое манифеста, если его ещё нет в хранилище.
#[allow(clippy::too_many_arguments)]
pub async fn download_content(
    session: &mut Session,
    peer: Option<&ParallelPeer>,
    expected: Option<&IdentityPublicKey>,
    store: &Store,
    source: &Source,
    limit: u64,
    progress: impl FnMut(u32, u32),
) -> Result<(), FetchError> {
    if cached(store, &source.content.merkle_root).await?.is_none() {
        download_inner(session, peer, expected, store, source, limit, progress).await?;
    }
    Ok(())
}

/// Подписывается на новые версии страницы (§7.2.10). Ответ — текущий манифест.
/// Дальше новые версии приходят незапрошенными `RESOURCE_MANIFEST` на этой
/// же сессии: читайте их из [`Session::receive`].
pub async fn subscribe(
    session: &mut Session,
    identity: &IdentityPublicKey,
    path_hash: &Hash,
) -> Result<Vec<u8>, FetchError> {
    if let Some(negotiated) = wait_negotiated(session.handle()).await {
        if !negotiated.push_subscribe() {
            return Err(FetchError::BadResponse(
                "the peer does not support subscriptions",
            ));
        }
    }
    let query = Subscription {
        identity: *identity.as_bytes(),
        path_hash: *path_hash,
    };
    let id = session
        .handle()
        .clone()
        .request(FrameType::Subscribe, Flags::empty(), &query.serialize())
        .await?;
    let (_, reply) = next_response(session, |other| other == id).await?;
    match reply.body()? {
        (FrameType::ResourceManifest, wire) => Ok(wire.to_vec()),
        _ => Err(FetchError::BadResponse("expected RESOURCE_MANIFEST")),
    }
}

/// Снимает подписку (§7.2.10). Идемпотентно и на стороне узла.
pub async fn unsubscribe(
    session: &mut Session,
    identity: &IdentityPublicKey,
    path_hash: &Hash,
) -> Result<(), FetchError> {
    let query = Subscription {
        identity: *identity.as_bytes(),
        path_hash: *path_hash,
    };
    let id = session
        .handle()
        .clone()
        .request(FrameType::Unsubscribe, Flags::empty(), &query.serialize())
        .await?;
    let (_, reply) = next_response(session, |other| other == id).await?;
    match reply.body()? {
        (FrameType::SubscribeAck, _) => Ok(()),
        _ => Err(FetchError::BadResponse("expected SUBSCRIBE_ACK")),
    }
}

enum File {
    Whole(Content, Vec<u8>),
    Manifest(ImmutableManifest),
}

async fn request_file(session: &mut Session, merkle_root: &Hash) -> Result<File, FetchError> {
    let query = GetResource::Immutable {
        merkle_root: *merkle_root,
    };
    let reply = ask(session, query).await?;
    match reply.body()? {
        (FrameType::ImmutableManifest, payload) => Ok(File::Manifest(ImmutableManifest::parse(
            payload,
            merkle_root,
        )?)),
        (FrameType::DataResponse, payload) => {
            let response = DataResponse::parse(payload)
                .map_err(|_| FetchError::BadResponse("malformed DATA_RESPONSE"))?;
            let content = Content {
                size: response.data.len() as u64,
                merkle_root: *merkle_root,
                mime: response.mime,
            };
            if response.chunk_count != 1 || content.chunk_count() != 1 {
                return Err(FetchError::BadResponse("DATA_RESPONSE is not one chunk"));
            }
            // Размер взят из самих данных, поэтому другого виновника нет.
            if !ct_eq(&merkle_leaf(response.data), merkle_root) {
                return Err(FetchError::BadChunk(0));
            }
            Ok(File::Whole(content, response.data.to_vec()))
        }
        _ => Err(FetchError::BadResponse(
            "expected IMMUTABLE_MANIFEST or DATA_RESPONSE",
        )),
    }
}

async fn ask(session: &mut Session, query: GetResource) -> Result<Response, FetchError> {
    let handle = session.handle().clone();
    let payload = query.serialize();
    let id = handle
        .request(FrameType::GetResource, Flags::empty(), &payload)
        .await?;
    let (_, reply) = next_response(session, |other| other == id).await?;
    Ok(reply)
}

/// Скачивает чанки файла, описанного в `source`. Манифест и чанки могут прийти
/// от разных узлов.
pub async fn download(
    session: &mut Session,
    store: &Store,
    source: &Source,
    limit: u64,
    progress: impl FnMut(u32, u32),
) -> Result<(), FetchError> {
    download_inner(session, None, None, store, source, limit, progress).await
}

#[allow(clippy::too_many_arguments)]
async fn download_inner(
    session: &mut Session,
    peer: Option<&ParallelPeer>,
    expected: Option<&IdentityPublicKey>,
    store: &Store,
    source: &Source,
    limit: u64,
    progress: impl FnMut(u32, u32),
) -> Result<(), FetchError> {
    check_limit(&source.content, limit)?;
    let count = source.content.chunk_count() as u32;
    let known = source.clone();
    let start = move |store: &Store| store.download(&known.content, known.leaves.as_deref());
    let mut part = blocking(store, start).await?;

    // Параллель — только при согласованном бите и только если есть что делить:
    // ради одного чанка новые сессии открывать незачем.
    let remaining = count - part.next_index();
    let sessions = match (peer, remaining > 1) {
        (Some(peer), true) => open_parallel(peer, session, expected, remaining).await,
        _ => Vec::new(),
    };
    if sessions.is_empty() {
        download_sequential(session, &mut part, source, progress).await?;
    } else {
        part = download_parallel(part, sessions, source, progress).await?;
    }
    let content_hash = source.content_hash;
    blocking(store, move |_| part.finish(content_hash.as_ref())).await?;
    Ok(())
}

/// Ждёт решения HELLO этой сессии. `None` — собеседник так ничего и не прислал.
async fn wait_negotiated(handle: &SessionHandle) -> Option<Negotiated> {
    let deadline = Instant::now() + NEGOTIATE_WAIT;
    loop {
        if let Some(negotiated) = handle.negotiated() {
            return Some(negotiated);
        }
        if Instant::now() >= deadline {
            return None;
        }
        sleep(Duration::from_millis(1)).await;
    }
}

/// Открывает параллельные сессии, пока они согласовывают бит на своей сессии.
/// Первая неудача не закрывает уже открытые: каждая сессия самостоятельна.
async fn open_parallel(
    peer: &ParallelPeer,
    main: &Session,
    expected: Option<&IdentityPublicKey>,
    remaining: u32,
) -> Vec<Session> {
    if !wait_negotiated(main.handle())
        .await
        .is_some_and(|negotiated| negotiated.parallel_streams())
    {
        return Vec::new();
    }
    let node = main.handle().node().clone();
    let target = (remaining as usize).min(PARALLEL_WORKERS);
    let mut sessions = Vec::new();
    for _ in 0..target {
        let Ok(session) = peer.open(&node, expected).await else {
            break;
        };
        if !wait_negotiated(session.handle())
            .await
            .is_some_and(|negotiated| negotiated.parallel_streams())
        {
            session.close().await;
            break;
        }
        sessions.push(session);
    }
    sessions
}

/// Запрашивает один чанк на сессии воркера и сверяет его с описанием файла.
async fn fetch_chunk(
    session: &mut Session,
    source: &Source,
    merkle_root: &Hash,
    wants_proof: bool,
    index: u32,
) -> Result<(Vec<u8>, Hash), FetchError> {
    let request = ChunkRequest {
        merkle_root: *merkle_root,
        index,
        wants_proof,
    };
    let id = session
        .handle()
        .clone()
        .request(FrameType::ChunkReq, Flags::empty(), &request.serialize())
        .await?;
    let (_, reply) = next_response(session, |other| other == id).await?;
    let (FrameType::ChunkData, payload) = reply.body()? else {
        return Err(FetchError::BadResponse("expected CHUNK_DATA"));
    };
    let chunk =
        ChunkData::parse(payload).map_err(|_| FetchError::BadResponse("malformed CHUNK_DATA"))?;
    if chunk.merkle_root != *merkle_root || chunk.index != index {
        return Err(FetchError::BadResponse("a different chunk"));
    }
    let leaf = source.check(chunk.index, &chunk)?;
    Ok((chunk.data.to_vec(), leaf))
}

enum WorkerDone {
    Chunk {
        worker: usize,
        index: u32,
        data: Vec<u8>,
        leaf: Hash,
    },
    Failed(FetchError),
}

/// Качает чанки воркерами параллельно, а на диск пишет строго по порядку:
/// готовы к записи только чанки с начала файла, остальные ждут в окне.
async fn download_parallel<F: FnMut(u32, u32)>(
    mut part: Partial,
    sessions: Vec<Session>,
    source: &Source,
    mut progress: F,
) -> Result<Partial, FetchError> {
    let count = source.content.chunk_count() as u32;
    let merkle_root = source.content.merkle_root;
    let wants_proof = source.leaves.is_none();
    let (result_tx, mut result_rx) = mpsc::channel::<WorkerDone>(PARALLEL_WINDOW as usize);
    let mut senders = Vec::with_capacity(sessions.len());
    let mut handles = Vec::with_capacity(sessions.len());
    for (worker, mut session) in sessions.into_iter().enumerate() {
        let (work_tx, mut work_rx) = mpsc::channel::<u32>(1);
        senders.push(work_tx);
        let source = source.clone();
        let result_tx = result_tx.clone();
        handles.push(tokio::spawn(async move {
            while let Some(index) = work_rx.recv().await {
                let done = match fetch_chunk(
                    &mut session,
                    &source,
                    &merkle_root,
                    wants_proof,
                    index,
                )
                .await
                {
                    Ok((data, leaf)) => WorkerDone::Chunk {
                        worker,
                        index,
                        data,
                        leaf,
                    },
                    Err(error) => WorkerDone::Failed(error),
                };
                let failed = matches!(done, WorkerDone::Failed(_));
                if result_tx.send(done).await.is_err() || failed {
                    break;
                }
            }
        }));
    }
    drop(result_tx);

    let mut idle: VecDeque<usize> = (0..senders.len()).collect();
    let mut busy: HashMap<usize, u32> = HashMap::new();
    let mut buffered: HashMap<u32, (Vec<u8>, Hash)> = HashMap::new();
    let mut next_assign = part.next_index();
    let mut failure: Option<FetchError> = None;
    'work: loop {
        while failure.is_none() {
            let Some(worker) = idle.pop_front() else {
                break;
            };
            if next_assign >= count || next_assign - part.next_index() >= PARALLEL_WINDOW {
                idle.push_front(worker);
                break;
            }
            if senders[worker].send(next_assign).await.is_err() {
                failure = Some(FetchError::NoReply);
                break;
            }
            busy.insert(worker, next_assign);
            next_assign += 1;
        }
        if failure.is_some() {
            break;
        }
        if busy.is_empty() && buffered.is_empty() && next_assign >= count {
            break;
        }
        match result_rx.recv().await {
            Some(WorkerDone::Chunk {
                worker,
                index,
                data,
                leaf,
            }) => {
                busy.remove(&worker);
                idle.push_back(worker);
                buffered.insert(index, (data, leaf));
                while let Some((data, leaf)) = buffered.remove(&part.next_index()) {
                    if let Err(error) = part.push(&data, leaf) {
                        failure = Some(StoreError::from(error).into());
                        break 'work;
                    }
                    progress(part.next_index(), count);
                }
            }
            Some(WorkerDone::Failed(error)) => {
                failure = Some(error);
                break;
            }
            None => {
                failure = Some(FetchError::NoReply);
                break;
            }
        }
    }
    drop(senders);
    if failure.is_some() {
        for handle in &handles {
            handle.abort();
        }
    }
    for handle in handles {
        let _ = handle.await;
    }
    match failure {
        Some(error) => Err(error),
        None => Ok(part),
    }
}

/// Прежний путь: все чанки — запросами с окном по основной сессии.
async fn download_sequential(
    session: &mut Session,
    part: &mut Partial,
    source: &Source,
    mut progress: impl FnMut(u32, u32),
) -> Result<(), FetchError> {
    let handle = session.handle().clone();
    let merkle_root = source.content.merkle_root;
    let count = source.content.chunk_count() as u32;

    // Запрошенные чанки по порядку. Ответы могут прийти в другом.
    let mut window: VecDeque<(u32, u32, Option<Response>)> = VecDeque::new();
    let mut next = part.next_index();
    loop {
        while next < count && window.len() < WINDOW {
            let request = ChunkRequest {
                merkle_root,
                index: next,
                wants_proof: source.leaves.is_none(),
            };
            let payload = request.serialize();
            let id = handle
                .request(FrameType::ChunkReq, Flags::empty(), &payload)
                .await?;
            window.push_back((id, next, None));
            next += 1;
        }
        let Some((_, index, reply)) = window.front_mut() else {
            break;
        };
        let Some(reply) = reply.take() else {
            let waiting = |id| {
                window
                    .iter()
                    .any(|(i, _, reply)| *i == id && reply.is_none())
            };
            let (id, reply) = next_response(session, waiting).await?;
            for (_, _, slot) in window.iter_mut().filter(|(i, _, _)| *i == id) {
                *slot = Some(reply.clone());
            }
            continue;
        };
        let (FrameType::ChunkData, payload) = reply.body()? else {
            return Err(FetchError::BadResponse("expected CHUNK_DATA"));
        };
        let chunk = ChunkData::parse(payload)
            .map_err(|_| FetchError::BadResponse("malformed CHUNK_DATA"))?;
        if chunk.merkle_root != merkle_root || chunk.index != *index {
            return Err(FetchError::BadResponse("a different chunk"));
        }
        let leaf = source.check(chunk.index, &chunk)?;
        part.push(chunk.data, leaf).map_err(StoreError::from)?;
        window.pop_front();
        progress(part.next_index(), count);
    }
    Ok(())
}

/// Ответ собеседника, кроме `ERROR`.
#[derive(Debug, Clone)]
struct Response(Message);

impl Response {
    fn body(&self) -> Result<(FrameType, &[u8]), FetchError> {
        let frame = self.0.frame().map_err(TransportError::from)?;
        let typ = frame.header().typ;
        let body = payload(&frame).map(|payload| (typ, payload));
        body.ok_or(FetchError::BadResponse("unsupported frame flags"))
    }
}

/// Ждёт ответа на один из своих запросов. Чужие запросы тем временем получают
/// отказ, а ответы, которых никто не ждёт, пропускаются.
async fn next_response(
    session: &mut Session,
    waiting: impl Fn(u32) -> bool,
) -> Result<(u32, Response), FetchError> {
    let deadline = Instant::now() + REPLY_TIMEOUT;
    let handle = session.handle().clone();
    loop {
        let message = timeout_at(deadline, session.receive()).await;
        let message = message.map_err(|_| FetchError::NoReply)??;
        let frame = message.frame().map_err(TransportError::from)?;
        let header = *frame.header();
        if !header.flags.contains(Flags::RESPONSE) {
            if !matches!(header.typ, FrameType::Error | FrameType::MsgFeed) {
                let code = ErrorCode::NotSupported;
                handle.error(header.req_id, code, "").await?;
            }
            continue;
        }
        if !waiting(header.req_id) {
            continue;
        }
        if header.typ == FrameType::Error {
            let error = payload(&frame).and_then(ErrorMessage::parse);
            let malformed = FetchError::BadResponse("malformed ERROR");
            return Err(error.map_or(malformed, FetchError::Refused));
        }
        return Ok((header.req_id, Response(message)));
    }
}

/// PAYLOAD, который умеет читать этот узел. Подпись фрейма доверия не добавляет
/// и не проверяется (§3.6), а Zstd не поддерживается.
fn payload<'a>(frame: &Frame<'a>) -> Option<&'a [u8]> {
    match frame {
        Frame::Plain { header, payload }
        | Frame::Signed {
            header, payload, ..
        } if !header.flags.contains(Flags::COMPRESSED) => Some(payload),
        _ => None,
    }
}

/// Диск и хэширование не должны останавливать другие сессии.
async fn blocking<T: Send + 'static>(
    store: &Store,
    work: impl FnOnce(&Store) -> T + Send + 'static,
) -> T {
    let store = store.clone();
    match tokio::task::spawn_blocking(move || work(&store)).await {
        Ok(result) => result,
        Err(error) => std::panic::resume_unwind(error.into_panic()),
    }
}

#[cfg(test)]
mod tests;
