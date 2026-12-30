// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 rydin647

use std::future::Future;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

use super::*;
use crate::chain::Clock;
use crate::crypto::{merkle_root, path_hash};
use crate::identity::IdentityManifest;
use crate::resource::CHUNK_SIZE;
use crate::storage::tests::{sample, TempDir};
use crate::transport::tests::{a, b, pair, Party, DAY};
use crate::uri::Path;

const CHUNK: usize = CHUNK_SIZE as usize;
const LIMIT: u64 = 1 << 30;
const ZT: &str = "text/zerotext";

fn page(owner: &Party, path: &str) -> Target {
    Target::Mutable {
        identity: owner.id(),
        path: Path::parse(path).unwrap(),
    }
}

fn file(data: &[u8]) -> (Target, Vec<Hash>) {
    let leaves: Vec<_> = data.chunks(CHUNK).map(merkle_leaf).collect();
    let merkle_root = merkle_root(&leaves).unwrap();
    (Target::Immutable { merkle_root }, leaves)
}

fn publish(dir: &TempDir, owner: &Party, path: &str, data: &[u8]) {
    let path = path_hash(path);
    let result = dir.store().publish(&owner.key, &path, data, ZT, DAY);
    result.unwrap();
}

fn saved(dir: &TempDir, content: &Content) -> Vec<u8> {
    let mut out = Vec::new();
    let stored = dir.store().content(&content.merkle_root).unwrap();
    stored.unwrap().copy_to(&mut out).unwrap();
    out
}

/// Честный узел: отвечает на всё из своего хранилища.
async fn honest(mut session: Session, store: Store) {
    let handle = session.handle().clone();
    while let Ok(message) = session.receive().await {
        if answer(&store, &handle, &message).await.is_err() {
            break;
        }
    }
}

/// Скачивает `target` у Боба, который отвечает функцией `peer`.
async fn fetch_from<F: Future + Send + 'static>(
    reader: &TempDir,
    target: &Target,
    limit: u64,
    peer: impl FnOnce(Session) -> F,
) -> Result<Fetched, FetchError>
where
    F::Output: Send,
{
    let (mut alice, bob) = pair(&a().node(), &b().node()).await;
    let task = tokio::spawn(peer(bob));
    let result = fetch(&mut alice, &reader.store(), target, limit, |_, _| ()).await;
    drop(alice);
    task.abort();
    result
}

async fn get(site: &TempDir, reader: &TempDir, target: &Target) -> Result<Fetched, FetchError> {
    let store = site.store();
    fetch_from(reader, target, LIMIT, |s| honest(s, store)).await
}

/// Узел, который на каждый запрос отвечает тем, что вернёт `reply`.
async fn liar(
    mut session: Session,
    mut reply: impl FnMut(FrameType, &[u8]) -> (FrameType, Vec<u8>) + Send,
) {
    let handle = session.handle().clone();
    while let Ok(message) = session.receive().await {
        let frame = message.frame().unwrap();
        let header = *frame.header();
        let (typ, body) = reply(header.typ, payload(&frame).unwrap());
        let sent = handle.respond(header.req_id, typ, Flags::empty(), &body);
        if sent.await.is_err() {
            break;
        }
    }
}

/// Честный ответ на запрос, который потом можно испортить.
fn truth(store: &Store, typ: FrameType, payload: &[u8]) -> (FrameType, Vec<u8>) {
    let reply = match typ {
        FrameType::GetResource => resource(store, GetResource::parse(payload).unwrap()),
        _ => chunk(store, ChunkRequest::parse(payload).unwrap()),
    };
    reply.unwrap_or_else(|Refusal(code, _)| panic!("{code:?}"))
}

// ------------------------------------------------------------ честный обмен

#[tokio::test]
async fn page_is_fetched_and_updated() {
    let (site, reader) = (TempDir::new(), TempDir::new());
    let target = page(&b(), "блог/привет");
    publish(&site, &b(), "блог/привет", "# Привет\n".as_bytes());
    let first = get(&site, &reader, &target).await.unwrap();
    assert_eq!(first.content.mime, ZT);
    assert_eq!((first.sequence, first.over_gap), (Some(1), false));
    assert_eq!(saved(&reader, &first.content), "# Привет\n".as_bytes());
    // Второй раз — из кэша, но версия сверяется.
    assert_eq!(get(&site, &reader, &target).await.unwrap(), first);

    publish(&site, &b(), "блог/привет", b"two");
    publish(&site, &b(), "блог/привет", b"three");
    let third = get(&site, &reader, &target).await.unwrap();
    assert_eq!((third.sequence, third.over_gap), (Some(3), true));
    assert_eq!(saved(&reader, &third.content), b"three");

    let path = path_hash("блог/привет");
    site.store().unpublish(&b().key, &path, DAY).unwrap();
    let error = get(&site, &reader, &target).await.unwrap_err();
    let deleted = matches!(error, FetchError::Resource(ResourceError::Deleted));
    assert!(deleted, "{error:?}");
}

/// Файлы вокруг границ чанка, списка листьев и окна.
#[tokio::test]
async fn files_of_every_size() {
    for size in [1, CHUNK, CHUNK + 1, 3 * CHUNK, 21 * CHUNK + 3] {
        let site = TempDir::new();
        let data = sample(size);
        publish(&site, &b(), "/", &data);
        let (by_hash, _) = file(&data);
        for target in [page(&b(), "/"), by_hash] {
            let reader = TempDir::new();
            let fetched = get(&site, &reader, &target).await.unwrap();
            assert_eq!(saved(&reader, &fetched.content), data);
            assert_eq!(fetched.content.mime, ZT);
        }
    }
}

/// Больше 256 чанков: списка нет, каждый чанк доказывается отдельно.
#[tokio::test]
async fn file_without_a_list() {
    let (site, reader) = (TempDir::new(), TempDir::new());
    let data = sample(257 * CHUNK + 1);
    publish(&site, &b(), "/", &data);
    let (target, _) = file(&data);
    let fetched = get(&site, &reader, &target).await.unwrap();
    assert_eq!(saved(&reader, &fetched.content), data);
}

/// Файл из кэша не требует ни одного запроса.
#[tokio::test]
async fn cached_file_is_not_requested() {
    let (site, reader) = (TempDir::new(), TempDir::new());
    publish(&site, &b(), "/", b"data");
    let (target, _) = file(b"data");
    let first = get(&site, &reader, &target).await.unwrap();
    let name = bs58::encode(first.content.merkle_root).into_string();
    let path = reader.0.join("content").join(name);
    let old = std::time::SystemTime::UNIX_EPOCH;
    let stored = std::fs::OpenOptions::new().write(true).open(&path);
    stored.unwrap().set_modified(old).unwrap();

    let silent = |s| liar(s, |_, _| panic!("asked"));
    let again = fetch_from(&reader, &target, LIMIT, silent).await.unwrap();
    assert_eq!(again, first);
    // Открытый файл вытесняют последним.
    let modified = std::fs::metadata(&path).unwrap().modified().unwrap();
    assert!(modified > old);

    // Для страницы запрашивается только манифест.
    let store = site.store();
    let only_manifest = |s| {
        liar(s, move |typ, payload| {
            assert_eq!(typ, FrameType::GetResource);
            truth(&store, typ, payload)
        })
    };
    let page = fetch_from(&reader, &page(&b(), "/"), LIMIT, only_manifest).await;
    assert_eq!(page.unwrap().content, first.content);
}

/// Без ответов уходит не больше `WINDOW` запросов.
#[tokio::test]
async fn window_is_limited() {
    let (site, reader) = (TempDir::new(), TempDir::new());
    let data = sample(12 * CHUNK);
    publish(&site, &b(), "/", &data);
    let store = site.store();
    let asked = Arc::new(AtomicU32::new(0));
    let counter = asked.clone();
    let peer = |mut session: Session| async move {
        let handle = session.handle().clone();
        let message = session.receive().await.unwrap();
        answer(&store, &handle, &message).await.unwrap();
        let wait = Duration::from_millis(500);
        while let Ok(Ok(_)) = tokio::time::timeout(wait, session.receive()).await {
            counter.fetch_add(1, Ordering::SeqCst);
        }
    };
    let result = fetch_from(&reader, &file(&data).0, LIMIT, peer).await;
    assert!(result.is_err());
    assert_eq!(asked.load(Ordering::SeqCst), WINDOW as u32);
}

#[tokio::test]
async fn missing_things_are_refused() {
    let (site, reader) = (TempDir::new(), TempDir::new());
    publish(&site, &b(), "/", b"data");
    let targets = [page(&b(), "no"), page(&a(), "/"), file(b"other").0];
    for target in targets {
        let error = get(&site, &reader, &target).await.unwrap_err();
        let FetchError::Refused(message) = error else {
            panic!("{error:?}");
        };
        assert_eq!(message.code, ErrorCode::NotFound as u8);
    }
}

/// Продолжает с того места, где связь оборвалась.
#[tokio::test]
async fn interrupted_download_continues() {
    let (site, reader) = (TempDir::new(), TempDir::new());
    let data = sample(20 * CHUNK);
    publish(&site, &b(), "/", &data);
    let store = site.store();
    let cut = |mut session: Session| async move {
        let handle = session.handle().clone();
        for _ in 0..6 {
            let message = session.receive().await.unwrap();
            answer(&store, &handle, &message).await.unwrap();
        }
        // Пауза, чтобы клиент успел записать дошедшее, прежде чем разрыв.
        tokio::time::sleep(Duration::from_millis(300)).await;
        session.close().await;
    };
    let target = page(&b(), "/");
    let error = fetch_from(&reader, &target, LIMIT, cut).await.unwrap_err();
    assert!(matches!(error, FetchError::Transport(_)), "{error:?}");

    let (mut alice, bob) = pair(&a().node(), &b().node()).await;
    tokio::spawn(honest(bob, site.store()));
    let mut seen = Vec::new();
    let progress = |done, all| seen.push((done, all));
    let store = reader.store();
    let fetched = fetch(&mut alice, &store, &target, LIMIT, progress).await;
    let content = fetched.unwrap().content;
    // Сервер ответил на манифест и пять чанков, но точную точку разрыва
    // решает планировщик: клиент мог не успеть записать последний чанк.
    // Проверяем свойство продолжения: непрерывный ряд от того, что уже
    // сохранено, и до конца.
    let next = seen.first().map_or(0, |first| first.0);
    assert!((1..=6).contains(&next), "resumed after {next}");
    let expected: Vec<_> = (next..=20).map(|n| (n, 20)).collect();
    assert_eq!(seen, expected);
    assert_eq!(saved(&reader, &content), data);
}

#[tokio::test]
async fn limit_is_checked_before_the_download() {
    let (site, reader) = (TempDir::new(), TempDir::new());
    let data = sample(2 * CHUNK);
    publish(&site, &b(), "big", &data);
    publish(&site, &b(), "small", b"1234567890");
    let targets = [
        (page(&b(), "big"), data.len() as u64),
        (file(&data).0, data.len() as u64),
        (file(b"1234567890").0, 10),
    ];
    for (target, len) in targets {
        let store = site.store();
        let served = Arc::new(AtomicU32::new(0));
        let count = served.clone();
        let peer = |s| {
            liar(s, move |typ, payload| {
                count.fetch_add(1, Ordering::Relaxed);
                truth(&store, typ, payload)
            })
        };
        let error = fetch_from(&reader, &target, len - 1, peer).await;
        let error = error.unwrap_err();
        let expected = (len, len - 1);
        assert!(
            matches!(error, FetchError::TooLarge { size, limit } if (size, limit) == expected),
            "{error:?}"
        );
        assert_eq!(served.load(Ordering::Relaxed), 1);
        let store = site.store();
        let exact = fetch_from(&TempDir::new(), &target, len, |s| honest(s, store)).await;
        exact.unwrap();
    }
}

// ----------------------------------------------------------- нечестный узел

/// Портит один байт в ответе на запрос чанка `index`.
async fn spoiled(target: &Target, site: &TempDir, index: u32, at: usize) -> FetchError {
    let store = site.store();
    let peer = |s| {
        liar(s, move |typ, payload| {
            let (reply, mut body) = truth(&store, typ, payload);
            let hit =
                typ == FrameType::ChunkReq && ChunkRequest::parse(payload).unwrap().index == index;
            if hit {
                let at = at.min(body.len() - 1);
                body[at] ^= 1;
            }
            (reply, body)
        })
    };
    let reader = TempDir::new();
    let error = fetch_from(&reader, target, LIMIT, peer).await.unwrap_err();
    // Готовым файл не стал.
    assert_eq!(
        std::fs::read_dir(reader.0.join("content")).unwrap().count(),
        0
    );
    error
}

/// §5.5: у страницы виноват источник чанка, у файла по хэшу — неизвестно кто.
#[tokio::test]
async fn blame_for_a_bad_chunk() {
    let site = TempDir::new();
    let data = sample(3 * CHUNK);
    publish(&site, &b(), "/", &data);
    let long = sample(257 * CHUNK);
    let other = TempDir::new();
    publish(&other, &b(), "/", &long);

    const DATA: usize = 40;
    const LAST: usize = usize::MAX;
    for (index, at) in [(0, DATA), (2, DATA + 77), (1, LAST)] {
        // Последний байт — это proof.
        let error = spoiled(&page(&b(), "/"), &site, index, at).await;
        assert!(
            matches!(error, FetchError::BadChunk(i) if i == index),
            "{error:?}"
        );
        let error = spoiled(&file(&data).0, &site, index, at).await;
        assert!(matches!(error, FetchError::UnprovenChunk(i) if i == index));
    }
    let error = spoiled(&file(&long).0, &other, 256, DATA).await;
    assert!(matches!(error, FetchError::UnprovenChunk(256)));

    // Чужой корень, чужой номер, чужая длина.
    for at in [0, 35, 39] {
        let error = spoiled(&page(&b(), "/"), &site, 1, at).await;
        assert!(
            matches!(error, FetchError::BadResponse(_)),
            "{at} {error:?}"
        );
    }
}

/// Список из промежуточных узлов сходится с корнем, но честный чанк — нет.
/// Наказать за это источник чанков было бы ошибкой.
#[tokio::test]
async fn forged_leaf_list_does_not_blame_the_chunk_source() {
    let site = TempDir::new();
    let data = sample(4 * CHUNK);
    publish(&site, &b(), "/", &data);
    let (target, leaves) = file(&data);
    let nodes: Vec<_> = crate::crypto::merkle_parents(&leaves);
    let store = site.store();
    let peer = |s| {
        liar(s, move |typ, payload| {
            if typ == FrameType::ChunkReq {
                return truth(&store, typ, payload);
            }
            let forged = ImmutableManifest {
                content: Content {
                    size: 2 * CHUNK as u64,
                    merkle_root: merkle_root(&nodes).unwrap(),
                    mime: ZT.to_owned(),
                },
                leaves: Some(nodes.clone()),
            };
            (FrameType::ImmutableManifest, forged.serialize().unwrap())
        })
    };
    let error = fetch_from(&TempDir::new(), &target, LIMIT, peer).await;
    assert!(
        matches!(error, Err(FetchError::UnprovenChunk(0))),
        "{error:?}"
    );
}

/// Чанки настоящие, а размер в манифесте выдуман.
#[tokio::test]
async fn forged_size_is_noticed() {
    let site = TempDir::new();
    let data = sample(CHUNK + 10);
    publish(&site, &b(), "/", &data);
    let (target, leaves) = file(&data);
    for size in [CHUNK + 9, CHUNK + 11] {
        let (store, leaves) = (site.store(), leaves.clone());
        let peer = |s| {
            liar(s, move |typ, payload| {
                if typ == FrameType::ChunkReq {
                    return truth(&store, typ, payload);
                }
                let forged = ImmutableManifest {
                    content: Content {
                        size: size as u64,
                        merkle_root: merkle_root(&leaves).unwrap(),
                        mime: ZT.to_owned(),
                    },
                    leaves: Some(leaves.clone()),
                };
                (FrameType::ImmutableManifest, forged.serialize().unwrap())
            })
        };
        let error = fetch_from(&TempDir::new(), &target, LIMIT, peer).await;
        let malformed = matches!(
            error,
            Err(FetchError::Resource(ResourceError::Malformed(_)))
        );
        assert!(malformed, "{error:?}");
    }
}

/// Владелец подписал неверный `content_hash`.
#[tokio::test]
async fn wrong_content_hash_is_noticed() {
    let (site, reader) = (TempDir::new(), TempDir::new());
    publish(&site, &b(), "/", b"data");
    let mut published = Published::new(b"data", ZT).unwrap();
    published.content_hash[0] ^= 1;
    let manifest = crate::resource::ResourceManifest::first(path_hash("/"), DAY, published);
    let wire = manifest.sign(&b().key).unwrap();
    let store = site.store();
    let peer = |s| {
        liar(s, move |typ, payload| match typ {
            FrameType::GetResource => (FrameType::ResourceManifest, wire.clone()),
            _ => truth(&store, typ, payload),
        })
    };
    let error = fetch_from(&reader, &page(&b(), "/"), LIMIT, peer).await;
    let malformed = matches!(
        error,
        Err(FetchError::Resource(ResourceError::Malformed(_)))
    );
    assert!(malformed, "{error:?}");
}

/// Ответы не того вида и не по форме.
#[tokio::test]
async fn nonsense_replies() {
    let site = TempDir::new();
    publish(&site, &b(), "/", b"data");
    let two = DataResponse {
        mime: ZT.to_owned(),
        chunk_index: 0,
        chunk_count: 2,
        data: b"data",
    };
    let empty = DataResponse {
        chunk_count: 1,
        data: b"",
        ..two.clone()
    };
    let long = vec![0; CHUNK + 1];
    let too_long = DataResponse {
        data: &long,
        ..empty.clone()
    };
    let foreign = DataResponse {
        data: b"date",
        ..empty.clone()
    };
    let (by_page, by_hash) = (page(&b(), "/"), file(b"data").0);
    let data = |r: &DataResponse| (FrameType::DataResponse, r.serialize().unwrap());
    let cases = [
        (&by_page, data(&foreign), "BadResponse"),
        (
            &by_page,
            (FrameType::ResourceManifest, vec![1; 300]),
            "Resource",
        ),
        (
            &by_hash,
            (FrameType::ResourceManifest, vec![1; 300]),
            "BadResponse",
        ),
        (&by_hash, (FrameType::DataResponse, vec![1]), "BadResponse"),
        (&by_hash, data(&two), "BadResponse"),
        (&by_hash, data(&empty), "BadResponse"),
        (&by_hash, data(&too_long), "BadResponse"),
        (&by_hash, data(&foreign), "BadChunk"),
        (
            &by_hash,
            (FrameType::ImmutableManifest, vec![1; 90]),
            "Resource",
        ),
    ];
    for (n, (target, reply, expected)) in cases.into_iter().enumerate() {
        let peer = |s| liar(s, move |_, _| reply.clone());
        let error = fetch_from(&TempDir::new(), target, LIMIT, peer).await;
        let error = format!("{:?}", error.unwrap_err());
        assert!(error.starts_with(expected), "{n}: {error}");
    }
    let store = site.store();
    let peer = |s| {
        liar(s, move |typ, payload| match typ {
            FrameType::GetResource => truth(&store, typ, payload),
            _ => (FrameType::DataResponse, vec![]),
        })
    };
    let error = fetch_from(&TempDir::new(), &by_page, LIMIT, peer).await;
    assert!(matches!(error, Err(FetchError::BadResponse(_))));
}

/// Лишнее в ответах на `wants_proof` — не то же самое, что нехватка.
#[tokio::test]
async fn proof_is_required_for_a_page() {
    let site = TempDir::new();
    publish(&site, &b(), "/", b"data");
    let store = site.store();
    let peer = |s| {
        liar(s, move |typ, payload| {
            let (typ, mut body) = truth(&store, typ, payload);
            if typ == FrameType::ChunkData {
                assert_eq!(body.pop(), Some(0));
            }
            (typ, body)
        })
    };
    let error = fetch_from(&TempDir::new(), &page(&b(), "/"), LIMIT, peer).await;
    let missing = matches!(error, Err(FetchError::BadResponse("no Merkle proof")));
    assert!(missing, "{error:?}");
}

/// Чанки приходят в обратном порядке, вперемешку с лишними ответами.
#[tokio::test]
async fn replies_may_be_reordered() {
    let (site, reader) = (TempDir::new(), TempDir::new());
    let data = sample(5 * CHUNK);
    publish(&site, &b(), "/", &data);
    let store = site.store();
    let peer = |mut session: Session| async move {
        let handle = session.handle().clone();
        let mut chunks = Vec::new();
        for _ in 0..6 {
            let message = session.receive().await.unwrap();
            let frame = message.frame().unwrap();
            let header = *frame.header();
            let (typ, body) = truth(&store, header.typ, payload(&frame).unwrap());
            if typ == FrameType::ChunkData {
                chunks.push((header.req_id, body));
            } else {
                let sent = handle.respond(header.req_id, typ, Flags::empty(), &body);
                sent.await.unwrap();
            }
        }
        for (id, body) in chunks.into_iter().rev() {
            for (id, body) in [(id ^ 0x4000_0000, &b"?"[..]), (id, &body), (id, b"?")] {
                let sent = handle.respond(id, FrameType::ChunkData, Flags::empty(), body);
                sent.await.unwrap();
            }
        }
        let _ = session.receive().await;
    };
    let fetched = fetch_from(&reader, &page(&b(), "/"), LIMIT, peer).await;
    assert_eq!(saved(&reader, &fetched.unwrap().content), data);
}

/// Молчащий узел не держит загрузку дольше минуты, даже если шлёт что-то ещё.
#[tokio::test(start_paused = true)]
async fn silence_is_limited() {
    let peer = |mut session: Session| async move {
        let handle = session.handle().clone();
        loop {
            let ping = handle.request(FrameType::FindNode, Flags::empty(), &[]);
            if ping.await.is_err() {
                break;
            }
            tokio::time::sleep(Duration::from_secs(5)).await;
            while tokio::time::timeout(Duration::ZERO, session.receive())
                .await
                .is_ok_and(|m| m.is_ok())
            {}
        }
    };
    let started = Instant::now();
    let error = fetch_from(&TempDir::new(), &page(&b(), "/"), LIMIT, peer).await;
    assert!(matches!(error, Err(FetchError::NoReply)), "{error:?}");
    let waited = started.elapsed();
    assert!(waited >= REPLY_TIMEOUT && waited < 2 * REPLY_TIMEOUT);
}

/// Боб отдаёт страницу Алисы, про форк которой узел уже знает.
#[tokio::test]
async fn page_of_a_compromised_identity_is_rejected() {
    let site = TempDir::new();
    let owner = Party::new(0xC1, 0xC2);
    publish(&site, &owner, "/", b"data");
    let target = page(&owner, "/");
    let cached = TempDir::new();
    get(&site, &cached, &target).await.unwrap();

    let node = a().node();
    let clock = Clock::Trusted(DAY);
    for issued_at in [DAY, DAY - 1] {
        let manifest = IdentityManifest::first(issued_at, vec![]).sign(&owner.key);
        let _ = node.peers().update(&owner.id(), &manifest.unwrap(), clock);
    }
    let (mut alice, bob) = pair(&node, &b().node()).await;
    tokio::spawn(honest(bob, site.store()));
    let error = fetch(&mut alice, &cached.store(), &target, LIMIT, |_, _| ()).await;
    assert!(matches!(error, Err(FetchError::Identity(_))), "{error:?}");
}

/// Единственный чанк уже лежит в прерванной загрузке.
#[tokio::test]
async fn single_chunk_is_not_written_twice() {
    let (site, reader) = (TempDir::new(), TempDir::new());
    let data = sample(CHUNK);
    publish(&site, &b(), "/", &data);
    let (target, _) = file(&data);
    let Target::Immutable { merkle_root } = target else {
        unreachable!()
    };
    let name = bs58::encode(merkle_root).into_string();
    reader.store();
    std::fs::write(reader.0.join("parts").join(name), &data).unwrap();
    let fetched = get(&site, &reader, &target).await.unwrap();
    assert_eq!(saved(&reader, &fetched.content), data);
}

// ------------------------------------------------------------- ответы узла

/// Какой фрейм положен на какой запрос (§7.2.4).
#[test]
fn reply_types() {
    let site = TempDir::new();
    let store = site.store();
    let (one, two) = (sample(CHUNK), sample(CHUNK + 1));
    publish(&site, &b(), "one", &one);
    publish(&site, &b(), "two", &two);
    let by_hash = |data: &[u8]| {
        let Target::Immutable { merkle_root } = file(data).0 else {
            unreachable!()
        };
        resource(&store, GetResource::Immutable { merkle_root })
    };
    let typ = |reply: Reply| reply.map(|(typ, _)| typ).map_err(|Refusal(code, _)| code);
    assert_eq!(typ(by_hash(&one)), Ok(FrameType::DataResponse));
    assert_eq!(typ(by_hash(&two)), Ok(FrameType::ImmutableManifest));
    assert_eq!(typ(by_hash(b"other")), Err(ErrorCode::NotFound));

    // Две подписанные версии с одним номером: манифест больше не отдают.
    let query = || GetResource::Mutable {
        identity: *b().id().as_bytes(),
        path_hash: path_hash("one"),
    };
    assert_eq!(
        typ(resource(&store, query())),
        Ok(FrameType::ResourceManifest)
    );
    let other = TempDir::new();
    publish(&other, &b(), "one", b"fork");
    let wire = other
        .store()
        .manifest(b().id().as_bytes(), &path_hash("one"));
    let wire = wire.unwrap().unwrap();
    let clock = Clock::Trusted(DAY);
    let forked = store.accept(&b().id(), &path_hash("one"), &wire, clock);
    assert!(forked.is_err());
    assert_eq!(typ(resource(&store, query())), Err(ErrorCode::ForkDetected));
}

#[tokio::test]
async fn answers_to_odd_requests() {
    let site = TempDir::new();
    publish(&site, &b(), "/", &sample(2 * CHUNK));
    let Target::Immutable { merkle_root } = file(&sample(2 * CHUNK)).0 else {
        unreachable!()
    };
    let (mut alice, mut bob) = pair(&a().node(), &b().node()).await;
    let (asker, handle) = (alice.handle().clone(), bob.handle().clone());
    let chunk = |index| {
        let request = ChunkRequest {
            merkle_root,
            index,
            wants_proof: true,
        };
        request.serialize()
    };
    let plain = Flags::empty();
    let cases = [
        (FrameType::GetResource, plain, vec![], ErrorCode::BadRequest),
        (
            FrameType::GetResource,
            plain,
            vec![2; 33],
            ErrorCode::BadRequest,
        ),
        (
            FrameType::ChunkReq,
            plain,
            vec![0; 38],
            ErrorCode::BadRequest,
        ),
        (
            FrameType::ChunkReq,
            plain,
            chunk(2),
            ErrorCode::ChunkNotFound,
        ),
        (
            FrameType::ChunkReq,
            plain,
            vec![0; 37],
            ErrorCode::ChunkNotFound,
        ),
        (
            FrameType::ChunkReq,
            Flags::COMPRESSED,
            chunk(0),
            ErrorCode::NotSupported,
        ),
        (FrameType::FindNode, plain, vec![], ErrorCode::NotSupported),
    ];
    for (typ, flags, payload, expected) in cases {
        let id = asker.request(typ, flags, &payload).await.unwrap();
        let message = bob.receive().await.unwrap();
        let answer = answer(&site.store(), &handle, &message).await.unwrap();
        assert!(matches!(answer, Answer::Refused(code) if code == expected));
        let message = alice.receive().await.unwrap();
        let Frame::Plain { header, payload } = message.frame().unwrap() else {
            panic!("{message:?}");
        };
        assert_eq!((header.typ, header.req_id), (FrameType::Error, id));
        let error = ErrorMessage::parse(payload).unwrap();
        assert_eq!(error.code, expected as u8);
    }

    // На ответы и рассылку не отвечают.
    let sent = asker.respond(1, FrameType::ChunkData, plain, b"");
    sent.await.unwrap();
    asker.request(FrameType::MsgFeed, plain, b"").await.unwrap();
    for _ in 0..2 {
        let message = bob.receive().await.unwrap();
        let ignored = answer(&site.store(), &handle, &message).await.unwrap();
        assert!(matches!(ignored, Answer::Ignored));
    }

    // Файл испорчен на диске: собеседник видит «не найдено», а мы — причину.
    let content = std::fs::read_dir(site.0.join("content")).unwrap();
    let path = content.into_iter().next().unwrap().unwrap().path();
    let mut bytes = std::fs::read(&path).unwrap();
    bytes[5] ^= 1;
    std::fs::write(&path, bytes).unwrap();
    asker
        .request(FrameType::ChunkReq, plain, &chunk(0))
        .await
        .unwrap();
    let message = bob.receive().await.unwrap();
    let failed = answer(&site.store(), &handle, &message).await.unwrap();
    assert!(matches!(failed, Answer::Failed(StoreError::Corrupt(_))));
    let message = alice.receive().await.unwrap();
    let frame = message.frame().unwrap();
    let error = ErrorMessage::parse(payload(&frame).unwrap()).unwrap();
    assert_eq!(error.code, ErrorCode::ChunkNotFound as u8);
}

/// Параллельная загрузка по настоящим QUIC streams: файл из многих чанков
/// собирается целиком, а обслуживают его несколько сессий одного соединения.
#[tokio::test]
async fn parallel_download_over_quic_streams() {
    use crate::transport::{ParallelPeer, Quic};

    let (site, reader) = (TempDir::new(), TempDir::new());
    let data = sample(24 * CHUNK);
    publish(&site, &b(), "big", &data);
    let store = site.store();
    let bob = b().node();
    let server = Quic::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = server.local_addr().unwrap();
    let served = Arc::new(AtomicU32::new(0));
    let task = tokio::spawn({
        let served = served.clone();
        async move {
            while let Some(incoming) = server.accept().await {
                let node = bob.clone();
                let store = store.clone();
                let served = served.clone();
                tokio::spawn(async move {
                    if let Ok((first, link)) = node.accept_quic_link(incoming).await {
                        served.fetch_add(1, Ordering::Relaxed);
                        let (node2, store2, served2) =
                            (node.clone(), store.clone(), served.clone());
                        tokio::spawn(async move {
                            while let Some(session) = node2.accept_quic_stream(&link).await {
                                if let Ok(session) = session {
                                    served2.fetch_add(1, Ordering::Relaxed);
                                    tokio::spawn(honest(session, store2.clone()));
                                }
                            }
                        });
                        honest(first, store).await;
                    }
                });
            }
        }
    });

    let alice = a().node();
    let client = Quic::client().unwrap();
    let expected = b().id();
    let (mut session, link) = alice
        .connect_quic_link(&client, addr, Some(&expected))
        .await
        .unwrap();
    let peer = ParallelPeer::Quic(link);
    let mut seen = Vec::new();
    let fetched = fetch_parallel(
        &mut session,
        Some(&peer),
        &reader.store(),
        &page(&b(), "big"),
        LIMIT,
        |done, all| seen.push((done, all)),
    )
    .await
    .unwrap();
    assert_eq!(saved(&reader, &fetched.content), data);
    assert_eq!(seen.last(), Some(&(24, 24)));
    // Основная сессия плюс параллельные: загрузка действительно делилась.
    assert!(
        served.load(Ordering::Relaxed) >= 4,
        "served={}",
        served.load(Ordering::Relaxed)
    );
    task.abort();
    client.close().await;
}

/// Честный узел с подписками: отвечает и рассылает push.
async fn honest_subscribed(mut session: Session, store: Store, subs: Arc<Subscriptions>) {
    let handle = session.handle().clone();
    while let Ok(message) = session.receive().await {
        if answer_subscribed(&store, &subs, &handle, &message)
            .await
            .is_err()
        {
            break;
        }
    }
}

#[tokio::test]
async fn subscribe_pushes_new_versions_once() {
    let (site, reader) = (TempDir::new(), TempDir::new());
    publish(&site, &b(), "/", b"#one\n");
    let (mut alice, bob) = pair(&a().node(), &b().node()).await;
    let subs = Arc::new(Subscriptions::new());
    tokio::spawn(honest_subscribed(bob, site.store(), subs.clone()));
    let (identity, root) = (b().id(), path_hash("/"));

    // Подписка отвечает текущим манифестом.
    let wire = subscribe(&mut alice, &identity, &root).await.unwrap();
    let accepted = accept_manifest(
        &reader.store(),
        alice.handle().node(),
        &identity,
        &root,
        &wire,
    )
    .await
    .unwrap();
    assert_eq!(accepted.sequence, 1);

    // Новая версия у владельца: подписчику уходит незапрошенный манифест.
    publish(&site, &b(), "/", b"#two\n");
    let wire2 = site
        .store()
        .manifest(identity.as_bytes(), &root)
        .unwrap()
        .unwrap();
    subs.notify(identity.as_bytes(), &root, &wire2).await;
    let message = alice.receive().await.unwrap();
    match message.frame().unwrap() {
        Frame::Plain { header, payload } => {
            assert_eq!(header.typ, FrameType::ResourceManifest);
            assert_eq!(header.req_id, 0);
            assert!(!header.flags.contains(Flags::RESPONSE));
            assert_eq!(payload, wire2.as_slice());
        }
        other => panic!("{other:?}"),
    }
    // Та же версия повторно не шлётся.
    subs.notify(identity.as_bytes(), &root, &wire2).await;
    assert!(
        tokio::time::timeout(Duration::from_millis(200), alice.receive())
            .await
            .is_err()
    );

    // Отписка работает, и после неё push не приходит.
    unsubscribe(&mut alice, &identity, &root).await.unwrap();
    publish(&site, &b(), "/", b"#three\n");
    let wire3 = site
        .store()
        .manifest(identity.as_bytes(), &root)
        .unwrap()
        .unwrap();
    subs.notify(identity.as_bytes(), &root, &wire3).await;
    assert!(
        tokio::time::timeout(Duration::from_millis(200), alice.receive())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn subscribe_absent_resource_and_old_peer() {
    let (site, _reader) = (TempDir::new(), TempDir::new());
    publish(&site, &b(), "/", b"#here\n");
    let (mut alice, bob) = pair(&a().node(), &b().node()).await;
    let subs = Arc::new(Subscriptions::new());
    tokio::spawn(honest_subscribed(bob, site.store(), subs));
    let error = subscribe(&mut alice, &b().id(), &path_hash("missing"))
        .await
        .unwrap_err();
    assert!(
        matches!(&error, FetchError::Refused(message) if message.code == 0x01),
        "{error:?}"
    );

    // Узел без подписок: честный старый `answer` отвечает NOT_SUPPORTED.
    let (mut alice, bob) = pair(&a().node(), &b().node()).await;
    tokio::spawn(honest(bob, site.store()));
    let error = subscribe(&mut alice, &b().id(), &path_hash("/"))
        .await
        .unwrap_err();
    assert!(
        matches!(&error, FetchError::Refused(message) if message.code == 0x04),
        "{error:?}"
    );
}
