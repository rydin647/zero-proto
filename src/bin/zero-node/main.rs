// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 rydin647

//! `zero-node`: живой узел zero://, который раздаёт и скачивает страницы.
//!
//! ```text
//! zero-node publish FILE [PATH]             опубликовать файл
//! zero-node unpublish PATH                  удалить страницу
//! zero-node listen [ADDR] [--hidden]        раздавать страницы (0.0.0.0:7777)
//! zero-node nearby                          показать узлы в локальной сети
//! zero-node get [HOST:PORT] URI [-o FILE]   скачать страницу или файл
//! zero-node connect [HOST:PORT] zero://ID   соединиться и мерить задержку
//! zero-node watch [HOST:PORT] URI        следить за обновлениями страницы
//! zero-node ui                             интерактивный ZeroUI-демо просмотр
//! zero-node wiki <НАЗВАНИЕ>               статья Википедии как ZeroText (мост)
//! zero-node wiki-import <НАЗВАНИЕ> [ПУТЬ] импортировать статью и опубликовать у себя
//! zero-node browse [АДРЕС]                минимальный браузер: страницы, история, единый поиск
//! zero-node id                              показать свой адрес
//! ```
//!
//! Без `HOST:PORT` узел ищется в локальной сети через mDNS. Соединения идут по
//! QUIC, а если UDP не проходит — по TCP на том же порту.
//!
//! `--dir PATH` задаёт каталог с ключами и состоянием, по умолчанию
//! `~/.zero-node`. Одно устройство — один каталог: у копий был бы общий SEQ.
//! Несколько команд с одним каталогом одновременно работать могут.
//!
//! Ключ identity здесь лежит рядом с ключом устройства. Для пробного узла этого
//! хватит, а настоящий хранят отдельно, лучше оффлайн (§3.3).

mod browser;
mod render;
mod state;
mod ui;

use std::error::Error;
use std::fs::{File, OpenOptions};
use std::future::Future;
use std::io::{self, IsTerminal, Read, Write};
use std::net::{SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::net::TcpListener;
use tokio::sync::{watch, OwnedSemaphorePermit, Semaphore};
use tokio::time::{sleep, timeout};
use zero_proto::chain::Clock;
use zero_proto::control::ErrorMessage;
use zero_proto::crypto::IdentityPublicKey;
use zero_proto::discovery::{self, announce, Found, Search};
use zero_proto::fetch::{
    accept_manifest, answer_subscribed, download_content, fetch_parallel, subscribe, unsubscribe,
    Answer, FetchError, Fetched, Subscriptions,
};
use zero_proto::frame::{Flags, Frame, FrameType};
use zero_proto::storage::{Store, StoreError};
use zero_proto::transport::{Carrier, Node, ParallelPeer, Quic, Session, TransportError};
use zero_proto::uri::{self, Target, Uri};
use zero_proto::webbridge::{fetch_wikipedia, wikipedia_to_zerotext, BridgeError, WikiArticle};
use zero_proto::zerotext::{Document, MAX_DOCUMENT_SIZE};

use state::{open, State};

const DEFAULT_PORT: u16 = 7777;
const MAX_SESSIONS: usize = 64;
/// Сколько искать узел в локальной сети.
const SEARCH_TIME: Duration = Duration::from_secs(10);
const NEARBY_TIME: Duration = Duration::from_secs(5);
const PING_EVERY: Duration = Duration::from_secs(2);
/// Сколько места занимает скачанное, и предел для одного файла (§5.6).
const CACHE_SIZE: u64 = 1 << 30;
const ZEROTEXT: &str = "text/zerotext";

const USAGE: &str = "\
zero-node [--dir КАТАЛОГ] publish ФАЙЛ [ПУТЬ] [--mime ТИП]
zero-node [--dir КАТАЛОГ] unpublish ПУТЬ
zero-node [--dir КАТАЛОГ] listen [АДРЕС:ПОРТ] [--hidden]
zero-node [--dir КАТАЛОГ] nearby
zero-node [--dir КАТАЛОГ] get [ХОСТ:ПОРТ] zero://АДРЕС [-o ФАЙЛ]
zero-node [--dir КАТАЛОГ] connect [ХОСТ:ПОРТ] zero://IDENTITY
zero-node [--dir КАТАЛОГ] watch [ХОСТ:ПОРТ] zero://АДРЕС
zero-node [--dir КАТАЛОГ] wiki НАЗВАНИЕ
zero-node [--dir КАТАЛОГ] wiki-import НАЗВАНИЕ [ПУТЬ]
zero-node [--dir КАТАЛОГ] browse [АДРЕС]
zero-node [--dir КАТАЛОГ] ui
zero-node [--dir КАТАЛОГ] id";

type Result<T> = std::result::Result<T, Box<dyn Error>>;

#[tokio::main]
async fn main() {
    if let Err(error) = run().await {
        eprintln!("ошибка: {error}");
        std::process::exit(1);
    }
}

async fn run() -> Result<()> {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let mime = option(&mut args, "--mime")?;
    let output = option(&mut args, "-o")?;
    let dir = match option(&mut args, "--dir")? {
        Some(dir) => PathBuf::from(dir),
        None => {
            let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"));
            PathBuf::from(home.ok_or("не найден домашний каталог, укажите --dir")?)
                .join(".zero-node")
        }
    };
    let hidden = args.iter().position(|arg| arg == "--hidden");
    let hidden = hidden.map(|at| args.remove(at)).is_some();
    let command = args.first().cloned().unwrap_or_default();
    if mime.is_some() && command != "publish" || output.is_some() && command != "get" {
        return Err("--mime только для publish, а -o только для get".into());
    }
    if hidden && command != "listen" {
        return Err("--hidden только для listen".into());
    }
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["id"] => {
            let state = open(&dir)?;
            println!("{}", page(state.node.identity(), uri::Path::root()));
            Ok(())
        }
        ["publish", file] => publish(&open(&dir)?, file, "/", mime.as_deref()),
        ["publish", file, path] => publish(&open(&dir)?, file, path, mime.as_deref()),
        ["unpublish", path] => unpublish(&open(&dir)?, path),
        ["listen"] => listen(open(&dir)?, &format!("0.0.0.0:{DEFAULT_PORT}"), hidden).await,
        ["listen", addr] => listen(open(&dir)?, addr, hidden).await,
        ["nearby"] => nearby(open(&dir)?).await,
        ["get", uri] => get(open(&dir)?, None, uri, output.as_deref()).await,
        ["get", host, uri] => get(open(&dir)?, Some(host), uri, output.as_deref()).await,
        ["connect", uri] => connect(open(&dir)?, None, uri).await,
        ["connect", host, uri] => connect(open(&dir)?, Some(host), uri).await,
        ["watch", uri] => watch(open(&dir)?, None, uri).await,
        ["watch", host, uri] => watch(open(&dir)?, Some(host), uri).await,
        ["ui"] => ui::run(),
        ["browse"] => browser::run(open(&dir)?, None).await,
        ["browse", address] => browser::run(open(&dir)?, Some(address)).await,
        ["wiki", title] => wiki_print(title).await,
        ["wiki-import", title] => wiki_import(&open(&dir)?, title, None).await,
        ["wiki-import", title, path] => wiki_import(&open(&dir)?, title, Some(path)).await,
        _ => {
            eprintln!("{USAGE}");
            std::process::exit(2);
        }
    }
}

/// Вынимает из `args` параметр вместе со значением.
fn option(args: &mut Vec<String>, name: &str) -> Result<Option<String>> {
    let Some(at) = args.iter().position(|arg| arg == name) else {
        return Ok(None);
    };
    if at + 1 == args.len() {
        return Err(format!("после {name} нужно значение").into());
    }
    args.remove(at);
    Ok(Some(args.remove(at)))
}

// ------------------------------------------------------------- публикация

fn publish(state: &State, file: &str, path: &str, mime: Option<&str>) -> Result<()> {
    let path = parse_path(path)?;
    let context = |error: io::Error| format!("{file}: {error}");
    let mime = mime.unwrap_or_else(|| mime_by_name(file));
    let mut source: Box<dyn Read> = Box::new(File::open(file).map_err(context)?);
    if mime == ZEROTEXT {
        // Сломанную страницу лучше заметить здесь, чем у читателей.
        let mut text = Vec::new();
        source
            .take(MAX_DOCUMENT_SIZE as u64 + 1)
            .read_to_end(&mut text)
            .map_err(context)?;
        if Document::parse(&text)?.truncated {
            eprintln!("внимание: страница больше лимитов ZeroText, конец не покажут");
        }
        source = Box::new(io::Cursor::new(text));
    }
    let Clock::Trusted(now) = state.node.clock() else {
        return Err("системное время раньше 2026 года: исправьте часы".into());
    };
    let manifest = state
        .site
        .publish(&state.identity, &path.hash(), source, mime, now)?;
    let published = manifest.published.ok_or("страница не опубликована")?;
    let content = published.content;
    let merkle_root = content.merkle_root;
    println!(
        "опубликовано: версия {}, {} Б, {mime}",
        manifest.sequence, content.size
    );
    let page = page(state.node.identity(), path);
    println!("  страница: {page}");
    println!(
        "  файл:     {}",
        Uri::new(Target::Immutable { merkle_root })
    );
    let host = lan_address().map_or_else(|| "АДРЕС_ЭТОГО_УЗЛА".to_owned(), |ip| ip.to_string());
    println!("раздать:  zero-node listen");
    println!("скачать:  zero-node get {page}            (в той же сети Wi-Fi)");
    println!("          zero-node get {host}:{DEFAULT_PORT} {page}");
    Ok(())
}

fn unpublish(state: &State, path: &str) -> Result<()> {
    let path = parse_path(path)?;
    let Clock::Trusted(now) = state.node.clock() else {
        return Err("системное время раньше 2026 года: исправьте часы".into());
    };
    match state.site.unpublish(&state.identity, &path.hash(), now)? {
        Some(manifest) => println!("страница удалена, версия {}", manifest.sequence),
        None => return Err("такой страницы нет".into()),
    }
    Ok(())
}

async fn wiki_fetch(title: &str) -> Result<WikiArticle> {
    fetch_wikipedia(title).await.map_err(|error| match error {
        BridgeError::ArticleNotFound => {
            Box::<dyn Error>::from(format!("статья «{title}» не нашлась в Википедии"))
        }
        other => Box::<dyn Error>::from(format!("мост Википедии: {other}")),
    })
}

async fn wiki_print(title: &str) -> Result<()> {
    let article = wiki_fetch(title).await?;
    print!("{}", wikipedia_to_zerotext(&article));
    Ok(())
}

fn wiki_slug(title: &str) -> String {
    let slug: String = title
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let slug = slug.trim_matches('_');
    if slug.is_empty() {
        "article".to_owned()
    } else {
        slug.to_owned()
    }
}

async fn wiki_import(state: &State, title: &str, path: Option<&str>) -> Result<()> {
    let article = wiki_fetch(title).await?;
    let text = wikipedia_to_zerotext(&article);
    let wanted = path.map_or_else(
        || format!("/wiki/{}", wiki_slug(&article.title)),
        str::to_owned,
    );
    let path = parse_path(&wanted)?;
    let Clock::Trusted(now) = state.node.clock() else {
        return Err("системное время раньше 2026 года: исправьте часы".into());
    };
    let manifest = state.site.publish(
        &state.identity,
        &path.hash(),
        std::io::Cursor::new(text.into_bytes()),
        ZEROTEXT,
        now,
    )?;
    let published = manifest.published.ok_or("страница не опубликована")?;
    let content = published.content;
    println!(
        "импортировано из Википедии: «{}», версия {}, {} Б, {ZEROTEXT}",
        article.title, manifest.sequence, content.size
    );
    let page = page(state.node.identity(), path);
    println!("  страница: {page}");
    println!("раздать:  zero-node listen");
    println!("скачать:  zero-node get {page}            (в той же сети Wi-Fi)");
    Ok(())
}

/// В командной строке `/about` и `about` — одно и то же.
fn parse_path(path: &str) -> Result<uri::Path> {
    Ok(uri::Path::parse(path.strip_prefix('/').unwrap_or(path))?)
}

fn mime_by_name(file: &str) -> &'static str {
    let extension = Path::new(file).extension().unwrap_or_default();
    match extension.to_ascii_lowercase().to_str() {
        Some("zt" | "md") => ZEROTEXT,
        Some("txt") => "text/plain",
        Some("avif") => "image/avif",
        Some("json") => "application/json",
        Some("opus") => "audio/opus",
        Some("zip") => "application/zip",
        _ => "application/octet-stream",
    }
}

// ---------------------------------------------------------------- раздача

async fn listen(state: State, addr: &str, hidden: bool) -> Result<()> {
    let busy = |error: io::Error| format!("не удалось занять {addr}: {error}");
    let listener = TcpListener::bind(addr).await.map_err(busy)?;
    let local = listener.local_addr()?;
    let quic = Quic::bind(local).map_err(busy)?;
    println!("слушаю {local}, QUIC и TCP");
    let reachable = match local.ip() {
        ip if ip.is_unspecified() => lan_address().map(|ip| SocketAddr::new(ip, local.port())),
        _ => Some(local),
    };
    let reachable = reachable.map_or_else(
        || format!("АДРЕС_ЭТОГО_УЗЛА:{}", local.port()),
        |addr| addr.to_string(),
    );
    let page = page(state.node.identity(), uri::Path::root());
    println!("подключиться с другого устройства:\n  zero-node connect {reachable} {page}");

    let (stop, mut stopped) = watch::channel(());
    let discovery = tokio::spawn({
        let node = state.node.clone();
        async move {
            // Узел на 127.0.0.1 из сети недоступен, объявлять его незачем.
            if hidden || local.ip().is_loopback() {
                return;
            }
            println!("в той же сети Wi-Fi адрес не нужен:\n  zero-node connect {page}");
            let stop = async {
                let _ = stopped.changed().await;
            };
            if let Err(error) = announce(node.identity(), local.port(), stop).await {
                eprintln!("автопоиск не работает, нужен адрес: {error}");
            }
        }
    });

    let subscriptions = Arc::new(Subscriptions::new());
    // `publish` — отдельная команда того же каталога: работающий `listen`
    // узнаёт о новой версии поллингом своего хранилища раз в секунду и
    // шлёт push подписчикам (§7.2.10).
    {
        let subscriptions = subscriptions.clone();
        let store = state.site.clone();
        tokio::spawn(async move {
            loop {
                sleep(Duration::from_secs(1)).await;
                for (identity, path_hash) in subscriptions.keys() {
                    if let Ok(Some(wire)) = store.manifest(&identity, &path_hash) {
                        subscriptions.notify(&identity, &path_hash, &wire).await;
                    }
                }
            }
        });
    }
    let slots = Arc::new(Semaphore::new(MAX_SESSIONS));
    let accept = async {
        loop {
            // Место занимается до accept: лишние соединения ждут в очереди.
            let slot = slots.clone().acquire_owned().await?;
            tokio::select! {
                accepted = listener.accept() => match accepted {
                    Ok((stream, from)) => {
                        let node = state.node.clone();
                        let session = async move { node.accept(stream).await };
                        tokio::spawn(serve(
                            session,
                            state.site.clone(),
                            subscriptions.clone(),
                            from,
                            "TCP",
                            slot,
                        ));
                    }
                    Err(error) => {
                        // Например, кончились файловые дескрипторы.
                        eprintln!("accept: {error}");
                        sleep(Duration::from_secs(1)).await;
                    }
                },
                Some(incoming) = quic.accept() => {
                    let from = incoming.remote_address();
                    let node = state.node.clone();
                    let site = state.site.clone();
                    let slots = slots.clone();
                    let subscriptions = subscriptions.clone();
                    tokio::spawn(async move {
                        match node.accept_quic_link(incoming).await {
                            Ok((first, link)) => {
                                // Дополнительные streams того же соединения
                                // принимаются отдельно: параллельная загрузка
                                // не должна ждать конца первой сессии.
                                let acceptor_node = node.clone();
                                let acceptor_site = site.clone();
                                let acceptor_subs = subscriptions.clone();
                                tokio::spawn(async move {
                                    while let Some(session) =
                                        acceptor_node.accept_quic_stream(&link).await
                                    {
                                        let Ok(slot) = slots.clone().acquire_owned().await
                                        else {
                                            break;
                                        };
                                        let from = link.remote_addr();
                                        tokio::spawn(serve(
                                            async move { session },
                                            acceptor_site.clone(),
                                            acceptor_subs.clone(),
                                            from,
                                            "QUIC",
                                            slot,
                                        ));
                                    }
                                });
                                serve(
                                    async move { Ok(first) },
                                    site,
                                    subscriptions.clone(),
                                    from,
                                    "QUIC",
                                    slot,
                                )
                                .await;
                            }
                            Err(error) => {
                                println!("[{from}] рукопожатие не удалось: {error}")
                            }
                        }
                    });
                }
            }
        }
    };
    tokio::select! {
        result = accept => return result,
        result = tokio::signal::ctrl_c() => result?,
    }
    // Пусть соседи сразу узнают, что узла больше нет.
    drop(stop);
    let _ = tokio::join!(discovery, quic.close());
    println!("остановлено");
    Ok(())
}

async fn serve(
    session: impl Future<Output = std::result::Result<Session, TransportError>>,
    site: Store,
    subscriptions: Arc<Subscriptions>,
    from: SocketAddr,
    carrier: &str,
    _slot: OwnedSemaphorePermit,
) {
    let mut session = match session.await {
        Ok(session) => session,
        Err(error) => return println!("[{from}] рукопожатие не удалось: {error}"),
    };
    let handle = session.handle().clone();
    let peer = page(handle.identity(), uri::Path::root());
    println!("[{from}] подключился {peer}, {carrier}");
    let reason = loop {
        let message = match session.receive().await {
            Ok(message) => message,
            Err(reason) => break reason,
        };
        let Ok(frame) = message.frame() else { continue };
        let typ = frame.header().typ;
        match answer_subscribed(&site, &subscriptions, &handle, &message).await {
            // Чанков могут быть тысячи.
            Ok(Answer::Sent(FrameType::ChunkData)) | Ok(Answer::Ignored) => {}
            Ok(Answer::Sent(reply)) => println!("[{from}] {typ:?} → {reply:?}"),
            Ok(Answer::Refused(code)) => println!("[{from}] {typ:?} → {}", code.name()),
            Ok(Answer::Failed(error)) => eprintln!("[{from}] {typ:?} → {error}"),
            Err(reason) => break reason,
        }
    };
    subscriptions.remove_session(handle.id());
    println!("[{from}] отключился: {reason}");
}

// ------------------------------------------------------------ подписки

async fn watch(state: State, host: Option<&str>, uri: &str) -> Result<()> {
    let uri = Uri::parse(uri)?;
    let Target::Mutable { identity, path } = uri.target() else {
        return Err("watch работает только со страницей zero://ID/путь".into());
    };
    let (identity, path_hash) = (*identity, path.hash());
    if identity == *state.node.identity() {
        return Err("это страница этого же узла".into());
    }
    let quic = Quic::client()?;
    let (mut session, peer) = reach(&state.node, &quic, host, Some(&identity)).await?;
    let wire = match subscribe(&mut session, &identity, &path_hash).await {
        Ok(wire) => wire,
        Err(FetchError::BadResponse(message)) if message.contains("support") => {
            session.close().await;
            quic.close().await;
            return Err(
                "узел не поддерживает подписки: обновите zero-node на обоих устройствах".into(),
            );
        }
        Err(error) => {
            session.close().await;
            quic.close().await;
            return Err(error.into());
        }
    };
    show_manifest(
        &state,
        &mut session,
        peer.as_ref(),
        &identity,
        &path_hash,
        &wire,
    )
    .await?;
    eprintln!("слушаю обновления, выход — Ctrl+C");
    let listening: Result<()> = async {
        loop {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => break,
                message = session.receive() => {
                    let message = message?;
                    let frame = message.frame()?;
                    let header = *frame.header();
                    match frame {
                        Frame::Plain { payload, .. }
                            if header.typ == FrameType::ResourceManifest
                                && !header.flags.contains(Flags::RESPONSE) =>
                        {
                            // Push о новой версии (§7.2.10): манифест уже на месте.
                            if let Err(error) = show_manifest(
                                &state,
                                &mut session,
                                peer.as_ref(),
                                &identity,
                                &path_hash,
                                payload,
                            )
                            .await
                            {
                                eprintln!("обновление не принято: {error}");
                            }
                        }
                        Frame::Plain { payload, .. } if header.typ == FrameType::Error => {
                            if let Some(error) = ErrorMessage::parse(payload) {
                                println!("узел сообщил: {error}");
                            }
                        }
                        _ => {
                            session
                                .handle()
                                .error(header.req_id, zero_proto::control::ErrorCode::NotSupported, "")
                                .await?;
                        }
                    }
                }
            }
        }
        Ok(())
    }
    .await;
    let _ = unsubscribe(&mut session, &identity, &path_hash).await;
    session.close().await;
    quic.close().await;
    println!("отключено от обновлений");
    listening
}

/// Принимает манифест страницы, докачивает содержимое и показывает страницу.
async fn show_manifest(
    state: &State,
    session: &mut Session,
    peer: Option<&ParallelPeer>,
    identity: &zero_proto::crypto::IdentityPublicKey,
    path_hash: &zero_proto::crypto::Hash,
    wire: &[u8],
) -> Result<()> {
    let accepted = accept_manifest(&state.cache, &state.node, identity, path_hash, wire).await?;
    if accepted.over_gap {
        eprintln!("принято через разрыв: часть прежних версий этот узел не видел");
    }
    download_content(
        session,
        peer,
        Some(identity),
        &state.cache,
        &accepted.source,
        CACHE_SIZE,
        |_, _| {},
    )
    .await?;
    let fetched = Fetched {
        content: accepted.source.content().clone(),
        sequence: Some(accepted.sequence),
        over_gap: accepted.over_gap,
    };
    eprintln!(
        "версия {}: {} Б, {}",
        accepted.sequence,
        fetched.content.size,
        fetched.content.mime.escape_debug()
    );
    show(&state.cache, &fetched, None)
}

// ----------------------------------------------------------- поиск узлов

async fn nearby(state: State) -> Result<()> {
    let mut search = Search::start().await.map_err(no_network)?;
    let mut count = 0;
    eprintln!("ищу {} с...", NEARBY_TIME.as_secs());
    let show = async {
        loop {
            let Found { identity, addr } = search.next().await;
            if identity != *state.node.identity() {
                println!("{addr}  {}", page(&identity, uri::Path::root()));
                count += 1;
            }
        }
    };
    let _: std::result::Result<(), _> = timeout(NEARBY_TIME, show).await;
    match count {
        0 => eprintln!("никого не видно. {NOT_FOUND}"),
        _ => eprintln!("найдено: {count}. Настоящие ли они, проверяется при соединении"),
    }
    Ok(())
}

const NOT_FOUND: &str = "\
Проверьте: оба устройства в одной сети Wi-Fi, на другом работает \
zero-node listen, экран телефона включён. В гостевых сетях устройства часто \
изолированы. Можно указать адрес вручную: ХОСТ:ПОРТ";

fn no_network(error: io::Error) -> String {
    match error.kind() {
        io::ErrorKind::NetworkUnreachable => {
            "нет локальной сети: подключитесь к Wi-Fi или укажите ХОСТ:ПОРТ".to_owned()
        }
        _ => format!("автопоиск не работает: {error}"),
    }
}

/// Соединяется с узлом по адресу, а без адреса ищет его в локальной сети.
async fn reach(
    node: &Arc<Node>,
    quic: &Quic,
    host: Option<&str>,
    expected: Option<&IdentityPublicKey>,
) -> Result<(Session, Option<ParallelPeer>)> {
    let (session, carrier, link) = match (host, expected) {
        (Some(host), _) => node.dial_link(quic, host, expected).await?,
        (None, Some(identity)) => {
            eprintln!("ищу узел в локальной сети...");
            let found = discovery::connect_link(node, quic, identity, SEARCH_TIME).await;
            let found = found.map_err(|error| match error {
                TransportError::Io(kind) => no_network(kind.into()),
                error => error.to_string(),
            });
            found?.ok_or_else(|| format!("узел не найден. {NOT_FOUND}"))?
        }
        (None, None) => {
            return Err("файл по хэшу может быть у кого угодно, укажите ХОСТ:ПОРТ".into())
        }
    };
    let addr = session.handle().remote_addr();
    let addr = addr.map_or_else(String::new, |addr| addr.to_string());
    let carrier_name = match carrier {
        Carrier::Quic => "QUIC",
        Carrier::Tcp => "TCP",
    };
    eprintln!("соединение с {addr}, {carrier_name}");
    // Параллельные сессии: по QUIC — ещё streams этого соединения, по TCP —
    // ещё соединения к тому же адресу.
    let peer = match (link, session.handle().remote_addr()) {
        (Some(link), _) => Some(ParallelPeer::Quic(link)),
        (None, Some(addr)) if carrier == Carrier::Tcp => Some(ParallelPeer::Tcp(addr)),
        _ => None,
    };
    Ok((session, peer))
}

// --------------------------------------------------------------- загрузка

async fn get(state: State, host: Option<&str>, uri: &str, output: Option<&str>) -> Result<()> {
    let uri = Uri::parse(uri)?;
    let owner = match uri.target() {
        Target::Mutable { identity, .. } => Some(identity),
        // Файл подтверждает себя сам, кто бы его ни отдал.
        Target::Immutable { .. } => None,
    };
    if owner == Some(state.node.identity()) {
        return Err("это страница этого же узла".into());
    }
    let started = Instant::now();
    let quic = Quic::client()?;
    let (mut session, peer) = reach(&state.node, &quic, host, owner).await?;
    let mut unfinished_line = false;
    let progress = |done, all| {
        if all > 1 {
            eprint!("\rчанков: {done} из {all}");
            unfinished_line = true;
        }
    };
    let cache = &state.cache;
    let result = fetch_parallel(
        &mut session,
        peer.as_ref(),
        cache,
        uri.target(),
        CACHE_SIZE,
        progress,
    )
    .await;
    if unfinished_line {
        eprintln!();
    }
    session.close().await;
    quic.close().await;
    let fetched = result?;

    let version = fetched.sequence.map_or_else(String::new, |sequence| {
        format!("подпись владельца верна, версия {sequence}, ")
    });
    eprintln!(
        "{version}дерево Меркла сошлось: {} Б, {}, {:.1} с",
        fetched.content.size,
        fetched.content.mime.escape_debug(),
        started.elapsed().as_secs_f64()
    );
    if fetched.over_gap {
        eprintln!("принято через разрыв: часть прежних версий этот узел не видел");
    }
    let shown = show(cache, &fetched, output);
    if let Some(StoreError::Corrupt(_)) = shown.as_ref().err().and_then(|e| e.downcast_ref()) {
        cache.remove(&fetched.content.merkle_root)?;
        return Err("файл в кэше был повреждён и удалён, запустите команду ещё раз".into());
    }
    shown?;
    cache.trim(CACHE_SIZE)?;
    Ok(())
}

fn show(cache: &Store, fetched: &Fetched, output: Option<&str>) -> Result<()> {
    let stored = cache.content(&fetched.content.merkle_root)?;
    let mut stored = stored.ok_or("файл пропал из кэша")?;
    if let Some(path) = output {
        let file = OpenOptions::new().write(true).create_new(true).open(path);
        let file = file.map_err(|error| format!("{path}: {error}"))?;
        stored.copy_to(&file)?;
        file.sync_all()?;
        eprintln!("сохранено в {path}");
    } else if fetched.content.mime == ZEROTEXT {
        if fetched.content.size > MAX_DOCUMENT_SIZE as u64 {
            return Err("страница больше 1 MiB, это не ZeroText; сохраните её через -o".into());
        }
        let mut text = Vec::new();
        stored.copy_to(&mut text)?;
        let document = Document::parse(&text)?;
        let mut out = io::stdout().lock();
        let color = out.is_terminal();
        write!(out, "\n{}", render::render(&document, color))?;
    } else {
        eprintln!("это не страница ZeroText, добавьте -o ФАЙЛ, чтобы сохранить");
    }
    Ok(())
}

// ----------------------------------------------------------------- связь

async fn connect(state: State, host: Option<&str>, uri: &str) -> Result<()> {
    let node = state.node;
    let target = Uri::parse(uri)?;
    let Target::Mutable { identity, .. } = target.target() else {
        return Err("нужен адрес узла zero://IDENTITY, а не файла".into());
    };
    if identity == node.identity() {
        return Err("это адрес этого же узла; второму узлу на том же ПК нужен свой --dir".into());
    }
    let quic = Quic::client()?;
    let (mut session, _peer) = reach(&node, &quic, host, Some(identity)).await?;
    let handle = session.handle().clone();
    let peer = page(handle.identity(), uri::Path::root());
    println!("соединение установлено: {peer}");

    let pings = async {
        let observed = handle.ping(true).await?.observed;
        if let Some(addr) = observed {
            println!("узел видит нас как {addr}");
        }
        match handle.negotiated() {
            Some(negotiated) if negotiated.minor > 0 => {
                println!(
                    "HELLO согласован: minor {}, биты возможностей {:#x}",
                    negotiated.minor, negotiated.features
                );
            }
            Some(_) => println!("собеседник без HELLO: базовая версия v1.0"),
            None => {}
        }
        for n in 1..=u32::MAX {
            let reply = handle.ping(false).await?;
            println!("PONG {n}: {:.1} мс", reply.round_trip.as_secs_f64() * 1e3);
            sleep(PING_EVERY).await;
        }
        Ok::<_, TransportError>(())
    };
    let frames = async {
        loop {
            let message = match session.receive().await {
                Ok(message) => message,
                Err(reason) => return reason,
            };
            if let Ok(Frame::Plain { header, payload }) = message.frame() {
                let error = ErrorMessage::parse(payload).filter(|_| header.typ == FrameType::Error);
                match error {
                    Some(error) => println!("узел сообщил: {error}"),
                    None => println!("получен {:?}, {} Б", header.typ, header.length),
                }
            }
        }
    };
    tokio::select! {
        result = pings => result?,
        reason = frames => return Err(reason.into()),
        _ = tokio::signal::ctrl_c() => {}
    }
    session.close().await;
    quic.close().await;
    println!("соединение закрыто");
    Ok(())
}

fn page(identity: &IdentityPublicKey, path: uri::Path) -> Uri {
    let identity = *identity;
    Uri::new(Target::Mutable { identity, path })
}

/// Адрес, с которого этот узел выходит в сеть. `connect` у UDP ничего не
/// отправляет, он только выбирает маршрут.
fn lan_address() -> Option<std::net::IpAddr> {
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("192.0.2.1:9").ok()?;
    Some(socket.local_addr().ok()?.ip())
}
