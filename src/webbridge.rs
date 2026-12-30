// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 rydin647

//! Bridge-to-Web: Reader Mode (ROADMAP-v2.md §7.2) — страница legacy-интернета
//! превращается в ZeroText, который дальше живёт по правилам v1.0: его можно
//! показать, сохранить и опубликовать подписанной страницей.
//!
//! Disposable WebView (§7.3) здесь нет: это системный компонент конкретной ОС
//! (WebView2/WKWebView), а не код крейта. Приватностное ядро параграфа —
//! «пустой профиль» — соблюдено: клиент не хранит cookies и не шлёт их,
//! каждый запрос независим, `User-Agent` не выдаёт устройство.
//!
//! Ссылки `http://` в ZeroText-документ не попадают (§7.4 принимает только
//! `https://`, `zero://` и `#anchor`): такая ссылка становится обычным
//! текстом. Подменять `http` на `https` молча нельзя.

use std::sync::Arc;
use std::time::Duration;

use thiserror::Error;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::time::timeout;

use crate::text::is_unsafe;
use crate::zerotext::{Document, Url, UrlKind, MAX_DOCUMENT_SIZE};

/// Больше страницы Reader Mode не читает: текст статьи в это укладывается.
pub const MAX_WEB_PAGE_SIZE: usize = 8 << 20;
/// Сколько переадресаций за один визит.
pub const MAX_REDIRECTS: usize = 5;
const TIMEOUT: Duration = Duration::from_secs(30);
const MAX_HEADERS_SIZE: u64 = 64 * 1024;
const USER_AGENT: &str = "zero-bridge/1.0 (reader-mode)";

#[derive(Debug, Error)]
pub enum BridgeError {
    #[error("unsupported or malformed URL: {0}")]
    InvalidUrl(&'static str),
    #[error("network: {0}")]
    Io(#[from] std::io::Error),
    #[error("the site answered {0}")]
    HttpStatus(u16),
    #[error("too many redirects")]
    TooManyRedirects,
    #[error("the page is too large")]
    TooLarge,
    #[error("the response was cut short")]
    Truncated,
    #[error("bad HTTP response: {0}")]
    BadResponse(&'static str),
    #[error("the page is not valid UTF-8")]
    NotUtf8,
    #[error("article not found")]
    ArticleNotFound,
}

type Result<T> = std::result::Result<T, BridgeError>;

/// Страница после Reader Mode: ZeroText и адрес, где она на самом деле жила
/// (после переадресаций относительные ссылки резолвятся от него).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebPage {
    pub final_url: String,
    pub title: String,
    pub zerotext: String,
}

/// Скачивает `url` (http/https), следует за переадресациями и превращает
/// страницу в ZeroText.
pub async fn fetch_reader(url: &str) -> Result<WebPage> {
    let mut current = url.to_owned();
    for _ in 0..=MAX_REDIRECTS {
        let parsed = ParsedUrl::parse(&current)?;
        let outcome = timeout(TIMEOUT, fetch_once(&parsed)).await.map_err(|_| {
            BridgeError::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "the site took too long",
            ))
        })??;
        match outcome {
            Once::Redirect(location) => {
                let Some(next) = resolve_url(&current, &location) else {
                    return Err(BridgeError::BadResponse("bad redirect target"));
                };
                current = next;
            }
            Once::Page(html) => {
                let rich = html_to_zerotext(&html, &current, true);
                // Страховка: вывод обязан разбираться нашим же парсером.
                let zerotext = if Document::parse(rich.as_bytes()).is_ok() {
                    rich
                } else {
                    html_to_zerotext(&html, &current, false)
                };
                let title = extract_title(&html);
                return Ok(WebPage {
                    final_url: current,
                    title,
                    zerotext,
                });
            }
        }
    }
    Err(BridgeError::TooManyRedirects)
}

// ------------------------------------------------------- мост Wikipedia

/// Статья из Википедии: нормальное название и plain-text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WikiArticle {
    pub title: String,
    pub text: String,
    pub url: String,
}

/// Текст статьи в мосту не длиннее этого: страница ZeroText у читателей
/// ограничена 1 МиБ, дальше режем на границе абзаца.
const MAX_WIKI_TEXT: usize = 900_000;

/// Скачивает текст по http/https с переадресациями — общий путь моста
/// Wikipedia и единого поиска: тело обязано быть UTF-8 (JSON/текст).
async fn fetch_text_url(url: &str) -> Result<String> {
    let mut current = url.to_owned();
    for _ in 0..=MAX_REDIRECTS {
        let parsed = ParsedUrl::parse(&current)?;
        let outcome = timeout(TIMEOUT, fetch_once(&parsed)).await.map_err(|_| {
            BridgeError::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "the site took too long",
            ))
        })??;
        match outcome {
            Once::Redirect(location) => {
                let Some(next) = resolve_url(&current, &location) else {
                    return Err(BridgeError::BadResponse("bad redirect target"));
                };
                current = next;
            }
            Once::Page(body) => return Ok(body),
        }
    }
    Err(BridgeError::TooManyRedirects)
}

/// Скачивает статью английской Википедии через Action API (extracts,
/// plain text). Запрос — тот же disposable-клиент, что Reader Mode:
/// без cookies и состояния.
pub async fn fetch_wikipedia(wanted: &str) -> Result<WikiArticle> {
    let wanted = wanted.trim();
    if wanted.is_empty() || wanted.chars().count() > 300 {
        return Err(BridgeError::BadResponse("empty or too long article title"));
    }
    let url = format!(
        "https://en.wikipedia.org/w/api.php?action=query&prop=extracts&explaintext=1&redirects=1&format=json&formatversion=2&titles={}",
        percent_encode(wanted)
    );
    let json = fetch_text_url(&url).await?;
    parse_wikipedia_json(&json)
}

fn parse_wikipedia_json(json: &str) -> Result<WikiArticle> {
    let value: serde_json::Value = serde_json::from_str(json)
        .map_err(|_| BridgeError::BadResponse("Wikipedia answered non-JSON"))?;
    let bad = || BridgeError::BadResponse("Wikipedia JSON has an unexpected shape");
    let pages = value
        .get("query")
        .and_then(|query| query.get("pages"))
        .and_then(|pages| pages.as_array())
        .ok_or_else(bad)?;
    let page = pages.first().ok_or_else(bad)?;
    if page.get("missing").is_some() {
        return Err(BridgeError::ArticleNotFound);
    }
    let title = page
        .get("title")
        .and_then(|title| title.as_str())
        .ok_or_else(bad)?;
    let text = page
        .get("extract")
        .and_then(|extract| extract.as_str())
        .ok_or_else(bad)?;
    Ok(WikiArticle {
        url: format!(
            "https://en.wikipedia.org/wiki/{}",
            percent_encode(&title.replace(' ', "_"))
        ),
        title: title.to_owned(),
        text: cap_wiki_text(text),
    })
}

fn cap_wiki_text(text: &str) -> String {
    if text.len() <= MAX_WIKI_TEXT {
        return text.to_owned();
    }
    let head = &text[..MAX_WIKI_TEXT];
    let cut = head.rfind("\n\n").unwrap_or(MAX_WIKI_TEXT);
    head[..cut].trim_end().to_owned()
}

/// Процентная кодировка одного компонента запроса/пути: всё, кроме
/// безусловно безопасных байтов, — в `%XX` (UTF-8 по байтам).
fn percent_encode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

/// Plain-text статьи — в ZeroText: название заголовком, источник строкой,
/// дальше абзацы; строки, похожие на разметку, защищены `guard_line`,
/// чтобы текст статьи не превратился в чужие блоки. Вывод перепроверяется
/// `Document::parse`, как в Reader Mode; при отказе заголовок убирается.
pub fn wikipedia_to_zerotext(article: &WikiArticle) -> String {
    let rich = wikipedia_text(article, true);
    if Document::parse(rich.as_bytes()).is_ok() {
        rich
    } else {
        wikipedia_text(article, false)
    }
}

fn wikipedia_text(article: &WikiArticle, rich: bool) -> String {
    let mut out = String::new();
    if rich {
        let title = article.title.lines().next().unwrap_or_default();
        out.push_str(&format!(
            "# {title}

"
        ));
    }
    out.push_str(&format!(
        "Источник: {}

",
        article.url
    ));
    let mut paragraph: Vec<&str> = Vec::new();
    let flush = |out: &mut String, paragraph: &mut Vec<&str>| {
        if !paragraph.is_empty() {
            let joined = paragraph.join(" ");
            out.push_str(&guard_line(&joined));
            out.push_str(
                "

",
            );
            paragraph.clear();
        }
    };
    for raw_line in article.text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            flush(&mut out, &mut paragraph);
        } else if rich {
            match section_heading(line) {
                Some((level, title)) => {
                    flush(&mut out, &mut paragraph);
                    out.push_str(&"#".repeat(usize::from(level)));
                    out.push(' ');
                    out.push_str(title);
                    out.push_str(
                        "

",
                    );
                }
                None => paragraph.push(line),
            }
        } else {
            paragraph.push(line);
        }
    }
    flush(&mut out, &mut paragraph);
    out.trim_end().to_owned()
}

/// Строка вида `== Раздел ==` из plain-text extract — заголовок раздела
/// (число знаков равно — уровень, глубже третьего ZeroText не умеет).
fn section_heading(line: &str) -> Option<(u8, &str)> {
    let left = line.chars().take_while(|c| *c == '=').count();
    if !(1..=4).contains(&left) {
        return None;
    }
    let head_end = line.trim_end_matches('=').len();
    if line.len() - head_end != left {
        return None;
    }
    let title = line[left..head_end].trim();
    if title.is_empty() {
        return None;
    }
    Some((left.min(3) as u8, title))
}

enum Once {
    Redirect(String),
    Page(String),
}

pub(crate) struct ParsedUrl {
    pub(crate) https: bool,
    pub(crate) host: String,
    pub(crate) port: u16,
    /// Заголовок `Host:` (возможно, с портом) и цель запроса.
    pub(crate) host_header: String,
    pub(crate) target: String,
}

impl ParsedUrl {
    pub(crate) fn parse(url: &str) -> Result<Self> {
        let bad = BridgeError::InvalidUrl("expected http(s)://host/path");
        let (https, rest) = if let Some(rest) = url.strip_prefix("https://") {
            (true, rest)
        } else if let Some(rest) = url.strip_prefix("http://") {
            (false, rest)
        } else {
            return Err(bad);
        };
        if url
            .chars()
            .any(|c| c.is_whitespace() || is_unsafe(c) || c == '\\')
        {
            return Err(bad);
        }
        let (authority, path) = match rest.find('/') {
            Some(at) => (&rest[..at], &rest[at..]),
            None => (rest, "/"),
        };
        let (host, port) = split_authority(authority, https).ok_or(bad)?;
        let target = path.split('#').next().unwrap_or("/").to_owned();
        Ok(Self {
            https,
            host,
            port,
            host_header: authority.to_owned(),
            target: if target.is_empty() {
                "/".into()
            } else {
                target
            },
        })
    }
}

/// `host[:port]`; порт по умолчанию зависит от схемы. IPv6 — в скобках:
/// наружу (в `Host:`) скобки остаются, подключаемся по голому адресу.
fn split_authority(authority: &str, https: bool) -> Option<(String, u16)> {
    let default_port = if https { 443 } else { 80 };
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let end = rest.find(']')?;
        let host = &rest[..end];
        if !rest[end + 1..].is_empty() {
            let port = rest[end + 1..].strip_prefix(':')?.parse().ok()?;
            return Some((host.to_owned(), port));
        }
        return Some((host.to_owned(), default_port));
    }
    match authority.rsplit_once(':') {
        // `host:port`; если после двоеточия не число — это не порт.
        Some((host, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => {
            Some((host.to_owned(), port.parse().ok()?))
        }
        _ => Some((authority.to_owned(), default_port)),
    }
}

async fn fetch_once(url: &ParsedUrl) -> Result<Once> {
    let tcp = TcpStream::connect((url.host.as_str(), url.port)).await?;
    if url.https {
        let name = rustls::pki_types::ServerName::try_from(url.host.clone())
            .map_err(|_| BridgeError::InvalidUrl("bad host name"))?;
        let stream = tls_connector()?.connect(name, tcp).await?;
        exchange(stream, url).await
    } else {
        exchange(tcp, url).await
    }
}

/// `ring`, а не aws-lс-rs: как в QUIC (§6.2) — собирается везде, включая Termux.
#[expect(deprecated)]
pub(crate) fn tls_connector() -> Result<tokio_rustls::TlsConnector> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS12, &rustls::version::TLS13])
    .map_err(|_| BridgeError::BadResponse("TLS protocol versions are unavailable"))?
    .with_root_certificates(roots)
    .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(tokio_rustls::TlsConnector::from(Arc::new(config)))
}

async fn exchange<S>(stream: S, url: &ParsedUrl) -> Result<Once>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut stream = BufReader::new(stream);
    let request = format!(
        "GET {} HTTP/1.1\r\nhost: {}\r\nuser-agent: {}\r\naccept: text/html, text/plain\r\naccept-encoding: identity\r\nconnection: close\r\n\r\n",
        url.target, url.host_header, USER_AGENT
    );
    stream.write_all(request.as_bytes()).await?;
    stream.flush().await?;

    let mut status_line = String::new();
    read_line_capped(&mut stream, &mut status_line).await?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|word| word.parse().ok())
        .ok_or(BridgeError::BadResponse("status line"))?;

    let mut headers: Vec<(String, String)> = Vec::new();
    let mut total = status_line.len() as u64;
    loop {
        let mut line = String::new();
        read_line_capped(&mut stream, &mut line).await?;
        total += line.len() as u64;
        if total > MAX_HEADERS_SIZE {
            return Err(BridgeError::BadResponse("headers too large"));
        }
        if line.trim().is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_ascii_lowercase(), value.trim().to_owned()));
        }
    }
    let header = |name: &str| {
        headers
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    };

    match status {
        301 | 302 | 303 | 307 | 308 => {
            let location = header("location")
                .ok_or(BridgeError::BadResponse("redirect without location"))?
                .to_owned();
            Ok(Once::Redirect(location))
        }
        200..=299 => {
            let body = read_body(
                &mut stream,
                header("transfer-encoding"),
                header("content-length"),
            )
            .await?;
            let text = String::from_utf8(body).map_err(|_| BridgeError::NotUtf8)?;
            Ok(Once::Page(text))
        }
        other => Err(BridgeError::HttpStatus(other)),
    }
}

pub(crate) async fn read_line_capped<S>(
    stream: &mut BufReader<S>,
    line: &mut String,
) -> Result<usize>
where
    S: AsyncRead + Unpin,
{
    let read = stream.read_line(line).await?;
    if line.len() > 16 * 1024 {
        return Err(BridgeError::BadResponse("header line too long"));
    }
    Ok(read)
}

pub(crate) async fn read_body<S>(
    stream: &mut BufReader<S>,
    transfer_encoding: Option<&str>,
    content_length: Option<&str>,
) -> Result<Vec<u8>>
where
    S: AsyncRead + Unpin,
{
    if transfer_encoding.is_some_and(|value| value.to_ascii_lowercase().contains("chunked")) {
        let mut out = Vec::new();
        loop {
            let mut line = String::new();
            if read_line_capped(stream, &mut line).await.is_err() || line.is_empty() {
                return Err(BridgeError::Truncated);
            }
            let size_word = line.trim().split(';').next().unwrap_or("");
            let size = usize::from_str_radix(size_word, 16)
                .map_err(|_| BridgeError::BadResponse("chunk size"))?;
            if size == 0 {
                // Хвостовые заголовки чанков — до пустой строки.
                loop {
                    let mut trailer = String::new();
                    read_line_capped(stream, &mut trailer).await?;
                    if trailer.trim().is_empty() {
                        break;
                    }
                }
                return Ok(out);
            }
            if out.len() + size > MAX_WEB_PAGE_SIZE {
                return Err(BridgeError::TooLarge);
            }
            let at = out.len();
            out.resize(at + size, 0);
            stream
                .read_exact(&mut out[at..])
                .await
                .map_err(|_| BridgeError::Truncated)?;
            let mut crlf = String::new();
            read_line_capped(stream, &mut crlf).await?;
        }
    } else if let Some(value) = content_length {
        let len: usize = value
            .trim()
            .parse()
            .map_err(|_| BridgeError::BadResponse("content-length"))?;
        if len > MAX_WEB_PAGE_SIZE {
            return Err(BridgeError::TooLarge);
        }
        let mut out = vec![0; len];
        stream
            .read_exact(&mut out)
            .await
            .map_err(|_| BridgeError::Truncated)?;
        Ok(out)
    } else {
        let mut out = Vec::new();
        let mut buf = [0u8; 8192];
        loop {
            let read = stream.read(&mut buf).await?;
            if read == 0 {
                return Ok(out);
            }
            if out.len() + read > MAX_WEB_PAGE_SIZE {
                return Err(BridgeError::TooLarge);
            }
            out.extend_from_slice(&buf[..read]);
        }
    }
}

// ---------------------------------------------------------- адреса и текст

/// Разбирает базовый адрес на схему, authority и путь (без `?`/`#`).
fn split_base_url(base: &str) -> Option<(&str, &str, &str)> {
    let (scheme, rest) = base.split_once("://")?;
    if !matches!(scheme, "http" | "https") {
        return None;
    }
    let (authority, path) = match rest.find('/') {
        Some(at) => (&rest[..at], &rest[at..]),
        None => (rest, "/"),
    };
    let path = path.split(['?', '#']).next().unwrap_or("/");
    Some((scheme, authority, path))
}

fn split_suffix(path: &str) -> (&str, &str) {
    match path.find(['?', '#']) {
        Some(at) => (&path[..at], &path[at..]),
        None => (path, ""),
    }
}

/// Нормализация `.`/`..` в пути после слияния относительной ссылки.
fn normalize_path(path: &str) -> String {
    let trailing = path.ends_with('/') || path.ends_with("/.") || path.ends_with("/..");
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            part => parts.push(part),
        }
    }
    let mut out = String::from("/");
    out.push_str(&parts.join("/"));
    if trailing && !out.ends_with('/') {
        out.push('/');
    }
    out
}

/// Относительная ссылка от базового адреса. `None` — не навигационная
/// ссылка для нас (`mailto:`, `javascript:`, мусор с пробелами и т.п.).
fn resolve_url(base: &str, href: &str) -> Option<String> {
    let href = href.trim();
    if href.is_empty()
        || href
            .chars()
            .any(|c| c.is_whitespace() || is_unsafe(c) || c == '\\')
    {
        return None;
    }
    if href.contains("://") {
        let scheme = href.split("://").next()?;
        return matches!(scheme, "http" | "https" | "zero").then(|| href.to_owned());
    }
    // Схема без authority: mailto:, data:, javascript: — не ведём.
    if let Some((scheme, _)) = href.split_once(':') {
        let valid_scheme = !scheme.is_empty()
            && scheme
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic())
            && scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'));
        if valid_scheme {
            return None;
        }
    }
    let (scheme, authority, path) = split_base_url(base)?;
    if let Some(rest) = href.strip_prefix("//") {
        return Some(format!("{scheme}://{rest}"));
    }
    if href.starts_with('#') {
        let no_fragment = base.split('#').next()?;
        return Some(format!("{no_fragment}{href}"));
    }
    if href.starts_with('?') {
        let no_query = base.split(['?', '#']).next()?;
        return Some(format!("{no_query}{href}"));
    }
    if let Some(rest) = href.strip_prefix('/') {
        return Some(format!("{scheme}://{authority}/{rest}"));
    }
    let dir = match path.rfind('/') {
        Some(at) => &path[..=at],
        None => "/",
    };
    let merged = format!("{dir}{href}");
    let (merged_path, suffix) = split_suffix(&merged);
    Some(format!(
        "{scheme}://{authority}{}{suffix}",
        normalize_path(merged_path)
    ))
}

/// `<title>` страницы: сущности раскрыты, пробелы свёрнуты, не длиннее 200.
fn extract_title(html: &str) -> String {
    let lowered = html.to_ascii_lowercase();
    let Some(open) = lowered.find("<title") else {
        return String::new();
    };
    let Some(gt) = lowered[open..].find('>') else {
        return String::new();
    };
    let start = open + gt + 1;
    let end = lowered[start..]
        .find("</title")
        .map_or(html.len(), |at| start + at);
    collapse_whitespace(&decode_entities(&html[start..end]))
        .chars()
        .take(200)
        .collect()
}

fn collapse_whitespace(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut pending_space = false;
    for c in text.chars() {
        if c.is_whitespace() {
            pending_space = true;
        } else {
            if pending_space && !out.is_empty() {
                out.push(' ');
            }
            pending_space = false;
            out.push(c);
        }
    }
    out
}

fn entity_char(body: &str) -> Option<char> {
    if let Some(hex) = body.strip_prefix("#x").or_else(|| body.strip_prefix("#X")) {
        let code = u32::from_str_radix(hex, 16).ok()?;
        char::from_u32(code).filter(|c| !is_unsafe(*c) && !c.is_control())
    } else if let Some(dec) = body.strip_prefix('#') {
        let code: u32 = dec.parse().ok()?;
        char::from_u32(code).filter(|c| !is_unsafe(*c) && !c.is_control())
    } else {
        named_entity(body)
    }
}

fn named_entity(name: &str) -> Option<char> {
    Some(match name {
        "amp" => '&',
        "lt" => '<',
        "gt" => '>',
        "quot" => '"',
        "apos" => '\'',
        "nbsp" => ' ',
        "copy" => '©',
        "reg" => '®',
        "trade" => '™',
        "hellip" => '…',
        "mdash" => '—',
        "ndash" => '–',
        "lsquo" => '‘',
        "rsquo" => '’',
        "ldquo" => '“',
        "rdquo" => '”',
        "laquo" => '«',
        "raquo" => '»',
        "deg" => '°',
        "plusmn" => '±',
        "times" => '×',
        "divide" => '÷',
        "middot" => '·',
        "bull" => '•',
        "dagger" => '†',
        "permil" => '‰',
        "euro" => '€',
        "pound" => '£',
        "yen" => '¥',
        "cent" => '¢',
        "sect" => '§',
        "para" => '¶',
        "micro" => 'µ',
        "sup1" => '¹',
        "sup2" => '²',
        "sup3" => '³',
        "frac12" => '½',
        "frac14" => '¼',
        "frac34" => '¾',
        "iexcl" => '¡',
        "iquest" => '¿',
        "szlig" => 'ß',
        "agrave" => 'à',
        "aacute" => 'á',
        "acirc" => 'â',
        "atilde" => 'ã',
        "auml" => 'ä',
        "aring" => 'å',
        "aelig" => 'æ',
        "ccedil" => 'ç',
        "egrave" => 'è',
        "eacute" => 'é',
        "ecirc" => 'ê',
        "euml" => 'ë',
        "igrave" => 'ì',
        "iacute" => 'í',
        "icirc" => 'î',
        "iuml" => 'ï',
        "ntilde" => 'ñ',
        "ograve" => 'ò',
        "oacute" => 'ó',
        "ocirc" => 'ô',
        "otilde" => 'õ',
        "ouml" => 'ö',
        "ugrave" => 'ù',
        "uacute" => 'ú',
        "ucirc" => 'û',
        "uuml" => 'ü',
        "yacute" => 'ý',
        "yuml" => 'ÿ',
        _ => return None,
    })
}

/// Раскрывает `&...;`: именованные из короткой таблицы и числовые.
fn decode_entities(raw: &str) -> String {
    if !raw.contains('&') {
        return raw.to_owned();
    }
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'&' {
            let rest = &raw[i + 1..];
            match rest.find(';') {
                Some(semi) if semi < 12 => {
                    if let Some(c) = entity_char(&rest[..semi]) {
                        out.push(c);
                        i += semi + 2;
                        continue;
                    }
                }
                _ => {}
            }
            out.push('&');
            i += 1;
        } else {
            let len = match bytes[i] >> 4 {
                0..=7 => 1,
                0xC | 0xD => 2,
                0xE => 3,
                _ => 4,
            };
            out.push_str(&raw[i..i + len]);
            i += len;
        }
    }
    out
}

/// Строка, которая иначе разобралась бы как чужой блок, становится
/// обычным текстом: пробел после маркера заменяется неразрывным.
fn guard_line(line: &str) -> String {
    for marker in ["### ", "## ", "# ", "* ", "> ", "=> ", "!> "] {
        if let Some(rest) = line.strip_prefix(marker) {
            return format!("{}\u{a0}{rest}", &line[..marker.len() - 1]);
        }
    }
    if let Some(rest) = line.strip_prefix("```") {
        return format!("``\u{a0}`{rest}");
    }
    let digits: usize = line
        .bytes()
        .take(3)
        .take_while(|b| b.is_ascii_digit())
        .count();
    if (1..=3).contains(&digits) && line[digits..].starts_with(". ") {
        let mut guarded = line.to_owned();
        guarded.replace_range(digits + 1..digits + 2, "\u{a0}");
        return guarded;
    }
    line.to_owned()
}

// ---------------------------------------------------------- экстрактор

/// Теги, содержимое которых в читаемую страницу не входит (§7.2 — режим
/// чтения: выражаем суть статьи, а не страницу целиком).
const SKIP_TAGS: &[&str] = &[
    "head", "script", "style", "noscript", "template", "svg", "form", "select", "textarea",
    "button", "iframe", "object", "nav",
];

/// HTML → ZeroText. `rich=false` — запасной вариант без ссылок, медиа
/// и инлайн-кода (если богатый вывод вдруг не разобрался).
pub fn html_to_zerotext(html: &str, base_url: &str, rich: bool) -> String {
    let mut extractor = Extractor::new(base_url, rich);
    extractor.run(html);
    if extractor.pre.is_some() {
        extractor.finish_pre();
    }
    extractor.flush_current();

    let mut blocks = extractor.blocks;
    if let Some(title) = &extractor.title {
        let is_title_heading = blocks
            .first()
            .is_some_and(|first| first == &format!("# {title}"));
        if !is_title_heading && !title.is_empty() {
            blocks.insert(0, format!("# {title}"));
        }
    }
    let mut out = blocks.join("\n\n");
    if out.len() > MAX_DOCUMENT_SIZE {
        let mut end = MAX_DOCUMENT_SIZE;
        while !out.is_char_boundary(end) {
            end -= 1;
        }
        if let Some(at) = out[..end].rfind("\n\n") {
            end = at;
        }
        out.truncate(end);
    }
    out
}

enum ListKind {
    Bullet,
    Ordered(u32),
}

struct PreBlock {
    lang: String,
    buf: String,
}

struct OpenLink {
    url: Option<String>,
    start: usize,
}

struct Extractor<'a> {
    base: &'a str,
    rich: bool,
    blocks: Vec<String>,
    inline: String,
    skip: usize,
    title: Option<String>,
    in_title: bool,
    title_buf: String,
    heading: Option<u8>,
    in_li: bool,
    lists: Vec<ListKind>,
    quotes: usize,
    pre: Option<PreBlock>,
    link: Option<OpenLink>,
    code_span: bool,
}

impl<'a> Extractor<'a> {
    fn new(base: &'a str, rich: bool) -> Self {
        Self {
            base,
            rich,
            blocks: Vec::new(),
            inline: String::new(),
            skip: 0,
            title: None,
            in_title: false,
            title_buf: String::new(),
            heading: None,
            in_li: false,
            lists: Vec::new(),
            quotes: 0,
            pre: None,
            link: None,
            code_span: false,
        }
    }

    fn run(&mut self, html: &str) {
        let bytes = html.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'<' {
                if html[i..].starts_with("<!--") {
                    match html[i + 4..].find("-->") {
                        Some(at) => {
                            i += 4 + at + 3;
                            continue;
                        }
                        None => break,
                    }
                }
                let mut j = i + 1;
                let mut quote: Option<u8> = None;
                while j < bytes.len() {
                    let c = bytes[j];
                    match quote {
                        Some(q) if c == q => quote = None,
                        Some(_) => {}
                        None if c == b'"' || c == b'\'' => quote = Some(c),
                        None if c == b'>' => break,
                        None => {}
                    }
                    j += 1;
                }
                if j >= bytes.len() {
                    self.text(&html[i..]);
                    break;
                }
                let inner = html[i + 1..j].to_owned();
                self.tag(&inner);
                i = j + 1;
            } else {
                let start = i;
                while i < bytes.len() && bytes[i] != b'<' {
                    i += 1;
                }
                self.text(&html[start..i]);
            }
        }
    }

    fn tag(&mut self, inner: &str) {
        let Some((name, closing, self_closing, attrs)) = parse_tag(inner) else {
            return;
        };
        if closing {
            self.close_tag(&name);
        } else {
            self.open_tag(&name, &attrs);
            if self_closing {
                self.close_tag(&name);
            }
        }
    }

    fn text(&mut self, raw: &str) {
        if self.in_title {
            self.title_buf.push_str(&decode_entities(raw));
            return;
        }
        if self.skip > 0 {
            return;
        }
        let decoded = decode_entities(raw);
        if let Some(pre) = &mut self.pre {
            for c in decoded.chars() {
                if is_unsafe(c) || (c.is_control() && c != '\n' && c != '\t') {
                    continue;
                }
                pre.buf.push(c);
            }
            return;
        }
        self.push_inline(&decoded);
    }

    fn push_inline(&mut self, decoded: &str) {
        for c in decoded.chars() {
            if c.is_whitespace() {
                let needs_space = !self.inline.is_empty()
                    && !self.inline.ends_with(' ')
                    && !self.inline.ends_with('\n');
                if needs_space {
                    self.inline.push(' ');
                }
            } else if !is_unsafe(c) && !c.is_control() {
                self.inline.push(c);
            }
        }
    }

    fn flush_current(&mut self) {
        self.link.take();
        self.code_span = false;
        let text = std::mem::take(&mut self.inline);
        let text = text.trim();
        if text.is_empty() {
            return;
        }
        let block = if let Some(level) = self.heading {
            let single_line: String = text
                .chars()
                .map(|c| if c == '\n' { ' ' } else { c })
                .collect();
            format!(
                "{}{} {}",
                self.quote_prefix(),
                "#".repeat(level as usize),
                single_line.trim()
            )
        } else if self.in_li {
            let marker = match self.lists.last_mut() {
                Some(ListKind::Ordered(next)) => {
                    let marker = format!("{next}. ");
                    *next += 1;
                    marker
                }
                _ => "* ".to_owned(),
            };
            let mut rendered = String::new();
            for (at, line) in text.lines().enumerate() {
                rendered.push_str(&self.quote_prefix());
                if at == 0 {
                    rendered.push_str(&marker);
                }
                rendered.push_str(line.trim_end());
                rendered.push('\n');
            }
            rendered.trim_end().to_owned()
        } else {
            text.lines()
                .map(|line| format!("{}{}", self.quote_prefix(), guard_line(line.trim_end())))
                .collect::<Vec<_>>()
                .join("\n")
        };
        self.blocks.push(block);
    }

    fn quote_prefix(&self) -> String {
        "> ".repeat(self.quotes)
    }

    fn finish_pre(&mut self) {
        let Some(pre) = self.pre.take() else {
            return;
        };
        let content = pre.buf.trim_matches('\n');
        if content.trim().is_empty() {
            return;
        }
        let fence_inside = content.lines().any(|line| line.starts_with("```"));
        if fence_inside || self.quotes > 0 {
            for line in content.lines() {
                let line = line.trim_end();
                if !line.trim().is_empty() {
                    self.blocks
                        .push(format!("{}{}", self.quote_prefix(), guard_line(line)));
                }
            }
            return;
        }
        let mut block = format!("```{}", pre.lang);
        block.push('\n');
        block.push_str(content);
        block.push_str("\n```");
        self.blocks.push(block);
    }

    fn open_tag(&mut self, name: &str, attrs: &[(String, String)]) {
        if self.in_title {
            return;
        }
        if name == "title" {
            self.in_title = true;
            self.title_buf.clear();
            return;
        }
        if SKIP_TAGS.contains(&name) {
            self.skip += 1;
            return;
        }
        if self.skip > 0 {
            return;
        }
        if let Some(pre) = &mut self.pre {
            match name {
                "br" => pre.buf.push('\n'),
                "code" if pre.lang.is_empty() => {
                    if let Some(class) = attr(attrs, "class") {
                        for word in class.split_whitespace() {
                            if let Some(lang) = word.strip_prefix("language-") {
                                let lang: String = lang
                                    .chars()
                                    .take(32)
                                    .take_while(|c| {
                                        c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '+')
                                    })
                                    .collect();
                                if !lang.is_empty() {
                                    pre.lang = lang;
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
            return;
        }
        match name {
            "p" | "div" | "section" | "article" | "main" | "header" | "footer" | "address"
            | "figure" | "figcaption" | "table" | "tr" => self.flush_current(),
            "h1" | "h2" | "h3" | "h4" | "h5" | "h6" => {
                self.flush_current();
                self.heading = Some(match name {
                    "h1" => 1,
                    "h2" => 2,
                    _ => 3,
                });
            }
            "ul" => {
                self.flush_current();
                self.lists.push(ListKind::Bullet);
            }
            "ol" => {
                self.flush_current();
                self.lists.push(ListKind::Ordered(1));
            }
            "li" => {
                self.flush_current();
                self.in_li = true;
            }
            "blockquote" => {
                self.flush_current();
                self.quotes += 1;
            }
            "pre" => {
                self.flush_current();
                self.pre = Some(PreBlock {
                    lang: String::new(),
                    buf: String::new(),
                });
            }
            "hr" => {
                self.flush_current();
                self.blocks.push("---".into());
            }
            "br" => {
                if !self.inline.is_empty() && !self.inline.ends_with('\n') {
                    self.inline.push('\n');
                }
            }
            "a" => self.open_link(attrs),
            "img" => self.image(attrs),
            "code" => {
                if self.rich {
                    self.inline.push('`');
                    self.code_span = true;
                }
            }
            "td" | "th" => self.push_inline(" "),
            _ => {}
        }
    }

    fn close_tag(&mut self, name: &str) {
        if name == "title" && self.in_title {
            self.in_title = false;
            let title = collapse_whitespace(&self.title_buf);
            if !title.is_empty() {
                self.title = Some(title);
            }
            return;
        }
        if self.in_title {
            return;
        }
        if SKIP_TAGS.contains(&name) {
            self.skip = self.skip.saturating_sub(1);
            return;
        }
        if self.skip > 0 {
            return;
        }
        if self.pre.is_some() {
            if name == "pre" {
                self.finish_pre();
            }
            return;
        }
        match name {
            "p" | "div" | "section" | "article" | "main" | "header" | "footer" | "address"
            | "figure" | "figcaption" | "table" | "tr" | "h1" | "h2" | "h3" | "h4" | "h5"
            | "h6" | "li" | "ul" | "ol" | "blockquote" => {
                self.flush_current();
                match name {
                    "h1" | "h2" | "h3" | "h4" | "h5" | "h6" => self.heading = None,
                    "li" => self.in_li = false,
                    "ul" | "ol" => {
                        self.lists.pop();
                    }
                    "blockquote" => self.quotes = self.quotes.saturating_sub(1),
                    _ => {}
                }
            }
            "code" => {
                if self.rich && self.code_span {
                    self.inline.push('`');
                    self.code_span = false;
                }
            }
            "a" => self.close_link(),
            _ => {}
        }
    }

    fn open_link(&mut self, attrs: &[(String, String)]) {
        if self.link.is_some() {
            return;
        }
        let url = if self.rich {
            attr(attrs, "href")
                .and_then(|href| resolve_url(self.base, href))
                .filter(|resolved| Url::parse(resolved).is_some())
        } else {
            None
        };
        self.link = Some(OpenLink {
            url,
            start: self.inline.len(),
        });
    }

    fn close_link(&mut self) {
        let Some(link) = self.link.take() else {
            return;
        };
        let Some(url) = link.url else {
            return;
        };
        if link.start > self.inline.len() {
            return;
        }
        let text: String = self.inline[link.start..]
            .chars()
            .filter(|c| !matches!(c, '[' | ']' | '`'))
            .collect();
        let text = text.trim();
        let display = if text.is_empty() { url.as_str() } else { text };
        self.inline.truncate(link.start);
        self.inline.push_str(&format!("[{display}]({url})"));
    }

    fn image(&mut self, attrs: &[(String, String)]) {
        let alt = decode_entities(attr(attrs, "alt").unwrap_or(""));
        let alt = collapse_whitespace(&alt);
        let url = if self.rich {
            attr(attrs, "src")
                .and_then(|src| resolve_url(self.base, src))
                .filter(|resolved| {
                    Url::parse(resolved).is_some_and(|url| url.kind() != UrlKind::Anchor)
                })
        } else {
            None
        };
        if let Some(url) = url {
            self.flush_current();
            let mut block = format!("!> {url}");
            if !alt.is_empty() {
                block.push(' ');
                block.push_str(&alt);
            }
            self.blocks.push(block);
        } else if !alt.is_empty() {
            self.push_inline(&alt);
        }
    }
}

fn attr<'a>(attrs: &'a [(String, String)], name: &str) -> Option<&'a str> {
    attrs
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.as_str())
}

/// `(имя в нижнем регистре, закрывающий, самозакрывающийся, атрибуты)`.
type ParsedTag = (String, bool, bool, Vec<(String, String)>);

fn parse_tag(inner: &str) -> Option<ParsedTag> {
    let inner = inner.trim();
    if inner.is_empty() || inner.starts_with('!') || inner.starts_with('?') {
        return None;
    }
    let (closing, rest) = match inner.strip_prefix('/') {
        Some(rest) => (true, rest.trim_start()),
        None => (false, inner),
    };
    let self_closing = !closing && rest.ends_with('/');
    let rest = rest.trim_end_matches('/');
    let mut name_end = 0;
    for (at, c) in rest.char_indices() {
        if c.is_ascii_alphanumeric() || c == '-' {
            name_end = at + c.len_utf8();
        } else {
            break;
        }
    }
    if name_end == 0 {
        return None;
    }
    let name = rest[..name_end].to_ascii_lowercase();
    let attrs = if closing {
        Vec::new()
    } else {
        parse_attrs(&rest[name_end..])
    };
    Some((name, closing, self_closing, attrs))
}

fn parse_attrs(mut input: &str) -> Vec<(String, String)> {
    let mut attrs = Vec::new();
    loop {
        input = input.trim_start();
        if input.is_empty() {
            break;
        }
        let name_len = input
            .find(|c: char| c.is_whitespace() || c == '=')
            .unwrap_or(input.len());
        let name = input[..name_len].to_ascii_lowercase();
        input = &input[name_len..];
        let value = if let Some(after_eq) = input.trim_start().strip_prefix('=') {
            let after_eq = after_eq.trim_start();
            let opening = after_eq.chars().next();
            if matches!(opening, Some('"' | '\'')) {
                let quote = opening.expect("checked above");
                let stripped = &after_eq[quote.len_utf8()..];
                match stripped.find(quote) {
                    Some(at) => {
                        input = &stripped[at + 1..];
                        stripped[..at].to_owned()
                    }
                    None => {
                        input = "";
                        stripped.to_owned()
                    }
                }
            } else {
                let value_len = after_eq
                    .find(|c: char| c.is_whitespace())
                    .unwrap_or(after_eq.len());
                let (value, rest) = after_eq.split_at(value_len);
                input = rest;
                value.to_owned()
            }
        } else {
            String::new()
        };
        if !name.is_empty() {
            attrs.push((name, value));
        }
    }
    attrs
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::zerotext::Block;

    fn blocks(html: &str, base: &str) -> Vec<Block> {
        let text = html_to_zerotext(html, base, true);
        Document::parse(text.as_bytes())
            .unwrap_or_else(|_| panic!("reader output must parse: {text}"))
            .blocks
    }

    #[test]
    fn resolve_url_cases() {
        let base = "https://example.test/docs/page.html?q=1#frag";
        let cases = [
            ("https://other.test/x", Some("https://other.test/x")),
            ("http://insecure.test/x", Some("http://insecure.test/x")),
            ("//cdn.test/a.js", Some("https://cdn.test/a.js")),
            ("/rooted", Some("https://example.test/rooted")),
            ("next", Some("https://example.test/docs/next")),
            ("../up", Some("https://example.test/up")),
            ("./here", Some("https://example.test/docs/here")),
            (
                "#part",
                Some("https://example.test/docs/page.html?q=1#part"),
            ),
            ("?q=2", Some("https://example.test/docs/page.html?q=2")),
            (
                "img.png?v=1#i",
                Some("https://example.test/docs/img.png?v=1#i"),
            ),
            ("mailto:a@b.test", None),
            ("javascript:alert(1)", None),
            ("data:text/html,hi", None),
            ("has space", None),
            ("", None),
            ("zero://abc", Some("zero://abc")),
            ("ftp://x.test/f", None),
        ];
        for (href, expected) in cases {
            assert_eq!(resolve_url(base, href).as_deref(), expected, "{href}");
        }
    }

    #[test]
    fn reader_extracts_the_article() {
        let html = r#"<html><head><title>Заголовок &amp; тест</title><script>evil()</script></head>
<body>
<h1>Привет</h1>
<p>Текст с <a href="https://example.test/x">ссылкой</a> и <a href="http://insecure.test/">плохой</a> и &#169; знаком.</p>
<h4>Мелкий заголовок</h4>
<blockquote><p>Цитата</p></blockquote>
<ol><li>раз</li><li>два</li></ol>
<ul><li>маркер</li></ul>
<pre><code class="language-rust">fn main() {}</code></pre>
<p><img src="https://example.test/pic.png" alt="Картинка"></p>
<hr>
</body></html>"#;
        let blocks = blocks(html, "https://example.test/");
        let texts: Vec<String> = blocks.iter().map(|block| format!("{block:?}")).collect();
        let joined = texts.join("\n");
        // Заголовок из <title> не дублирует первый: он совпал с h1? Нет,
        // h1 другой, поэтому title становится первым заголовком.
        assert!(joined.contains("Heading"), "{joined}");
        assert!(joined.contains("Заголовок & тест"), "{joined}");
        assert!(joined.contains("Привет"), "{joined}");
        assert!(joined.contains("Мелкий заголовок"), "{joined}");
        assert!(joined.contains("Цитата"), "{joined}");
        assert!(joined.contains("раз"), "{joined}");
        assert!(joined.contains("маркер"), "{joined}");
        assert!(joined.contains("fn main()"), "{joined}");
        assert!(joined.contains("Картинка"), "{joined}");
        assert!(joined.contains("©"), "{joined}");
        assert!(!joined.contains("evil"), "{joined}");
        // https-ссылка сохранена, http превращена в текст.
        assert!(joined.contains("https://example.test/x"), "{joined}");
        assert!(!joined.contains("insecure"), "{joined}");
        // Блочные формы на месте.
        assert!(blocks.iter().any(|b| matches!(b, Block::Rule)), "{joined}");
        assert!(
            blocks
                .iter()
                .any(|b| matches!(b, Block::Code { lang, .. } if lang == "rust")),
            "{joined}"
        );
        assert!(
            blocks.iter().any(|b| matches!(b, Block::Media { .. })),
            "{joined}"
        );
        assert!(
            blocks.iter().any(|b| matches!(b, Block::Quote(_))),
            "{joined}"
        );
        let numbered: Vec<u16> = blocks
            .iter()
            .filter_map(|b| match b {
                Block::ListItem { number, .. } => *number,
                _ => None,
            })
            .collect();
        assert_eq!(numbered, [1, 2]);
    }

    #[test]
    fn paragraph_starting_with_a_marker_stays_a_paragraph() {
        let blocks = blocks(
            "<p># не заголовок</p><p>1. тоже текст</p>",
            "https://example.test/",
        );
        assert!(matches!(blocks[0], Block::Paragraph(_)), "{blocks:?}");
        assert!(matches!(blocks[1], Block::Paragraph(_)), "{blocks:?}");
    }

    #[test]
    fn code_with_a_fence_inside_falls_back_to_text() {
        let html = "<pre>before\n```\nafter</pre>";
        let blocks = blocks(html, "https://example.test/");
        assert!(!blocks.is_empty());
        let joined = blocks
            .iter()
            .map(|b| format!("{b:?}"))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(joined.contains("before"), "{joined}");
        assert!(joined.contains("after"), "{joined}");
    }

    #[test]
    fn plain_mode_has_no_links_or_media() {
        let html = r#"<p><a href="https://example.test/x">ссылка</a> <img src="https://example.test/p.png" alt="альт"></p>"#;
        let text = html_to_zerotext(html, "https://example.test/", false);
        assert!(!text.contains("]("), "{text}");
        assert!(!text.contains("!>"), "{text}");
        assert!(text.contains("ссылка"), "{text}");
        assert!(text.contains("альт"), "{text}");
    }

    #[test]
    fn title_is_decoded_and_capped() {
        assert_eq!(
            extract_title("<title>  A &amp;   B &#8212; C </title>"),
            "A & B — C"
        );
        assert_eq!(extract_title("<p>нет заголовка</p>"), "");
    }

    async fn serve(responses: Vec<String>) -> (u16, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = tokio::spawn(async move {
            for response in responses {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 4096];
                let _ = timeout(
                    Duration::from_secs(5),
                    tokio::io::AsyncReadExt::read(&mut socket, &mut buf),
                )
                .await;
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.flush().await;
            }
        });
        (port, handle)
    }

    fn chunked(body: &str) -> String {
        let half = body.len() / 2;
        // Резать только по границе символа.
        let half = (0..)
            .map(|n| half + n)
            .find(|at| body.is_char_boundary(*at))
            .unwrap();
        let (a, b) = body.split_at(half);
        format!(
            "{:x}\r\n{}\r\n{:x}\r\n{}\r\n0\r\n\r\n",
            a.len(),
            a,
            b.len(),
            b
        )
    }

    #[tokio::test]
    async fn reader_follows_redirects_and_chunks() {
        let html =
            "<html><head><title>T</title></head><body><h1>Готово</h1><p>да</p></body></html>";
        let responses = vec![
            "HTTP/1.1 302 Found\r\nlocation: /final\r\ncontent-length: 0\r\n\r\n".to_owned(),
            format!(
                "HTTP/1.1 200 OK\r\ncontent-type: text/html\r\ntransfer-encoding: chunked\r\n\r\n{}",
                chunked(html)
            ),
        ];
        let (port, server) = serve(responses).await;
        let page = timeout(
            Duration::from_secs(10),
            fetch_reader(&format!("http://127.0.0.1:{port}/old")),
        )
        .await
        .expect("timed out")
        .unwrap();
        server.await.unwrap();
        assert!(page.final_url.ends_with("/final"), "{}", page.final_url);
        assert_eq!(page.title, "T");
        let parsed = Document::parse(page.zerotext.as_bytes()).unwrap();
        assert!(!parsed.blocks.is_empty());
        assert!(page.zerotext.contains("Готово"), "{}", page.zerotext);
    }

    #[tokio::test]
    async fn reader_reports_http_errors() {
        let (port, server) = serve(vec![
            "HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\n\r\n".to_owned()
        ])
        .await;
        let error = timeout(
            Duration::from_secs(10),
            fetch_reader(&format!("http://127.0.0.1:{port}/missing")),
        )
        .await
        .expect("timed out")
        .unwrap_err();
        server.await.unwrap();
        assert!(matches!(error, BridgeError::HttpStatus(404)), "{error:?}");
    }

    #[tokio::test]
    async fn reader_refuses_declared_oversize() {
        let (port, server) = serve(vec![
            "HTTP/1.1 200 OK\r\ncontent-length: 9000000\r\n\r\nshort".to_owned(),
        ])
        .await;
        let error = timeout(
            Duration::from_secs(10),
            fetch_reader(&format!("http://127.0.0.1:{port}/big")),
        )
        .await
        .expect("timed out")
        .unwrap_err();
        server.await.unwrap();
        assert!(matches!(error, BridgeError::TooLarge), "{error:?}");
    }

    #[tokio::test]
    async fn reader_gives_up_on_a_redirect_loop() {
        let responses = vec![
            "HTTP/1.1 302 Found\r\nlocation: /loop\r\ncontent-length: 0\r\n\r\n"
                .to_owned();
            MAX_REDIRECTS + 1
        ];
        let (port, server) = serve(responses).await;
        let error = timeout(
            Duration::from_secs(10),
            fetch_reader(&format!("http://127.0.0.1:{port}/loop")),
        )
        .await
        .expect("timed out")
        .unwrap_err();
        server.await.unwrap();
        assert!(matches!(error, BridgeError::TooManyRedirects), "{error:?}");
    }
}

// ------------------------------------------------------- единый поиск

/// Один результат единого поиска: источник виден бейджем в выдаче.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchHit {
    pub source: &'static str,
    pub title: String,
    pub snippet: String,
    /// Адрес для браузера: `https://…` или `zero://…`.
    pub target: String,
}

/// Сколько ждём один источник в едином поиске: дольше — строка
/// «не ответил» в выдаче, а не зависание на чужом таймауте.
const SEARCH_TIMEOUT: Duration = Duration::from_secs(8);

/// Поиск по Википедии вопросом (opensearch) в языковом разделе.
async fn search_opensearch(
    query: &str,
    lang: &str,
    source: &'static str,
) -> Result<Vec<SearchHit>> {
    let url = format!(
        "https://{lang}.wikipedia.org/w/api.php?action=opensearch&search={}&limit=8&namespace=0&format=json",
        percent_encode(query)
    );
    let json = fetch_text_url(&url).await?;
    parse_opensearch_json(&json, source)
}

/// Поиск по английской Википедии вопросом (opensearch).
pub async fn search_wikipedia(query: &str) -> Result<Vec<SearchHit>> {
    search_opensearch(query, "en", "Wikipedia").await
}

/// Поиск по русской Википедии: нужен для кириллических запросов —
/// английский раздел их не находит (проверено живьём: пустой ответ).
pub async fn search_wikipedia_ru(query: &str) -> Result<Vec<SearchHit>> {
    search_opensearch(query, "ru", "Wikipedia RU").await
}

fn parse_opensearch_json(json: &str, source: &'static str) -> Result<Vec<SearchHit>> {
    let bad = || BridgeError::BadResponse("Wikipedia search answered non-JSON/shapeless");
    let value: serde_json::Value = serde_json::from_str(json).map_err(|_| bad())?;
    let root = value.as_array().ok_or_else(bad)?;
    let list = |index: usize| -> Result<&Vec<serde_json::Value>> {
        root.get(index)
            .and_then(|value| value.as_array())
            .ok_or_else(bad)
    };
    let (titles, descriptions, urls) = (list(1)?, list(2)?, list(3)?);
    Ok(titles
        .iter()
        .zip(descriptions.iter().zip(urls.iter()))
        .filter_map(|(title, (description, url))| {
            Some(SearchHit {
                source,
                title: title.as_str()?.to_owned(),
                snippet: description.as_str().unwrap_or_default().to_owned(),
                target: url.as_str()?.to_owned(),
            })
        })
        .collect())
}

/// Поиск по каталогу archive.org (advancedsearch).
pub async fn search_archive(query: &str) -> Result<Vec<SearchHit>> {
    let url = format!(
        "https://archive.org/advancedsearch.php?q={}&fl[]=identifier&fl[]=title&fl[]=description&rows=10&page=1&output=json",
        percent_encode(query)
    );
    let json = fetch_text_url(&url).await?;
    parse_archive_json(&json)
}

fn parse_archive_json(json: &str) -> Result<Vec<SearchHit>> {
    let bad = || BridgeError::BadResponse("archive.org search answered non-JSON/shapeless");
    let value: serde_json::Value = serde_json::from_str(json).map_err(|_| bad())?;
    let docs = value
        .get("response")
        .and_then(|response| response.get("docs"))
        .and_then(|docs| docs.as_array())
        .ok_or_else(bad)?;
    Ok(docs
        .iter()
        .filter_map(|doc| {
            let identifier = doc.get("identifier")?.as_str()?;
            let title = doc
                .get("title")
                .and_then(|title| title.as_str())
                .unwrap_or(identifier);
            let snippet = match doc.get("description") {
                Some(serde_json::Value::String(text)) => text.clone(),
                Some(serde_json::Value::Array(parts)) => parts
                    .iter()
                    .filter_map(|part| part.as_str())
                    .collect::<Vec<_>>()
                    .join(" "),
                _ => String::new(),
            };
            Some(SearchHit {
                source: "archive.org",
                title: title.to_owned(),
                snippet: snippet.chars().take(220).collect(),
                target: format!("https://archive.org/details/{identifier}"),
            })
        })
        .collect())
}

/// Итог единого поиска: находки и источники, которые не ответили
/// (тайм-аут/сеть/битый ответ), — выдача честно различает
/// «ничего не нашлось» и «источник недоступен».
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchOutcome {
    pub hits: Vec<SearchHit>,
    pub failed: Vec<&'static str>,
}

/// Есть ли в запросе кириллица: русский раздел Википедии нужен
/// только тогда, для латиницы лишний запрос не делается.
fn query_has_cyrillic(query: &str) -> bool {
    query
        .chars()
        .any(|c| ('\u{0400}'..='\u{04FF}').contains(&c))
}

/// Единый поиск «везде сразу»: источники опрашиваются параллельно,
/// недоступный источник попадает в `failed` (выдачу собирает
/// вызывающий — браузер).
pub async fn search_all(query: &str) -> SearchOutcome {
    let cyrillic = query_has_cyrillic(query);
    let wiki_ru = async {
        if cyrillic {
            search_wikipedia_ru(query).await
        } else {
            Ok(Vec::new())
        }
    };
    let (wiki, wiki_ru, archive) = tokio::join!(
        timeout(SEARCH_TIMEOUT, search_wikipedia(query)),
        timeout(SEARCH_TIMEOUT, wiki_ru),
        timeout(SEARCH_TIMEOUT, search_archive(query)),
    );
    let mut outcome = SearchOutcome {
        hits: Vec::new(),
        failed: Vec::new(),
    };
    for (label, result) in [
        ("Wikipedia", wiki),
        ("Wikipedia RU", wiki_ru),
        ("archive.org", archive),
    ] {
        match result {
            Ok(Ok(list)) => outcome.hits.extend(list),
            _ => outcome.failed.push(label),
        }
    }
    outcome
}

#[cfg(test)]
mod wiki_tests {
    use super::*;
    use crate::zerotext::Block;

    #[test]
    fn parses_wikipedia_sample() {
        let json = r#"{"batchcomplete":true,"query":{"pages":[{"pageid":1208,"ns":0,"title":"Alan Turing","extract":"Первый абзац.\n\nВторой абзац."}]}}"#;
        let article = parse_wikipedia_json(json).unwrap();
        assert_eq!(article.title, "Alan Turing");
        assert_eq!(article.text, "Первый абзац.\n\nВторой абзац.");
        assert_eq!(article.url, "https://en.wikipedia.org/wiki/Alan_Turing");
    }

    #[test]
    fn missing_page_is_not_found() {
        let json = r#"{"query":{"pages":[{"missing":true}]}}"#;
        assert!(matches!(
            parse_wikipedia_json(json).unwrap_err(),
            BridgeError::ArticleNotFound
        ));
    }

    #[test]
    fn percent_encoding_covers_spaces_and_utf8() {
        assert_eq!(percent_encode("Alan Turing"), "Alan%20Turing");
        assert_eq!(
            percent_encode("Привет"),
            "%D0%9F%D1%80%D0%B8%D0%B2%D0%B5%D1%82"
        );
    }

    #[test]
    fn conversion_is_parseable_and_guards_fake_blocks() {
        let article = WikiArticle {
            title: "Тестовая статья".to_owned(),
            text: "Один абзац.\n\n# Не заголовок\nпродолжение строки.\n\n* Не список\n\n== Раздел ==\n\nТекст раздела.".to_owned(),
            url: "https://en.wikipedia.org/wiki/Test".to_owned(),
        };
        let out = wikipedia_to_zerotext(&article);
        assert!(out.starts_with("# Тестовая статья\n"), "{out}");
        assert!(
            out.contains("Источник: https://en.wikipedia.org/wiki/Test"),
            "{out}"
        );
        assert!(out.contains("\u{a0}Не заголовок"), "{out}");
        assert!(out.contains("\n## Раздел\n"), "{out}");
        let document = Document::parse(out.as_bytes()).unwrap();
        assert!(
            matches!(
                document.blocks.first(),
                Some(Block::Heading { level: 1, .. })
            ),
            "{out}"
        );
    }

    #[test]
    fn long_text_is_capped_at_a_paragraph_boundary() {
        let text = ("x".repeat(100) + "\n\n").repeat(20_000);
        let capped = cap_wiki_text(&text);
        assert!(capped.len() <= MAX_WIKI_TEXT, "{}", capped.len());
        assert!(capped.ends_with('x'));
    }
}

#[cfg(test)]
mod search_tests {
    use super::*;

    #[test]
    fn parses_opensearch_sample() {
        let json = r#"["alan",["Alan Turing","Turing test"],["English mathematician","A test of machines"],["https://en.wikipedia.org/wiki/Alan_Turing","https://en.wikipedia.org/wiki/Turing_test"]]"#;
        let hits = parse_opensearch_json(json, "Wikipedia").unwrap();
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].source, "Wikipedia");
        assert_eq!(hits[0].title, "Alan Turing");
        assert_eq!(hits[1].target, "https://en.wikipedia.org/wiki/Turing_test");
    }

    #[test]
    fn parses_archive_sample() {
        let json = r#"{"response":{"numFound":2,"docs":[{"identifier":"sim_film","title":"Some Film","description":"A film."},{"identifier":"sim_text","title":"Some Text","description":["one","two"]}]}}"#;
        let hits = parse_archive_json(json).unwrap();
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].source, "archive.org");
        assert_eq!(hits[0].target, "https://archive.org/details/sim_film");
        assert_eq!(hits[1].snippet, "one two");
    }

    #[test]
    fn shapeless_json_is_bad_response() {
        assert!(matches!(
            parse_opensearch_json("{}", "Wikipedia").unwrap_err(),
            BridgeError::BadResponse(_)
        ));
        assert!(matches!(
            parse_archive_json("[]").unwrap_err(),
            BridgeError::BadResponse(_)
        ));
    }

    #[test]
    fn opensearch_keeps_ru_label_and_detects_cyrillic() {
        let json = r#"["тьюринг",["Алан Тьюринг"],[""],["https://ru.wikipedia.org/wiki/%D0%90%D0%BB%D0%B0%D0%BD"]]"#;
        let hits = parse_opensearch_json(json, "Wikipedia RU").unwrap();
        assert_eq!(hits[0].source, "Wikipedia RU");
        assert!(query_has_cyrillic("алан тьюринг"));
        assert!(!query_has_cyrillic("alan turing"));
    }
}
