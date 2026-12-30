// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 rydin647

//! `zero-node browse`: минимальный браузер — адресная строка, страницы
//! ZeroText виджетами ZeroUI, ссылки, история и единый поиск.
//!
//! Адресная строка понимает: `zero://…` (свои страницы — из хранилища этого
//! узла, чужие — загрузкой в кэш сети), `https://…` (Reader Mode; статьи
//! Википедии — мостом `wiki:`), `wiki:<Название>` и простой текст —
//! единый поиск сразу по Википедии, archive.org и этому узлу.
//! BitTorrent — следующим этапом после 0.1.0.

use std::collections::HashMap;
use std::io::{self, Write};

use crossterm::{
    cursor,
    event::{self, Event, KeyCode, KeyEventKind, KeyModifiers, MouseButton, MouseEventKind},
    execute,
    terminal::{self, EnterAlternateScreen, LeaveAlternateScreen},
};
use zero_proto::fetch::fetch_parallel;
use zero_proto::resource::ResourceManifest;
use zero_proto::storage::Store;
use zero_proto::transport::Quic;
use zero_proto::ui::{self, Widget, WidgetKind};
use zero_proto::uri::{Target, Uri};
use zero_proto::webbridge::{
    fetch_reader, fetch_wikipedia, search_all, wikipedia_to_zerotext, SearchHit,
};
use zero_proto::zerotext::{Block, Document, RichText};

use crate::state::State;
use crate::{reach, Result, CACHE_SIZE};

/// Сентинел фокуса «первая ссылка страницы» после навигации.
const FOCUS_FIRST_LINK: usize = usize::MAX;

pub async fn run(state: State, initial: Option<&str>) -> Result<()> {
    let mut stdout = io::stdout();
    terminal::enable_raw_mode()?;
    execute!(
        stdout,
        EnterAlternateScreen,
        crossterm::event::EnableMouseCapture,
        cursor::Hide
    )?;
    let outcome = browser_loop(&mut stdout, &state, initial).await;
    execute!(
        stdout,
        crossterm::event::DisableMouseCapture,
        LeaveAlternateScreen,
        cursor::Show
    )?;
    terminal::disable_raw_mode()?;
    outcome
}

struct LoadedPage {
    widgets: Vec<Widget>,
    links: HashMap<String, String>,
}

struct Browser<'a> {
    state: &'a State,
    history: Vec<String>,
    index: Option<usize>,
    current: String,
    input: String,
    page: LoadedPage,
    status: String,
    scroll: u32,
}

impl<'s> Browser<'s> {
    fn new(state: &'s State) -> Self {
        Self {
            state,
            history: Vec::new(),
            index: None,
            current: String::new(),
            input: String::new(),
            page: home_page(state),
            status: "Введите адрес или текст для поиска. Tab — по ссылкам, Enter — открыть, Ctrl+C — выход."
                .to_owned(),
            scroll: 0,
        }
    }

    async fn load(&mut self, address: &str, push: bool) {
        let address = address.trim().to_owned();
        if address.is_empty() {
            self.page = home_page(self.state);
            self.current.clear();
            self.input.clear();
            self.status = "Домашняя страница".to_owned();
            self.scroll = 0;
            return;
        }
        if push {
            if let Some(at) = self.index {
                self.history.truncate(at + 1);
            }
            self.history.push(address.clone());
            self.index = Some(self.history.len() - 1);
        }
        self.current.clone_from(&address);
        self.input.clone_from(&address);
        match load_address(self.state, &address).await {
            Ok(page) => {
                self.page = page;
                self.status = format!("Готово: {address}");
            }
            Err(message) => {
                self.page = error_page(self.state, &message);
                self.status = format!("Ошибка: {message}");
            }
        }
        self.scroll = 0;
    }

    async fn step_history(&mut self, delta: i32) {
        let Some(at) = self.index else { return };
        let next = at as i64 + i64::from(delta);
        if next < 0 || next as usize >= self.history.len() {
            return;
        }
        self.index = Some(next as usize);
        let address = self.history[next as usize].clone();
        self.load(&address, false).await;
    }

    fn history_target(&self, delta: i32) -> Option<String> {
        let at = self.index?;
        let next = at as i64 + i64::from(delta);
        usize::try_from(next)
            .ok()
            .and_then(|n| self.history.get(n))
            .cloned()
    }

    fn tree(&self) -> Widget {
        let mut addr = Widget::input(
            "addr",
            "zero://…, https://…, wiki:Название или текст для поиска",
        );
        if let WidgetKind::Input { value, .. } = &mut addr.kind {
            *value = self.input.clone();
        }
        Widget::column(
            "root",
            vec![
                addr,
                Widget::scroll("page", self.scroll, self.page.widgets.clone()),
                Widget::text("status", &self.status),
            ],
        )
    }
}

/// Рисует кадр, только если он изменился; возвращает фокус и порядок обхода.
fn draw_frame(
    stdout: &mut io::Stdout,
    browser: &Browser,
    focus_pos: &mut usize,
    cols: u16,
    rows: u16,
    last: &mut String,
) -> std::result::Result<(String, Vec<String>), io::Error> {
    let tree = browser.tree();
    let mut order = Vec::new();
    tree.focus_order(&mut order);
    if *focus_pos == FOCUS_FIRST_LINK {
        *focus_pos = order.iter().position(|id| id == "link-0").unwrap_or(0);
    }
    if *focus_pos >= order.len() && !order.is_empty() {
        *focus_pos = 0;
    }
    let focus = order
        .get(*focus_pos)
        .cloned()
        .unwrap_or_else(|| "addr".to_owned());
    let frame = ui::render(&tree, u32::from(cols), u32::from(rows), Some(&focus));
    if frame != *last {
        write!(stdout, "\x1b[H{frame}")?;
        stdout.flush()?;
        *last = frame;
    }
    Ok((focus, order))
}

fn loading_page(address: &str) -> LoadedPage {
    LoadedPage {
        widgets: vec![
            Widget::text("h", &format!("# Загрузка: {address}")),
            Widget::text(
                "wait",
                "Подождите: страница может загружаться через сеть или мост Википедии (до ~30 с).",
            ),
        ],
        links: HashMap::new(),
    }
}

async fn browser_loop(stdout: &mut io::Stdout, state: &State, initial: Option<&str>) -> Result<()> {
    let mut browser = Browser::new(state);
    let mut focus_pos = 0usize;
    let mut last_frame = String::new();
    if let Some(address) = initial {
        let (cols, rows) = terminal::size()?;
        browser.page = loading_page(address);
        draw_frame(
            stdout,
            &browser,
            &mut focus_pos,
            cols.max(1),
            rows.max(1),
            &mut last_frame,
        )?;
        browser.load(address, true).await;
        focus_pos = FOCUS_FIRST_LINK;
    }

    loop {
        let (cols, rows) = terminal::size()?;
        let (cols, rows) = (cols.max(1), rows.max(1));
        let (focus, order) = draw_frame(
            stdout,
            &browser,
            &mut focus_pos,
            cols,
            rows,
            &mut last_frame,
        )?;

        match event::read()? {
            Event::Key(key) if key.kind == KeyEventKind::Press => {
                if key.modifiers.contains(KeyModifiers::CONTROL) {
                    match key.code {
                        KeyCode::Char('c') => break,
                        KeyCode::Char('l') => {
                            focus_pos = 0;
                            browser.input.clear();
                            continue;
                        }
                        KeyCode::Char('r') => {
                            let current = browser.current.clone();
                            browser.page = loading_page(&current);
                            draw_frame(
                                stdout,
                                &browser,
                                &mut focus_pos,
                                cols,
                                rows,
                                &mut last_frame,
                            )?;
                            browser.load(&current, false).await;
                            continue;
                        }
                        _ => {}
                    }
                }
                if key.modifiers.contains(KeyModifiers::ALT) {
                    match key.code {
                        KeyCode::Left => {
                            if let Some(target) = browser.history_target(-1) {
                                browser.page = loading_page(&target);
                                draw_frame(
                                    stdout,
                                    &browser,
                                    &mut focus_pos,
                                    cols,
                                    rows,
                                    &mut last_frame,
                                )?;
                            }
                            browser.step_history(-1).await;
                            continue;
                        }
                        KeyCode::Right => {
                            if let Some(target) = browser.history_target(1) {
                                browser.page = loading_page(&target);
                                draw_frame(
                                    stdout,
                                    &browser,
                                    &mut focus_pos,
                                    cols,
                                    rows,
                                    &mut last_frame,
                                )?;
                            }
                            browser.step_history(1).await;
                            continue;
                        }
                        _ => {}
                    }
                }
                match key.code {
                    KeyCode::Esc => {
                        // Esc — назад по истории (на телефоне это ожидаемо);
                        // выход из браузера — только Ctrl+C.
                        if let Some(target) = browser.history_target(-1) {
                            browser.page = loading_page(&target);
                            draw_frame(
                                stdout,
                                &browser,
                                &mut focus_pos,
                                cols,
                                rows,
                                &mut last_frame,
                            )?;
                        }
                        browser.step_history(-1).await;
                    }
                    KeyCode::Tab => {
                        if !order.is_empty() {
                            focus_pos = (focus_pos + 1) % order.len();
                        }
                    }
                    KeyCode::BackTab => {
                        if !order.is_empty() {
                            focus_pos = (focus_pos + order.len() - 1) % order.len();
                        }
                    }
                    KeyCode::Up => browser.scroll = browser.scroll.saturating_sub(1),
                    KeyCode::Down => browser.scroll += 1,
                    KeyCode::PageUp => browser.scroll = browser.scroll.saturating_sub(10),
                    KeyCode::PageDown => browser.scroll += 10,
                    KeyCode::Enter => {
                        if focus == "addr" {
                            let address = browser.input.clone();
                            browser.page = loading_page(&address);
                            draw_frame(
                                stdout,
                                &browser,
                                &mut focus_pos,
                                cols,
                                rows,
                                &mut last_frame,
                            )?;
                            browser.load(&address, true).await;
                            focus_pos = FOCUS_FIRST_LINK;
                        } else if let Some(target) = browser.page.links.get(&focus).cloned() {
                            browser.page = loading_page(&target);
                            draw_frame(
                                stdout,
                                &browser,
                                &mut focus_pos,
                                cols,
                                rows,
                                &mut last_frame,
                            )?;
                            browser.load(&target, true).await;
                            focus_pos = FOCUS_FIRST_LINK;
                        }
                    }
                    KeyCode::Char(' ') if focus != "addr" => {
                        if let Some(target) = browser.page.links.get(&focus).cloned() {
                            browser.page = loading_page(&target);
                            draw_frame(
                                stdout,
                                &browser,
                                &mut focus_pos,
                                cols,
                                rows,
                                &mut last_frame,
                            )?;
                            browser.load(&target, true).await;
                            focus_pos = FOCUS_FIRST_LINK;
                        }
                    }
                    KeyCode::Char(c) if focus == "addr" && !c.is_control() => {
                        browser.input.push(c);
                    }
                    KeyCode::Backspace if focus == "addr" => {
                        browser.input.pop();
                    }
                    _ => {}
                }
            }
            Event::Mouse(mouse) if mouse.kind == MouseEventKind::Down(MouseButton::Left) => {
                let tree = browser.tree();
                let rects = ui::layout(&tree, u32::from(cols));
                if let Some(id) =
                    ui::hit_test(&rects, i32::from(mouse.column), i32::from(mouse.row))
                {
                    if let Some(at) = order.iter().position(|known| *known == id) {
                        focus_pos = at;
                    }
                    if let Some(target) = browser.page.links.get(&id).cloned() {
                        browser.page = loading_page(&target);
                        draw_frame(
                            stdout,
                            &browser,
                            &mut focus_pos,
                            cols,
                            rows,
                            &mut last_frame,
                        )?;
                        browser.load(&target, true).await;
                        focus_pos = FOCUS_FIRST_LINK;
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}

async fn load_address(state: &State, address: &str) -> std::result::Result<LoadedPage, String> {
    if let Some(title) = address.strip_prefix("wiki:") {
        return wiki_loaded(title).await;
    }
    if let Some(query) = address.strip_prefix("search:") {
        return Ok(search_loaded(state, query).await);
    }
    if address.starts_with("zero://") {
        return zero_loaded(state, address).await;
    }
    if address.starts_with("https://") || address.starts_with("http://") {
        if let Some(title) = wiki_title_from_url(address) {
            return wiki_loaded(&title).await;
        }
        let page = fetch_reader(address)
            .await
            .map_err(|error| error.to_string())?;
        return text_loaded(&page.zerotext);
    }
    if address.contains("://") {
        return Err(format!(
            "схема адреса не поддерживается в версии 0.1: {address}"
        ));
    }
    Ok(search_loaded(state, address).await)
}

async fn wiki_loaded(title: &str) -> std::result::Result<LoadedPage, String> {
    let article = fetch_wikipedia(title).await.map_err(|error| match error {
        zero_proto::webbridge::BridgeError::ArticleNotFound => {
            "статья не нашлась в Википедии".to_owned()
        }
        other => other.to_string(),
    })?;
    text_loaded(&wikipedia_to_zerotext(&article))
}

fn text_loaded(text: &str) -> std::result::Result<LoadedPage, String> {
    let document = Document::parse(text.as_bytes()).map_err(|error| error.to_string())?;
    Ok(page_from_document(&document))
}

fn page_from_document(document: &Document) -> LoadedPage {
    let (widgets, links) = document_to_widgets(document);
    LoadedPage { widgets, links }
}

fn parse_or_empty(text: &str) -> Document {
    Document::parse(text.as_bytes()).unwrap_or(Document {
        blocks: Vec::new(),
        truncated: false,
    })
}

fn own_uri_string(state: &State) -> String {
    Uri::new(Target::Mutable {
        identity: *state.node.identity(),
        path: zero_proto::uri::Path::root(),
    })
    .to_string()
}

fn home_page(state: &State) -> LoadedPage {
    let own = own_uri_string(state);
    let text = format!(
        "# zero:// браузер\n\n\
         Введите адрес выше или текст для поиска — поиск идёт сразу по Википедии, \
         archive.org и этому узлу.\n\n\
         ## Быстрые ссылки\n\n\
         => https://en.wikipedia.org/wiki/Alan_Turing Википедия: Алан Тьюринг\n\
         => https://en.wikipedia.org/wiki/Zero_protocol Википедия: Zero protocol\n\
         => {own} Главная страница этого узла\n"
    );
    page_from_document(&parse_or_empty(&text))
}

fn error_page(state: &State, message: &str) -> LoadedPage {
    let own = own_uri_string(state);
    let one_line = message.replace('\n', " ");
    let text = format!("# Ошибка загрузки\n\n{one_line}\n\n=> {own} Главная страница этого узла\n");
    page_from_document(&parse_or_empty(&text))
}

async fn search_loaded(state: &State, query: &str) -> LoadedPage {
    let outcome = search_all(query).await;
    page_from_document(&parse_or_empty(&search_document_text(
        state,
        query,
        &outcome.hits,
        &outcome.failed,
    )))
}

fn search_document_text(state: &State, query: &str, hits: &[SearchHit], failed: &[&str]) -> String {
    let mut out = format!("# Поиск: {}\n\n", clean_label(query));
    out.push_str("## zero:// этот узел\n\n");
    out.push_str(&format!(
        "=> {} Главная страница узла\n\n",
        own_uri_string(state)
    ));
    let mut sources = vec!["Wikipedia"];
    if query
        .chars()
        .any(|c| ('\u{0400}'..='\u{04FF}').contains(&c))
    {
        sources.push("Wikipedia RU");
    }
    sources.push("archive.org");
    for source in sources {
        out.push_str(&format!("## {source}\n\n"));
        let group: Vec<&SearchHit> = hits.iter().filter(|hit| hit.source == source).collect();
        if group.is_empty() {
            if failed.contains(&source) {
                out.push_str("Источник не ответил (сеть или тайм-аут).\n\n");
            } else {
                out.push_str("Ничего не нашлось.\n\n");
            }
            continue;
        }
        for hit in group {
            out.push_str(&format!(
                "=> {} {}\n\n",
                hit.target,
                clean_label(&hit.title)
            ));
            if !hit.snippet.trim().is_empty() {
                out.push_str(&guard_plain_line(&hit.snippet));
                out.push_str("\n\n");
            }
        }
    }
    out.trim_end().to_owned()
}

fn clean_label(text: &str) -> String {
    text.replace('\n', " ")
        .replace('[', "(")
        .replace(']', ")")
        .trim()
        .to_owned()
}

/// Как `guard_line` в Reader Mode: строка с маркером блока не должна
/// разобратьcя в чужой блок.
fn guard_plain_line(line: &str) -> String {
    for marker in ["### ", "## ", "# ", "* ", "> ", "=> ", "!> "] {
        if let Some(rest) = line.strip_prefix(marker) {
            return format!("{}\u{a0}{rest}", &line[..marker.len() - 1]);
        }
    }
    if let Some(rest) = line.strip_prefix("```") {
        return format!("``\u{a0}`{rest}");
    }
    line.to_owned()
}

async fn zero_loaded(state: &State, address: &str) -> std::result::Result<LoadedPage, String> {
    let uri = Uri::parse(address).map_err(|error| error.to_string())?;
    match uri.target() {
        Target::Mutable { identity, path } => {
            if *identity == *state.node.identity() {
                let hash = path.hash();
                let wire = state
                    .site
                    .manifest(identity.as_bytes(), &hash)
                    .map_err(|error| error.to_string())?
                    .ok_or_else(|| "такой страницы на этом узле нет".to_string())?;
                let manifest = ResourceManifest::open(&wire, identity, &hash)
                    .map_err(|error| error.to_string())?;
                let published = manifest
                    .published
                    .ok_or_else(|| "страница удалена".to_string())?;
                let bytes = stored_bytes(&state.site, &published.content.merkle_root)?;
                return bytes_loaded(&bytes);
            }
            let quic = Quic::client().map_err(|error| error.to_string())?;
            let (mut session, peer) = reach(&state.node, &quic, None, Some(identity))
                .await
                .map_err(|error| error.to_string())?;
            let fetched = fetch_parallel(
                &mut session,
                peer.as_ref(),
                &state.cache,
                uri.target(),
                CACHE_SIZE,
                |_, _| {},
            )
            .await
            .map_err(|error| error.to_string())?;
            session.close().await;
            quic.close().await;
            let bytes = stored_bytes(&state.cache, &fetched.content.merkle_root)?;
            bytes_loaded(&bytes)
        }
        Target::Immutable { merkle_root } => {
            for store in [&state.cache, &state.site] {
                if let Ok(bytes) = stored_bytes(store, merkle_root) {
                    return bytes_loaded(&bytes);
                }
            }
            Err("файл по хэшу сначала скачайте командой get".to_string())
        }
    }
}

fn stored_bytes(
    store: &Store,
    merkle_root: &zero_proto::crypto::Hash,
) -> std::result::Result<Vec<u8>, String> {
    let mut stored = store
        .content(merkle_root)
        .map_err(|error| error.to_string())?
        .ok_or_else(|| "содержимое не найдено в хранилище".to_string())?;
    let mut bytes = Vec::new();
    stored
        .copy_to(&mut bytes)
        .map_err(|error| error.to_string())?;
    Ok(bytes)
}

fn bytes_loaded(bytes: &[u8]) -> std::result::Result<LoadedPage, String> {
    if let Ok(document) = Document::parse(bytes) {
        return Ok(page_from_document(&document));
    }
    let shown = bytes.len().min(1_000_000);
    let text = String::from_utf8_lossy(&bytes[..shown]);
    Ok(page_from_document(&parse_or_empty(&plain_text_document(
        &text,
    ))))
}

fn plain_text_document(text: &str) -> String {
    let mut out = String::new();
    for paragraph in text.split("\n\n") {
        let joined = paragraph
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .collect::<Vec<_>>()
            .join(" ");
        if !joined.is_empty() {
            out.push_str(&guard_plain_line(&joined));
            out.push_str("\n\n");
        }
    }
    out.trim_end().to_owned()
}

/// `https://en.wikipedia.org/wiki/<Название>` — статья мостом, не Reader Mode.
fn wiki_title_from_url(url: &str) -> Option<String> {
    let rest = url
        .strip_prefix("https://en.wikipedia.org/wiki/")
        .or_else(|| url.strip_prefix("http://en.wikipedia.org/wiki/"))?;
    let title = rest.split(['#', '?']).next().unwrap_or_default();
    if title.is_empty() {
        None
    } else {
        Some(percent_decode(title))
    }
}

fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at] == b'%' && at + 2 < bytes.len() {
            let hex = |b: u8| -> Option<u8> {
                match b {
                    b'0'..=b'9' => Some(b - b'0'),
                    b'a'..=b'f' => Some(b - b'a' + 10),
                    b'A'..=b'F' => Some(b - b'A' + 10),
                    _ => None,
                }
            };
            if let (Some(hi), Some(lo)) = (hex(bytes[at + 1]), hex(bytes[at + 2])) {
                out.push((hi << 4) | lo);
                at += 3;
                continue;
            }
        }
        out.push(bytes[at]);
        at += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Документ ZeroText — в виджеты: каждый блок становится строками,
/// ссылки — фокусируемыми `Link` с записью адреса в карту.
fn document_to_widgets(document: &Document) -> (Vec<Widget>, HashMap<String, String>) {
    let mut widgets: Vec<Widget> = Vec::new();
    let mut links: HashMap<String, String> = HashMap::new();
    let mut link_no = 0usize;
    for block in &document.blocks {
        match block {
            Block::Heading { level, text, .. } => {
                let id = format!("w{}", widgets.len());
                let line = format!(
                    "{} {}",
                    "#".repeat(usize::from(*level)),
                    text.as_str().replace('\n', " ")
                );
                widgets.push(Widget::text(&id, &line));
            }
            Block::Paragraph(text) => {
                for line in rich_plain(text).split('\n') {
                    let id = format!("w{}", widgets.len());
                    widgets.push(Widget::text(&id, line));
                }
            }
            Block::Quote(text) => {
                for line in rich_plain(text).split('\n') {
                    let id = format!("w{}", widgets.len());
                    widgets.push(Widget::text(&id, &format!("> {line}")));
                }
            }
            Block::ListItem { number, text } => {
                let first = match number {
                    Some(number) => format!("{number}. "),
                    None => "- ".to_owned(),
                };
                for (at, line) in rich_plain(text).split('\n').enumerate() {
                    let lead = if at == 0 { first.as_str() } else { "  " };
                    let id = format!("w{}", widgets.len());
                    widgets.push(Widget::text(&id, &format!("{lead}{line}")));
                }
            }
            Block::Rule => {
                let id = format!("w{}", widgets.len());
                widgets.push(Widget::separator(&id));
            }
            Block::Link { url, text } => {
                let id = format!("link-{link_no}");
                link_no += 1;
                let label = text.as_str();
                let label = if label.is_empty() {
                    url.as_str()
                } else {
                    label
                };
                links.insert(id.clone(), url.as_str().to_owned());
                widgets.push(Widget::link(&id, label, url.as_str()));
            }
            Block::Media { url, caption } => {
                let alt = caption.as_str();
                let alt = if alt.is_empty() { url.as_str() } else { alt };
                let id = format!("w{}", widgets.len());
                widgets.push(Widget::image(&id, alt, 40, 3));
            }
            Block::Code { content, .. } => {
                if content.is_empty() {
                    let id = format!("w{}", widgets.len());
                    widgets.push(Widget::text(&id, ""));
                }
                for line in content.lines() {
                    let id = format!("w{}", widgets.len());
                    widgets.push(Widget::text(&id, &format!("    {line}")));
                }
            }
        }
    }
    if document.truncated {
        let id = format!("w{}", widgets.len());
        widgets.push(Widget::text(
            &id,
            "[truncated: страница больше лимитов ZeroText]",
        ));
    }
    (widgets, links)
}

fn rich_plain(text: &RichText) -> String {
    let mut out = String::new();
    for run in text.runs() {
        out.push_str(run.text);
        if let Some(url) = run.link {
            out.push_str(&format!(" <{}>", url.as_str()));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const PAGE: &str = "# Привет\n\nТекст **жирный** и [сайт](https://a.example)\n\n- один\n\
                        - два\n\n> цитата\n\n```rust\nfn main() {}\n```\n\n---\n\n=> https://b.example Отдельная ссылка\n";

    #[test]
    fn document_becomes_widgets_and_links() {
        let document = Document::parse(PAGE.as_bytes()).unwrap();
        let (widgets, links) = document_to_widgets(&document);
        assert!(matches!(
            &widgets[0].kind,
            WidgetKind::Text { text } if text == "# Привет"
        ));
        assert_eq!(
            links.get("link-0").map(String::as_str),
            Some("https://b.example")
        );
        assert!(widgets.iter().any(|widget| matches!(
            &widget.kind,
            WidgetKind::Text { text } if text.contains("fn main()")
        )));
        assert!(widgets.iter().any(|widget| matches!(
            &widget.kind,
            WidgetKind::Text { text } if text.starts_with("> цитата")
        )));
    }

    #[test]
    fn wiki_url_yields_title() {
        assert_eq!(
            wiki_title_from_url("https://en.wikipedia.org/wiki/Alan_Turing#Life"),
            Some("Alan_Turing".to_owned())
        );
        assert_eq!(wiki_title_from_url("https://example.org/wiki/X"), None);
    }

    #[test]
    fn search_page_groups_sources() {
        let state = tests_state();
        let hits = vec![
            SearchHit {
                source: "Wikipedia",
                title: "Alan Turing".to_owned(),
                snippet: "Математик.".to_owned(),
                target: "https://en.wikipedia.org/wiki/Alan_Turing".to_owned(),
            },
            SearchHit {
                source: "archive.org",
                title: "Some Film".to_owned(),
                snippet: String::new(),
                target: "https://archive.org/details/sim".to_owned(),
            },
        ];
        let text = search_document_text(&state, "alan", &hits, &[]);
        let document = Document::parse(text.as_bytes()).unwrap();
        let (_, links) = document_to_widgets(&document);
        assert!(text.contains("## Wikipedia"), "{text}");
        assert!(text.contains("## archive.org"), "{text}");
        assert!(links
            .values()
            .any(|url| url.contains("archive.org/details/sim")));
        let text_ru = search_document_text(&state, "тьюринг", &hits, &["Wikipedia RU"]);
        assert!(text_ru.contains("## Wikipedia RU"), "{text_ru}");
        assert!(text_ru.contains("Источник не ответил"), "{text_ru}");
    }

    fn tests_state() -> State {
        let dir = std::env::temp_dir().join(format!("zero-browser-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        crate::open(&dir).expect("test state")
    }
}
