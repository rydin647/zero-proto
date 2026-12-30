// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 rydin647

//! Разметка внутри строки (SPEC.md §7.4, «Inline»).
//!
//! Три прохода по строке, каждый линейный: разбить на токены и найти ссылки,
//! составить пары маркеров, собрать текст с учётом вложенности и лимита.

use std::ops::Range;

use bitflags::bitflags;

use super::{cut, Url, MAX_INLINE_NESTING, MAX_INLINE_PER_LINE};

bitflags! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
    pub struct Style: u8 {
        const BOLD = 1;
        const ITALIC = 2;
        const CODE = 4;
    }
}

/// Текст с оформлением: строка и разбиение её на фрагменты.
///
/// Плоский список вместо дерева: его можно сразу отдать рендереру, и на каждый
/// фрагмент уходит несколько десятков байт без отдельных строк в куче.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RichText {
    text: String,
    spans: Vec<Span>,
    links: Vec<Url>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Span {
    end: usize,
    format: Format,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Format {
    style: Style,
    /// Номер в `RichText::links`.
    link: Option<usize>,
}

/// Фрагмент с одинаковым оформлением.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Run<'a> {
    pub text: &'a str,
    pub style: Style,
    pub link: Option<&'a Url>,
}

impl RichText {
    /// Текст без разметки. Строки абзаца разделены `\n`.
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// Фрагменты по порядку. Вместе они дают весь [`as_str`](Self::as_str).
    pub fn runs(&self) -> impl Iterator<Item = Run<'_>> {
        let mut start = 0;
        self.spans.iter().map(move |span| {
            let text = &self.text[start..span.end];
            start = span.end;
            Run {
                text,
                style: span.format.style,
                link: span.format.link.map(|i| &self.links[i]),
            }
        })
    }

    pub(super) fn append_line(&mut self, line: RichText) {
        self.push("\n", Format::default());
        let (text_offset, link_offset) = (self.text.len(), self.links.len());
        self.text.push_str(&line.text);
        self.links.extend(line.links);
        self.spans.extend(line.spans.into_iter().map(|span| Span {
            end: span.end + text_offset,
            format: Format {
                link: span.format.link.map(|i| i + link_offset),
                ..span.format
            },
        }));
    }

    /// `true`, если пришлось обрезать.
    pub(super) fn truncate_chars(&mut self, max: usize) -> bool {
        let (kept, was_cut) = cut(&self.text, max);
        let end = kept.len();
        if was_cut {
            self.text.truncate(end);
            let keep = self.spans.partition_point(|span| span.end < end) + 1;
            self.spans.truncate(keep);
            if let Some(last) = self.spans.last_mut() {
                last.end = end;
            }
        }
        was_cut
    }

    fn push(&mut self, text: &str, format: Format) {
        self.text.push_str(text);
        let end = self.text.len();
        match self.spans.last_mut() {
            Some(last) if last.format == format => last.end = end,
            _ => self.spans.push(Span { end, format }),
        }
    }
}

/// Разбирает строку. `true`, если сработал лимит элементов.
pub(super) fn parse(line: &str, links: bool) -> (RichText, bool) {
    let mut tokens = tokenize(line, links);
    pair_markers(line, &mut tokens);
    render(line, &tokens)
}

/// Диапазоны — байты исходной строки.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Text(Range<usize>),
    /// Содержимое без обратных апострофов.
    Code(Range<usize>),
    /// Одиночный `*` или `_`, пока не нашлась пара.
    Star(usize),
    Underscore(usize),
    /// Маркер, у которого есть пара. Диапазон — сам маркер.
    Open(Style, Range<usize>),
    Close(Range<usize>),
    /// Вторая звёздочка из `**`, у которого есть пара.
    Absorbed,
    LinkOpen {
        bracket: usize,
        url: Range<usize>,
    },
    /// Диапазон `](url)`.
    LinkClose(Range<usize>),
}

fn tokenize(line: &str, links: bool) -> Vec<Token> {
    let bytes = line.as_bytes();
    let mut tokens = Vec::new();
    let mut text_from = 0;
    // Токен последней `[`, у которой ещё не было `]`.
    let mut bracket: Option<usize> = None;

    let mut at = 0;
    while at < bytes.len() {
        // Все символы разметки — ASCII, внутри символа UTF-8 они не встречаются.
        if !matches!(bytes[at], b'\\' | b'`' | b'*' | b'_' | b'[' | b']') {
            at += 1;
            continue;
        }
        if text_from < at {
            tokens.push(Token::Text(text_from..at));
        }
        let (token, next) = match bytes[at] {
            b'\\' => match line[at + 1..].chars().next() {
                Some(c) => {
                    let end = at + 1 + c.len_utf8();
                    (Token::Text(at + 1..end), end)
                }
                None => (Token::Text(at..at + 1), at + 1),
            },
            b'`' => match line[at + 1..].find('`') {
                Some(len) if len > 0 => (Token::Code(at + 1..at + 1 + len), at + len + 2),
                // Либо апострофов дальше нет вовсе, либо следующий стоит
                // вплотную: второй раз по этой строке искать не придётся.
                _ => (Token::Text(at..at + 1), at + 1),
            },
            b'*' => (Token::Star(at), at + 1),
            b'_' => (Token::Underscore(at), at + 1),
            b'[' => {
                bracket = links.then_some(tokens.len());
                (Token::Text(at..at + 1), at + 1)
            }
            _ => match bracket
                .take()
                .and_then(|i| close_link(line, &mut tokens, i, at))
            {
                Some(end) => (Token::LinkClose(at..end), end),
                None => (Token::Text(at..at + 1), at + 1),
            },
        };
        tokens.push(token);
        at = next;
        text_from = next;
    }
    if text_from < bytes.len() {
        tokens.push(Token::Text(text_from..bytes.len()));
    }
    tokens
}

/// Проверяет `(url)` после `]` и отмечает начало ссылки. Возвращает её конец.
fn close_link(line: &str, tokens: &mut [Token], open: usize, close: usize) -> Option<usize> {
    let Token::Text(Range { start: bracket, .. }) = tokens[open] else {
        return None;
    };
    if line[bracket + 1..close].trim().is_empty() {
        return None;
    }
    let from = close + 2;
    let rest = line[close + 1..].strip_prefix('(')?;
    // Просмотр останавливается на `(`, поэтому соседние попытки не читают одно
    // и то же: строка `[a]([a](…` разбирается за линейное время.
    let len = rest.find(['(', ')'])?;
    if !rest[len..].starts_with(')') {
        return None;
    }
    Url::parse(&rest[..len])?;
    tokens[open] = Token::LinkOpen {
        bracket,
        url: from..from + len,
    };
    Some(from + len + 1)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Marker {
    DoubleStar,
    Star,
    Underscore,
}

fn pair_markers(line: &str, tokens: &mut [Token]) {
    // Каждый вид маркера открыт не больше одного раза, поэтому здесь до трёх
    // элементов, и поиск по ним занимает постоянное время.
    let mut open: Vec<(Marker, usize)> = Vec::new();
    // Маркеры снаружи ссылки, пока разбирается её текст.
    let mut outside = Vec::new();

    let mut i = 0;
    while i < tokens.len() {
        let run = match tokens[i] {
            Token::LinkOpen { .. } => {
                outside = std::mem::take(&mut open);
                0
            }
            Token::LinkClose(_) => {
                open = std::mem::take(&mut outside);
                0
            }
            Token::Star(_) => tokens[i..]
                .iter()
                .take_while(|t| matches!(t, Token::Star(_)))
                .count(),
            Token::Underscore(_) => 1,
            _ => 0,
        };
        if run == 0 {
            i += 1;
            continue;
        }
        let (Token::Star(at) | Token::Underscore(at)) = tokens[i] else {
            unreachable!("run is not empty only for markers");
        };
        let is_star = matches!(tokens[i], Token::Star(_));
        let before = line[..at].chars().next_back();
        let after = line[at + run..].chars().next();
        let solid = |c: Option<char>| c.is_some_and(|c| !c.is_whitespace());
        let word = |c: Option<char>| !is_star && c.is_some_and(char::is_alphanumeric);
        let can_open = solid(after) && !word(before);
        let can_close = solid(before) && !word(after);

        let end = i + run;
        while i < end {
            let left = end - i;
            let italic_first = left >= 3 && matches!(open.last(), Some((Marker::Star, _)));
            let (marker, style, width) = match (is_star, left) {
                (false, _) => (Marker::Underscore, Style::ITALIC, 1),
                (true, 2..) if !italic_first => (Marker::DoubleStar, Style::BOLD, 2),
                _ => (Marker::Star, Style::ITALIC, 1),
            };
            let opened = open.iter().position(|(m, _)| *m == marker);
            let start = |i: usize| at + run - (end - i);
            match opened {
                Some(p) if can_close && open[p].1 + width < i => {
                    let from = open[p].1;
                    let (Token::Star(opener) | Token::Underscore(opener)) = tokens[from] else {
                        unreachable!("open markers have no pair yet");
                    };
                    tokens[from] = Token::Open(style, opener..opener + width);
                    tokens[i] = Token::Close(start(i)..start(i) + width);
                    if width == 2 {
                        tokens[from + 1] = Token::Absorbed;
                        tokens[i + 1] = Token::Absorbed;
                    }
                    open.truncate(p);
                }
                _ if can_open => {
                    if let Some(p) = opened {
                        open.remove(p);
                    }
                    open.push((marker, i));
                }
                _ => {}
            }
            i += width;
        }
    }
}

fn render(line: &str, tokens: &[Token]) -> (RichText, bool) {
    let mut out = Output::default();
    let mut format = Format::default();
    // Что вернуть после закрывающего маркера. `None` — элемент слишком глубокий
    // и показан исходным текстом.
    let mut outer: Vec<Option<Format>> = Vec::new();
    let mut depth = 0;

    for token in tokens {
        let deep = depth >= MAX_INLINE_NESTING;
        match token {
            Token::Text(range) => out.push(&line[range.clone()], format),
            Token::Star(_) => out.push("*", format),
            Token::Underscore(_) => out.push("_", format),
            Token::Absorbed => {}
            Token::Code(range) if deep => {
                out.push(&line[range.start - 1..range.end + 1], format);
            }
            Token::Code(range) => {
                let style = format.style | Style::CODE;
                out.push(&line[range.clone()], Format { style, ..format });
            }
            Token::Open(_, range) if deep => {
                out.push(&line[range.clone()], format);
                outer.push(None);
            }
            Token::Open(style, _) => {
                outer.push(Some(format));
                format.style |= *style;
                depth += 1;
            }
            Token::LinkOpen { bracket, .. } if deep => {
                out.push(&line[*bracket..bracket + 1], format);
                outer.push(None);
            }
            Token::LinkOpen { url, .. } => {
                outer.push(Some(format));
                format.link = Url::parse(&line[url.clone()]).map(|url| out.add_link(url));
                depth += 1;
            }
            Token::Close(range) | Token::LinkClose(range) => match outer.pop().flatten() {
                Some(before) => {
                    format = before;
                    depth -= 1;
                }
                None => out.push(&line[range.clone()], format),
            },
        }
        if out.full {
            break;
        }
    }
    (out.text, out.full)
}

/// Собирает строку и следит за [`MAX_INLINE_PER_LINE`].
#[derive(Default)]
struct Output {
    text: RichText,
    full: bool,
}

impl Output {
    fn push(&mut self, text: &str, format: Format) {
        let continues = self.text.spans.last().is_some_and(|s| s.format == format);
        if !continues && self.text.spans.len() == MAX_INLINE_PER_LINE {
            self.full = true;
        }
        if !self.full {
            self.text.push(text, format);
        }
    }

    fn add_link(&mut self, url: Url) -> usize {
        self.text.links.push(url);
        self.text.links.len() - 1
    }
}
