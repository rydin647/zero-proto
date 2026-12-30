// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 rydin647

//! Парсер ZeroText (SPEC.md v1.0.14, §7.4): из недоверенных байт — список блоков.
//!
//! Отклоняется только слишком большой документ и невалидный UTF-8. Всё, что не
//! подошло под грамматику, остаётся видимым текстом. Время и память линейны по
//! размеру документа: регулярных выражений, рекурсии и возвратов нет.

mod inline;

use std::collections::HashMap;

use thiserror::Error;
use unicode_normalization::UnicodeNormalization;

use crate::text::is_unsafe;

pub use inline::{RichText, Run, Style};

pub const MAX_DOCUMENT_SIZE: usize = 1 << 20;
/// Символов в строке, вместе с разметкой.
pub const MAX_LINE_CHARS: usize = 10_000;
pub const MAX_BLOCKS: usize = 1_000;
pub const MAX_INLINE_PER_LINE: usize = 100;
/// Символов в заголовке, без разметки.
pub const MAX_HEADING_CHARS: usize = 200;
pub const MAX_URL_SIZE: usize = 2_048;
pub const MAX_CODE_SIZE: usize = 100 * 1024;
pub const MAX_INLINE_NESTING: usize = 2;

const FENCE: &str = "```";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ZeroTextError {
    /// (0x06)
    #[error("document is larger than 1 MiB")]
    TooLarge,
    /// (0x05)
    #[error("document is not valid UTF-8")]
    InvalidUtf8,
}

/// Разобранный документ.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Document {
    pub blocks: Vec<Block>,
    /// Часть содержимого отброшена из-за лимитов: покажите плашку «truncated».
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Block {
    Heading {
        /// От 1 до 3.
        level: u8,
        text: RichText,
        /// Уникален в документе. `None`, если якорь составить не из чего.
        anchor: Option<String>,
    },
    /// Строки разделены `\n`, как и в [`Block::Paragraph`].
    Quote(RichText),
    ListItem {
        /// Готовый номер для показа. `None` у маркированного списка.
        number: Option<u16>,
        text: RichText,
    },
    Rule,
    Link {
        url: Url,
        text: RichText,
    },
    /// Загружать только по явному действию пользователя (§7.4).
    Media {
        url: Url,
        /// Может быть пустой.
        caption: RichText,
    },
    Code {
        /// Как написано в документе, может быть пустым.
        lang: String,
        /// Без разбора и без `\n` в конце.
        content: String,
    },
    Paragraph(RichText),
}

/// Адрес, прошедший проверки §7.4. Другого способа его получить нет.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Url(String);

/// Куда ведёт [`Url`] и кто должен его открыть.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UrlKind {
    /// `zero://`: открыть внутри zero-браузера через [`crate::uri`].
    Zero,
    /// `https://`: передать внешнему браузеру.
    Https,
    /// `#anchor`: прокрутить эту же страницу, см. [`Document::find_anchor`].
    Anchor,
}

impl Url {
    /// `None`, если такой адрес нельзя делать ссылкой.
    pub fn parse(url: &str) -> Option<Self> {
        // `\\` браузеры читают как `/`: `https://a\\@b` увёл бы на другой host.
        let forbidden = |c: char| c.is_whitespace() || is_unsafe(c) || c == '\\';
        if url.len() > MAX_URL_SIZE || url.contains(forbidden) {
            return None;
        }
        let valid = if let Some(anchor) = url.strip_prefix('#') {
            !anchor.is_empty() && !anchor.contains('#')
        } else {
            let rest = url
                .strip_prefix("zero://")
                .or_else(|| url.strip_prefix("https://"))?;
            let authority = rest.split(['/', '?', '#']).next()?;
            !(authority.is_empty() || authority.starts_with(':') || authority.contains('@'))
        };
        valid.then(|| Self(url.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn kind(&self) -> UrlKind {
        match self.0.as_bytes()[0] {
            b'#' => UrlKind::Anchor,
            b'z' => UrlKind::Zero,
            _ => UrlKind::Https,
        }
    }
}

impl Document {
    pub fn parse(bytes: &[u8]) -> Result<Self, ZeroTextError> {
        if bytes.len() > MAX_DOCUMENT_SIZE {
            return Err(ZeroTextError::TooLarge);
        }
        let text = std::str::from_utf8(bytes).map_err(|_| ZeroTextError::InvalidUtf8)?;
        // Очистка до разбора, иначе невидимый символ мог бы скрыть `http://`
        // от проверки или показать адрес задом наперёд.
        let text: String = text
            .strip_prefix('\u{FEFF}')
            .unwrap_or(text)
            .chars()
            .filter(|c| !is_unsafe(*c))
            .collect();
        Ok(Parser::default().run(&text))
    }

    /// Номер блока с заголовком для `#fragment` из URI, без самого `#`.
    pub fn find_anchor(&self, fragment: &str) -> Option<usize> {
        let wanted: String = percent_decode(fragment)?.nfc().collect();
        self.blocks.iter().position(
            |block| matches!(block, Block::Heading { anchor: Some(a), .. } if *a == wanted),
        )
    }
}

fn percent_decode(input: &str) -> Option<String> {
    let mut out = Vec::with_capacity(input.len());
    let mut bytes = input.bytes();
    while let Some(byte) = bytes.next() {
        out.push(if byte == b'%' {
            let mut digit = || char::from(bytes.next()?).to_digit(16);
            (digit()? * 16 + digit()?) as u8
        } else {
            byte
        });
    }
    String::from_utf8(out).ok()
}

/// Обрезает до `max` символов. `true`, если пришлось обрезать.
fn cut(text: &str, max: usize) -> (&str, bool) {
    match text.char_indices().nth(max) {
        Some((end, _)) => (&text[..end], true),
        None => (text, false),
    }
}

/// Ближайшая к `at` граница символа слева.
fn char_boundary(text: &str, mut at: usize) -> usize {
    while !text.is_char_boundary(at) {
        at -= 1;
    }
    at
}

// -------------------------------------------------------------- блоки

#[derive(Default)]
struct Parser {
    blocks: Vec<Block>,
    truncated: bool,
    anchors: Anchors,
}

impl Parser {
    fn run(mut self, text: &str) -> Document {
        let mut lines = text.lines();
        // Между последним блоком и этой строкой нет пустой.
        let mut adjacent = false;
        // Без этой пометки документ из одних открывающих оград просматривался
        // бы до конца для каждой из них.
        let mut closing_fence_exists = true;

        while let Some(raw) = lines.next() {
            let line = self.cut_line(raw).trim_end();
            if line.is_empty() {
                adjacent = false;
                continue;
            }
            let block = match opening_fence(line).filter(|_| closing_fence_exists) {
                Some(lang) => {
                    let mut rest = lines.clone();
                    match self.code(lang, &mut rest) {
                        Some(code) => {
                            lines = rest;
                            code
                        }
                        None => {
                            closing_fence_exists = false;
                            Block::Paragraph(self.inline(line))
                        }
                    }
                }
                None => self.block(line),
            };

            let full = self.blocks.len() == MAX_BLOCKS;
            match (self.blocks.last_mut().filter(|_| adjacent), block) {
                (Some(Block::Paragraph(last)), Block::Paragraph(line))
                | (Some(Block::Quote(last)), Block::Quote(line)) => last.append_line(line),
                _ if full => {
                    self.truncated = true;
                    break;
                }
                (_, block) => self.blocks.push(block),
            }
            adjacent = true;
        }
        Document {
            blocks: self.blocks,
            truncated: self.truncated,
        }
    }

    /// Разбирает строку, если это не ограда кода.
    fn block(&mut self, line: &str) -> Block {
        if line == "---" {
            return Block::Rule;
        }
        if line == ">" {
            return Block::Quote(RichText::default());
        }
        let Some((marker, rest)) = line.split_once(' ') else {
            return Block::Paragraph(self.inline(line));
        };
        // Пробелы в конце строки уже отброшены, поэтому `rest` не пуст.
        let rest = rest.trim_start();
        match marker {
            "#" | "##" | "###" => return self.heading(marker.len() as u8, rest),
            ">" => return Block::Quote(self.inline(rest)),
            "*" => {
                return Block::ListItem {
                    number: None,
                    text: self.inline(rest),
                }
            }
            "=>" => {
                if let Some((url, text)) = rest.split_once(char::is_whitespace) {
                    if let Some(url) = Url::parse(url) {
                        let text = self.inline_without_links(text.trim_start());
                        return Block::Link { url, text };
                    }
                }
            }
            "!>" => {
                let (url, caption) = rest.split_once(char::is_whitespace).unwrap_or((rest, ""));
                // Якорь указывает на текст страницы, загружать там нечего.
                if let Some(url) = Url::parse(url).filter(|u| u.kind() != UrlKind::Anchor) {
                    let caption = self.inline(caption.trim_start());
                    return Block::Media { url, caption };
                }
            }
            _ => {
                if let Some(written) = list_number(marker) {
                    return Block::ListItem {
                        number: Some(self.next_number(written)),
                        text: self.inline(rest),
                    };
                }
            }
        }
        Block::Paragraph(self.inline(line))
    }

    fn heading(&mut self, level: u8, line: &str) -> Block {
        let mut text = self.inline(line);
        self.truncated |= text.truncate_chars(MAX_HEADING_CHARS);
        let anchor = self.anchors.add(text.as_str());
        Block::Heading {
            level,
            text,
            anchor,
        }
    }

    /// Пункты нумеруются от первого написанного номера.
    fn next_number(&self, written: u16) -> u16 {
        match self.blocks.last() {
            // Не переполнится: не больше 999 + `MAX_BLOCKS`.
            Some(Block::ListItem {
                number: Some(previous),
                ..
            }) => previous + 1,
            _ => written,
        }
    }

    /// Читает до закрывающей ограды. `None`, если её нет до конца документа.
    fn code<'a>(&mut self, lang: &str, lines: &mut impl Iterator<Item = &'a str>) -> Option<Block> {
        let mut content = String::new();
        let mut truncated = false;
        let mut full = false;
        for (i, raw) in lines.enumerate() {
            if raw.trim_end() == FENCE {
                self.truncated |= truncated;
                return Some(Block::Code {
                    lang: lang.to_owned(),
                    content,
                });
            }
            if full {
                continue;
            }
            if i > 0 {
                content.push('\n');
            }
            let (line, was_cut) = cut(raw, MAX_LINE_CHARS);
            content.push_str(line);
            full = content.len() > MAX_CODE_SIZE;
            if full {
                content.truncate(char_boundary(&content, MAX_CODE_SIZE));
            }
            truncated |= was_cut || full;
        }
        None
    }

    fn cut_line<'a>(&mut self, line: &'a str) -> &'a str {
        let (line, was_cut) = cut(line, MAX_LINE_CHARS);
        self.truncated |= was_cut;
        line
    }

    fn inline(&mut self, line: &str) -> RichText {
        let (text, truncated) = inline::parse(line, true);
        self.truncated |= truncated;
        text
    }

    fn inline_without_links(&mut self, line: &str) -> RichText {
        let (text, truncated) = inline::parse(line, false);
        self.truncated |= truncated;
        text
    }
}

/// Язык блока кода, если строка его открывает.
fn opening_fence(line: &str) -> Option<&str> {
    let lang = line.strip_prefix(FENCE)?.trim_start();
    (!lang.contains('`')).then_some(lang)
}

/// `1.` … `999.`
fn list_number(marker: &str) -> Option<u16> {
    let digits = marker.strip_suffix('.')?;
    let valid = (1..=3).contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_digit());
    digits.parse().ok().filter(|_| valid)
}

// -------------------------------------------------------------- якоря

/// Занятые якоря. Значение — с какого суффикса искать следующий свободный.
#[derive(Default)]
struct Anchors(HashMap<String, u32>);

impl Anchors {
    fn add(&mut self, heading: &str) -> Option<String> {
        let base = slug(heading);
        if base.is_empty() {
            return None;
        }
        let mut anchor = base.clone();
        while self.0.contains_key(&anchor) {
            let suffix = self.0.entry(base.clone()).or_default();
            *suffix += 1;
            anchor = format!("{base}-{suffix}");
        }
        self.0.insert(anchor.clone(), 0);
        Some(anchor)
    }
}

fn slug(heading: &str) -> String {
    let lower = heading.nfc().collect::<String>().to_lowercase();
    let mut out = String::with_capacity(lower.len());
    for c in lower.chars() {
        if c.is_alphanumeric() || c == '_' {
            out.push(c);
        } else if (c == '-' || c.is_whitespace()) && !out.is_empty() && !out.ends_with('-') {
            out.push('-');
        }
    }
    if out.ends_with('-') {
        out.pop();
    }
    out
}

#[cfg(test)]
mod tests;
