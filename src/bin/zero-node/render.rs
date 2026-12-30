// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 rydin647

//! Показ страницы ZeroText в терминале.

use std::fmt::Write;

use zero_proto::zerotext::{Block, Document, RichText, Style, Url};

/// `color`: можно ли использовать управляющие последовательности. Сам документ
/// их содержать не может, парсер удаляет их.
pub fn render(document: &Document, color: bool) -> String {
    let mut out = Out {
        text: String::new(),
        color,
    };
    let mut in_list = false;
    for block in &document.blocks {
        let is_item = matches!(block, Block::ListItem { .. });
        if !(out.text.is_empty() || (in_list && is_item)) {
            out.text.push('\n');
        }
        in_list = is_item;
        out.block(block);
    }
    if document.truncated {
        out.text
            .push_str("\n[truncated: страница больше лимитов]\n");
    }
    out.text
}

struct Out {
    text: String,
    color: bool,
}

impl Out {
    fn block(&mut self, block: &Block) {
        match block {
            Block::Heading { level, text, .. } => {
                let marks = "#".repeat(usize::from(*level));
                self.styled("1", &format!("{marks} {}", text.as_str()));
            }
            Block::Quote(text) => {
                let quoted = text.as_str().replace('\n', "\n> ");
                self.styled("2", &format!("> {quoted}"));
            }
            Block::ListItem { number, text } => {
                match number {
                    Some(number) => write!(self.text, "{number}. "),
                    None => write!(self.text, "- "),
                }
                .expect("writing to a String");
                self.rich(text);
            }
            Block::Rule => self.text.push_str("----------------"),
            Block::Link { url, text } => {
                self.text.push_str("=> ");
                self.rich(text);
                self.url(url);
            }
            Block::Media { url, caption } => {
                self.text.push_str("[медиа] ");
                self.rich(caption);
                self.url(url);
            }
            Block::Code { content, .. } => {
                let indented = content.replace('\n', "\n    ");
                self.styled("36", &format!("    {indented}"));
            }
            Block::Paragraph(text) => self.rich(text),
        }
        self.text.push('\n');
    }

    fn rich(&mut self, text: &RichText) {
        for run in text.runs() {
            let mut codes = Vec::new();
            for (style, code) in [
                (Style::BOLD, "1"),
                (Style::ITALIC, "3"),
                (Style::CODE, "36"),
            ] {
                if run.style.contains(style) {
                    codes.push(code);
                }
            }
            self.styled(&codes.join(";"), run.text);
            if let Some(url) = run.link {
                self.url(url);
            }
        }
    }

    /// Адрес виден всегда: текст ссылки может обещать что угодно.
    fn url(&mut self, url: &Url) {
        self.styled("4", &format!(" <{}>", url.as_str()));
    }

    fn styled(&mut self, codes: &str, text: &str) {
        if self.color && !codes.is_empty() {
            write!(self.text, "\x1b[{codes}m{text}\x1b[0m").expect("writing to a String");
        } else {
            self.text.push_str(text);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PAGE: &str = "# Привет\n\nТекст **жирный** и [сайт](https://a.example)\n\n- один\n\
                        - два\n\n> цитата\n> дальше\n\n```rust\nfn main() {}\n```\n\n---\n";

    #[test]
    fn plain_text() {
        let document = Document::parse(PAGE.as_bytes()).unwrap();
        let expected = "# Привет\n\nТекст жирный и сайт <https://a.example>\n\n- один\n- два\n\n\
                        > цитата\n> дальше\n\n    fn main() {}\n\n----------------\n";
        assert_eq!(render(&document, false), expected);
    }

    #[test]
    fn page_cannot_control_the_terminal() {
        let document = Document::parse("**a\x1b[2Jb** \u{9b}2J".as_bytes()).unwrap();
        assert_eq!(render(&document, true).matches('\x1b').count(), 2);
        assert!(!render(&document, false).contains(|c: char| c.is_control() && c != '\n'));
    }
}
