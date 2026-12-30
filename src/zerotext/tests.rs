// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 rydin647

//! Примеры разбора стоят в SPEC.md §9.13 и читаются оттуда.

use std::time::{Duration, Instant};

use proptest::prelude::*;

use super::*;

const SPEC: &str = include_str!("../../SPEC.md");

fn doc(text: &str) -> Document {
    Document::parse(text.as_bytes()).unwrap()
}

/// Блоки документа, который не должен был обрезаться.
fn blocks(text: &str) -> Vec<Block> {
    let doc = doc(text);
    assert!(!doc.truncated, "{text:?}");
    doc.blocks
}

/// Запись из §9.13: `{b:…}`, `{i:…}`, `{c:…}`, `{l:текст|url}`.
fn notation(text: &RichText) -> String {
    text.runs()
        .map(|run| {
            let mut tag = String::new();
            for (style, letter) in [(Style::BOLD, 'b'), (Style::ITALIC, 'i'), (Style::CODE, 'c')] {
                if run.style.contains(style) {
                    tag.push(letter);
                }
            }
            match run.link {
                Some(url) => format!("{{{tag}l:{}|{}}}", run.text, url.as_str()),
                None if tag.is_empty() => run.text.to_owned(),
                None => format!("{{{tag}:{}}}", run.text),
            }
        })
        .collect()
}

/// Блоки в одну строку каждый: вид, затем текст в записи §9.13.
fn outline(text: &str) -> Vec<String> {
    let show = |block: &Block| match block {
        Block::Heading { level, text, .. } => format!("h{level} {}", notation(text)),
        Block::Quote(text) => format!("quote {}", notation(text)),
        Block::ListItem { number: None, text } => format!("* {}", notation(text)),
        Block::ListItem {
            number: Some(n),
            text,
        } => format!("{n}. {}", notation(text)),
        Block::Rule => "hr".into(),
        Block::Link { url, text } => format!("link {} {}", url.as_str(), notation(text)),
        Block::Media { url, caption } => format!("media {} {}", url.as_str(), notation(caption)),
        Block::Code { lang, content } => format!("code [{lang}] {content}"),
        Block::Paragraph(text) => format!("p {}", notation(text)),
    };
    blocks(text).iter().map(show).collect()
}

fn anchors(text: &str) -> Vec<Option<String>> {
    let anchor = |block| match block {
        Block::Heading { anchor, .. } => anchor,
        other => panic!("not a heading: {other:?}"),
    };
    doc(text).blocks.into_iter().map(anchor).collect()
}

/// Пары «слева → справа» из блока кода §9.13 с этим номером.
fn spec_table(number: usize) -> Vec<(&'static str, &'static str)> {
    let section = SPEC.split("### 9.13.").nth(1).unwrap();
    let table = section.split("```text\n").nth(number).unwrap();
    let table = table.split("\n```").next().unwrap();
    let row = |line: &'static str| line.split_once("→  ").unwrap();
    table
        .lines()
        .map(row)
        .map(|(l, r)| (l.trim_end(), r))
        .collect()
}

fn paragraph(line: &str) -> String {
    match &blocks(line)[..] {
        [Block::Paragraph(text)] => notation(text),
        other => panic!("{line:?}: {other:?}"),
    }
}

// ----------------------------------------------------------- векторы

#[test]
fn inline_vectors() {
    let table = spec_table(1);
    assert_eq!(table.len(), 21);
    for (source, expected) in table {
        assert_eq!(paragraph(source), expected, "{source}");
    }
}

#[test]
fn anchor_vectors() {
    let table = spec_table(2);
    let source: Vec<&str> = table.iter().map(|(source, _)| *source).collect();
    let expected: Vec<Option<String>> = table
        .iter()
        .map(|(_, slug)| Some(slug.to_string()).filter(|s| s != "нет якоря"))
        .collect();
    assert_eq!(expected.len(), 5);
    assert_eq!(anchors(&source.join("\n")), expected);
}

// ------------------------------------------------------------- блоки

#[test]
fn every_block_kind() {
    let source = "\
# One *two*
## Two
### Three
text
**more** text

> a

> b
>
> c
* x
* y
---
=> zero://k/p  Go *now*
!> https://e.org/a.png
!> https://e.org/b.png [c](zero://k)
```rust
# not a heading

  **x**
```
end";
    assert_eq!(
        outline(source),
        [
            "h1 One {i:two}",
            "h2 Two",
            "h3 Three",
            "p text\n{b:more} text",
            "quote a",
            "quote b\n\nc",
            "* x",
            "* y",
            "hr",
            "link zero://k/p Go {i:now}",
            "media https://e.org/a.png ",
            "media https://e.org/b.png {l:c|zero://k}",
            "code [rust] # not a heading\n\n  **x**",
            "p end",
        ]
    );
}

#[test]
fn broken_lines_stay_visible() {
    for line in [
        "#",
        "#tag",
        "#### four",
        " # indented",
        ">quote",
        "*",
        "1.",
        "1.x",
        "1000. x",
        "+1. x",
        "x. y",
        "----",
        "--",
        "- dash",
        "=>",
        "=> zero://k/p",
        "=> /p text",
        "!>",
        "=> http://e.org text",
        "=> javascript:alert(1) text",
        "!> data:image/png,x",
        "!> http://e.org/a.png",
        "```",
        "```rust",
    ] {
        assert_eq!(paragraph(line), line);
    }
    // Плохая строка — часть обычного текста и не мешает соседним.
    assert_eq!(
        outline("before\n=> http://e.org x\n# H"),
        ["p before\n=> http://e.org x", "h1 H"]
    );
}

#[test]
fn trailing_spaces_and_line_endings() {
    let expected = ["h1 A", "hr", "p b\nc", "quote \nd", "code [] x  "];
    let source = "# A \n--- \nb  \nc\n   \n> \n> d\n``` \nx  \n``` ";
    assert_eq!(outline(source), expected);
    assert_eq!(outline(&source.replace('\n', "\r\n")), expected);
    assert_eq!(outline(&format!("\u{FEFF}{source}\n\n\n")), expected);
    assert_eq!(outline(""), [""; 0]);
    assert_eq!(outline(" \n\n\t\n"), [""; 0]);
}

#[test]
fn numbering() {
    assert_eq!(outline("1. a\n1. b\n\n1. c"), ["1. a", "2. b", "3. c"]);
    assert_eq!(
        outline("7. a\n9. b\n* x\n1. c"),
        ["7. a", "8. b", "* x", "1. c"]
    );
    assert_eq!(outline("999. a\n1. b"), ["999. a", "1000. b"]);
    assert_eq!(outline("0. a"), ["0. a"]);
}

#[test]
fn code_blocks() {
    assert_eq!(outline("```\n```"), ["code [] "]);
    assert_eq!(outline("``` rust\n\n\n```"), ["code [rust] \n"]);
    // Закрывает только строка из одной ограды.
    assert_eq!(outline("```\na\n```b\n```"), ["code [] a\n```b"]);
    // Апостроф в языке: это не ограда, поэтому ниже она открывается впервые.
    assert_eq!(outline("```a`\n```\nb\n```"), ["p ``{c:a}", "code [] b"]);
    // После незакрытой ограды разметка продолжает работать.
    assert_eq!(
        outline("```\na\n```\n```rust\n# H"),
        ["code [] a", "p ```rust", "h1 H"]
    );
    assert_eq!(outline("a\n```\nb\n```\nc"), ["p a", "code [] b", "p c"]);
}

#[test]
fn links_within_the_page() {
    let source = "[вниз](#конец)\n=> #конец Вниз\n!> #конец\n# Конец";
    assert_eq!(
        outline(source),
        [
            "p {l:вниз|#конец}",
            "link #конец Вниз",
            "p !> #конец",
            "h1 Конец"
        ]
    );
    let document = doc(source);
    let Block::Link { url, .. } = &document.blocks[1] else {
        panic!("not a link");
    };
    assert_eq!(document.find_anchor(&url.as_str()[1..]), Some(3));
}

#[test]
fn link_block_text_has_no_links() {
    assert_eq!(
        outline("=> zero://k [a](https://e.org) **b**"),
        ["link zero://k [a](https://e.org) {b:b}"]
    );
}

// ------------------------------------------------------------ inline

#[test]
fn markers() {
    for (source, expected) in [
        ("*a", "*a"),
        ("a****b", "a****b"),
        ("(__)", "(__)"),
        ("a_b_ c", "a_b_ c"),
        ("*a [b](zero://k) c*", "{i:a }{il:b|zero://k}{i: c}"),
        ("a*", "a*"),
        ("**a*", "**a*"),
        ("*a**", "*a**"),
        ("****a**", "**{b:a}"),
        ("*a*b*c*", "{i:a}b{i:c}"),
        ("*a***b**", "{i:a}{b:b}"),
        ("*a *b*", "*a {i:b}"),
        ("*a _b* c_", "{i:a _b} c_"),
        ("_a_b", "_a_b"),
        ("(_a_)", "({i:a})"),
        ("_ж_ж", "_ж_ж"),
        ("**a** **b**", "{b:a} {b:b}"),
        ("**_x_ `y`**", "{bi:x}{b: }{bc:y}"),
        ("*a\\* b*", "{i:a* b}"),
        ("*a `*` b*", "{i:a }{ic:*}{i: b}"),
        ("``", "``"),
        ("`a", "`a"),
        ("``a`", "`{c:a}"),
        ("a\\", "a\\"),
        ("\\ж\\\\", "ж\\"),
    ] {
        assert_eq!(paragraph(source), expected, "{source}");
    }
}

#[test]
fn links() {
    for (source, expected) in [
        ("[a](zero://k)[b](zero://k)", "{l:a|zero://k}{l:b|zero://k}"),
        ("[`]`](zero://k)", "{cl:]|zero://k}"),
        ("[a\\]](zero://k)", "{l:a]|zero://k}"),
        ("\\[a](zero://k)", "[a](zero://k)"),
        ("[a] (zero://k)", "[a] (zero://k)"),
        ("[a](zero://k", "[a](zero://k"),
        ("[a](zero://k b)", "[a](zero://k b)"),
        ("[a](https://e.org/(b))", "[a](https://e.org/(b))"),
        ("[](zero://k)", "[](zero://k)"),
        ("[ ](zero://k)", "[ ](zero://k)"),
        ("[a]()", "[a]()"),
        ("[a] b](zero://k)", "[a] b](zero://k)"),
        ("[a]", "[a]"),
        ("]a[", "]a["),
        ("**_[a](zero://k)_**", "{bi:[a](zero://k)}"),
        // Пара снаружи не замечает звёздочку внутри ссылки.
        ("*[a*](zero://k)*", "{il:a*|zero://k}"),
    ] {
        assert_eq!(paragraph(source), expected, "{source}");
    }
}

#[test]
fn links_on_several_lines() {
    assert_eq!(
        outline("[a](zero://a)\n*b* [b](zero://b)\n[c](zero://c)"),
        ["p {l:a|zero://a}\n{i:b} {l:b|zero://b}\n{l:c|zero://c}"]
    );
}

#[test]
fn urls() {
    let long = format!("https://e.org/{}", "x".repeat(MAX_URL_SIZE - 14));
    assert_eq!(long.len(), MAX_URL_SIZE);
    for good in [
        "zero://k",
        "zero://blake3:9fZq/x#y",
        "https://e.org",
        "https://[::1]:8443/",
        "https://e.org/@user",
        "https://e.org?a@b",
        "https://e.org#a@b",
        "https://пример.рф/путь",
        "#a",
        "#привет-мир",
        "#%D0%B0",
        &long,
    ] {
        let url = Url::parse(good).expect(good);
        assert_eq!(url.as_str(), good);
        let kind = match good.split(':').next() {
            Some("zero") => UrlKind::Zero,
            Some("https") => UrlKind::Https,
            _ => UrlKind::Anchor,
        };
        assert_eq!(url.kind(), kind);
    }
    for bad in [
        "",
        "zero://",
        "https://",
        "https:///x",
        "https://?x",
        "https://#x",
        "https://:80",
        "http://e.org",
        "HTTPS://e.org",
        "Zero://k",
        "javascript:alert(1)",
        "data:text/html,x",
        "file:///etc/passwd",
        "#",
        "##",
        "#a#b",
        "#a b",
        "#a\\b",
        "#a\u{2066}b",
        "#\n",
        &format!("#{}", "x".repeat(MAX_URL_SIZE)),
        "//e.org",
        "/p",
        "https://u@e.org",
        "https://u:p@e.org/",
        "https://e.org\\@x.org",
        "https://e.org/a\\b",
        "https://e.org/a b",
        "https://e.org/a\tb",
        "https://e.org/\u{202E}x",
        "https://e.org/\0",
        &format!("{long}x"),
    ] {
        assert_eq!(Url::parse(bad), None, "{bad:?}");
    }
}

// ----------------------------------------------------------- очистка

#[test]
fn hidden_characters_are_removed_before_parsing() {
    let stripped = [
        '\u{202A}', '\u{202B}', '\u{202C}', '\u{202D}', '\u{202E}', '\u{2066}', '\u{2067}',
        '\u{2068}', '\u{2069}', '\0', '\r', '\u{1B}', '\u{7F}', '\u{85}', '\u{9B}',
    ];
    for c in stripped {
        // В тексте, в маркере, в схеме адреса и в коде.
        assert_eq!(outline(&format!("#{c} a{c}b")), ["h1 ab"], "{c:?}");
        let link = format!("[a](https://e.org/{c}x)");
        assert_eq!(paragraph(&link), "{l:a|https://e.org/x}");
        assert_eq!(
            paragraph(&format!("[a](ht{c}tp://e.org)")),
            "[a](http://e.org)"
        );
        assert_eq!(outline(&format!("```\n{c}x\n```")), ["code [] x"]);
    }
    // ZWNJ, ZWJ, соседние символы и табуляция остаются. BOM — только в начале.
    for kept in [
        "a\u{200C}b",
        "a\u{200D}b",
        "\u{2029}b",
        "\u{202F}b",
        "a\u{2065}b",
        "\u{206A}b",
        "a\tb",
        "a\u{FEFF}b",
    ] {
        assert_eq!(paragraph(kept), kept);
    }
}

#[test]
fn rejected_documents() {
    for bad in [&b"ok \xFF"[..], b"\xC0\x80", b"\xED\xA0\x80", b"\xE2\x82"] {
        assert_eq!(Document::parse(bad), Err(ZeroTextError::InvalidUtf8));
    }
    let mut largest = vec![b'\n'; MAX_DOCUMENT_SIZE];
    assert_eq!(Document::parse(&largest).map(|d| d.truncated), Ok(false));
    largest.push(0xFF);
    // Размер важнее кодировки: большой документ не просматривается вовсе.
    assert_eq!(Document::parse(&largest), Err(ZeroTextError::TooLarge));
}

// ------------------------------------------------------------ лимиты

#[test]
fn limits_match_the_specification() {
    for (row, limit) in [
        (
            "Max line length | 10 000 символов",
            MAX_LINE_CHARS == 10_000,
        ),
        ("Max block elements | 1 000", MAX_BLOCKS == 1_000),
        (
            "Max inline elements per line | 100",
            MAX_INLINE_PER_LINE == 100,
        ),
        (
            "Max heading length | 200 символов",
            MAX_HEADING_CHARS == 200,
        ),
        ("Max link URL | 2048 байт", MAX_URL_SIZE == 2_048),
        ("Max code block size | 100 KiB", MAX_CODE_SIZE == 102_400),
        ("Max inline nesting | 2 уровня", MAX_INLINE_NESTING == 2),
        (
            "`MAX_ZEROTEXT_INLINE` | 1 048 576",
            MAX_DOCUMENT_SIZE == 1_048_576,
        ),
    ] {
        assert!(limit && SPEC.contains(&format!("| {row}")), "{row}");
    }
}

#[test]
fn block_limit() {
    let at_limit = "---\n".repeat(MAX_BLOCKS - 1) + "p\nq\n\n\n";
    assert_eq!(blocks(&at_limit).len(), MAX_BLOCKS);
    let over = doc(&(at_limit + "last\n# x"));
    assert!(over.truncated);
    assert_eq!(over.blocks.len(), MAX_BLOCKS);
    assert!(matches!(&over.blocks[999], Block::Paragraph(t) if t.as_str() == "p\nq"));

    // Строка после отброшенного блока не приклеивается к последнему принятому.
    let over = doc(&("---\n".repeat(MAX_BLOCKS - 1) + "p\n# x\ntail"));
    assert!(matches!(&over.blocks[999], Block::Paragraph(t) if t.as_str() == "p"));
}

#[test]
fn line_limit() {
    let line = "ж".repeat(MAX_LINE_CHARS);
    assert_eq!(paragraph(&line), line);
    let long = doc(&format!("{line}ж\n\n# next"));
    assert!(long.truncated);
    assert_eq!(long.blocks.len(), 2);
    assert!(matches!(&long.blocks[0], Block::Paragraph(t) if t.as_str() == line));

    let code = doc(&format!("```\n{line}\n```"));
    assert!(!code.truncated);
    let code = doc(&format!("```\n{line}ж\nb\n```"));
    assert!(code.truncated);
    assert!(
        matches!(&code.blocks[0], Block::Code { content, .. } if *content == format!("{line}\nb"))
    );
}

#[test]
fn inline_limit() {
    // 100 фрагментов: курсив и пробел по очереди.
    let line = "*a* ".repeat(50);
    let at_limit = doc(&format!("{line}\n{line}"));
    // Пробел в конце строки отброшен, поэтому их 99.
    assert!(!at_limit.truncated);
    assert!(!doc(&format!("{line}b\\c")).truncated);
    let over = doc(&format!("{line}*c* d\nnext"));
    assert!(over.truncated);
    let Block::Paragraph(text) = &over.blocks[0] else {
        panic!("{over:?}");
    };
    assert_eq!(text.as_str(), "a ".repeat(50) + "\nnext");
    // Соседние фрагменты одного вида считаются за один.
    assert!(!doc(&"\\a".repeat(500)).truncated);
    for block in ["=> zero://k ", "!> zero://k ", "> ", "* ", "1. "] {
        assert!(doc(&format!("{block}{line}*c*")).truncated, "{block}");
    }
}

#[test]
fn heading_limit() {
    let word = "ж".repeat(MAX_HEADING_CHARS - 1);
    let source = format!("# **{word}** [abc](zero://k) tail");
    let cut = doc(&source);
    assert!(cut.truncated);
    let Block::Heading { text, anchor, .. } = &cut.blocks[0] else {
        panic!("{cut:?}");
    };
    // Пробел — двухсотый символ.
    assert_eq!(notation(text), format!("{{b:{word}}} "));
    assert_eq!(anchor.as_ref(), Some(&word));

    // Разметка в длину не входит.
    let exact = format!("# **{word}**[a](zero://k)");
    assert_eq!(
        outline(&exact),
        [format!("h1 {{b:{word}}}{{l:a|zero://k}}")]
    );
    let inside = doc(&format!("# {}*bcd*", &word[2..]));
    let Block::Heading { text, .. } = &inside.blocks[0] else {
        panic!("{inside:?}");
    };
    assert_eq!(notation(text), format!("{}{{i:bc}}", &word[2..]));
}

#[test]
fn code_limit() {
    // Строка из 1023 байт и перевод строки.
    let kib = "x".repeat(1023) + "\n";
    let body = kib.repeat(100);
    let exact = format!("```\n{body}\n```\nend");
    assert!(matches!(&blocks(&exact)[0], Block::Code { content, .. } if *content == body));

    let over = doc(&format!("```\n{body}y\nz\n```\nend"));
    assert!(over.truncated);
    assert_eq!(over.blocks.len(), 2);
    assert!(matches!(&over.blocks[0], Block::Code { content, .. } if *content == body));

    // Граница приходится на середину буквы.
    let over = doc(&format!("```\n{}zжa\n```", &body[1..]));
    let Block::Code { content, .. } = &over.blocks[0] else {
        panic!("not code");
    };
    assert_eq!(content.len(), MAX_CODE_SIZE);
    let over = doc(&format!("```\n{}жa\nb\n```", &body[1..]));
    let Block::Code { content, .. } = &over.blocks[0] else {
        panic!("not code");
    };
    // Освободившийся байт следующей строке не достаётся.
    assert_eq!(*content, body[1..]);

    // Незакрытый блок не считается обрезанным.
    let open = doc(&format!("```\n{body}\nx"));
    assert!(!open.truncated);
}

// ------------------------------------------------------------- якоря

#[test]
fn repeated_anchors() {
    let some = |s: &str| Some(s.to_owned());
    assert_eq!(
        anchors("# a\n# a-1\n# A\n# a\n# a-1"),
        ["a", "a-1", "a-2", "a-3", "a-1-1"].map(some)
    );
    assert_eq!(anchors("# - a -"), [some("a")]);
    assert_eq!(anchors("# 🙂\n# —"), [None, None]);
}

#[test]
fn anchor_lookup() {
    let d = doc("text\n\n# Привет, мир\n## Кофе\u{301}й\n# a b\n# !");
    assert_eq!(d.find_anchor("привет-мир"), Some(1));
    assert_eq!(
        d.find_anchor("%D0%BF%d1%80%D0%B8%D0%B2%D0%B5%D1%82-%D0%BC%D0%B8%D1%80"),
        Some(1)
    );
    assert_eq!(d.find_anchor("a-b"), Some(3));
    for missing in ["", "A-B", "a%2", "a%", "%FF", "a%zz", "нет"] {
        assert_eq!(d.find_anchor(missing), None, "{missing}");
    }
    // Буква «й» из двух символов и из одного — один и тот же якорь.
    let d = doc("# Чаи\u{306}");
    assert_eq!(d.find_anchor("чай"), Some(0));
    assert_eq!(d.find_anchor("чаи\u{306}"), Some(0));
}

// -------------------------------------------------- враждебный ввод

/// При квадратичном разборе хотя бы один из этих документов занял бы минуты.
#[test]
fn hostile_documents_take_linear_time() {
    let line = |unit: &str| unit.repeat(MAX_LINE_CHARS / unit.chars().count()) + "\n";
    let mut documents: Vec<String> = [
        "*",
        "**a",
        "*a ",
        "a* ",
        "_a ",
        "*a_",
        "`a``",
        "``",
        "[",
        "]",
        "[a](",
        "[a](https://",
        "[a](https://e",
        "[a](zero://k)",
        "\\",
        "\\*",
        "***a",
        "*a**b",
        "[*a](zero://k)*",
        "# ",
    ]
    .iter()
    .map(|unit| line(unit))
    .collect();
    let short = [
        "```\n",
        "```x\n",
        "*a*\n",
        "> a\n",
        ">\n",
        "a\n",
        "# a\n",
        "1. a\n",
        "\n",
        "a\n\n",
        "[a](zero://k)\n",
    ];
    documents.extend(short.map(str::to_owned));
    for unit in documents {
        let text = unit.repeat(MAX_DOCUMENT_SIZE / unit.len());
        let start = Instant::now();
        let parsed = doc(&text);
        let spent = start.elapsed();
        let name: String = unit.chars().take(16).collect();
        assert!(spent < Duration::from_secs(5), "{name:?}: {spent:?}");
        assert!(parsed.blocks.len() <= MAX_BLOCKS);
        println!("{name:?}: {spent:?}");
    }
}

/// Строки из кусочков разметки: так случайный ввод попадает во все ветки.
fn markup() -> impl Strategy<Value = String> {
    let piece = prop::sample::select(vec![
        "*",
        "**",
        "_",
        "`",
        "\\",
        "[",
        "]",
        "](zero://k)",
        "](https://e.org/a)",
        "](http://x)",
        "(",
        ")",
        " ",
        "a",
        "ж",
        "\n",
        "\n\n",
        "\n# ",
        "\n> ",
        "\n* ",
        "\n1. ",
        "\n```\n",
        "\n=> zero://k ",
        "\n!> zero://k",
        "\u{202E}",
        "\u{1B}",
        "🙂",
    ]);
    prop::collection::vec(piece, 0..60).prop_map(|pieces| pieces.concat())
}

fn texts(document: &Document) -> Vec<&RichText> {
    fn text(block: &Block) -> Option<&RichText> {
        match block {
            Block::Heading { text, .. }
            | Block::ListItem { text, .. }
            | Block::Link { text, .. } => Some(text),
            Block::Quote(text) | Block::Paragraph(text) | Block::Media { caption: text, .. } => {
                Some(text)
            }
            Block::Rule | Block::Code { .. } => None,
        }
    }

    document.blocks.iter().filter_map(text).collect()
}

proptest! {
    #[test]
    fn any_bytes_do_not_panic(bytes in prop::collection::vec(any::<u8>(), 0..400)) {
        let _ = Document::parse(&bytes);
    }

    #[test]
    fn output_is_consistent(source in markup()) {
        let parsed = doc(&source);
        prop_assert!(!parsed.truncated);
        for text in texts(&parsed) {
            prop_assert!(!text.as_str().contains(crate::text::is_unsafe));
            let joined: String = text.runs().map(|run| run.text).collect();
            prop_assert_eq!(&joined, text.as_str());
            for run in text.runs() {
                prop_assert!(!run.text.is_empty());
                if let Some(url) = run.link {
                    prop_assert_eq!(Url::parse(url.as_str()), Some(url.clone()));
                }
                let levels = run.style.bits().count_ones() as usize + usize::from(run.link.is_some());
                prop_assert!(levels <= MAX_INLINE_NESTING);
            }
        }
    }

    /// Разбор ничего не прячет: каждая буква документа видна или стоит в адресе.
    #[test]
    fn nothing_is_hidden(source in markup()) {
        let parsed = doc(&source);
        let letters = |text: &str| text.chars().filter(|c| matches!(c, 'ж' | '🙂')).count();
        let other = parsed.blocks.iter().map(|block| match block {
            Block::Code { content, lang } => letters(content) + letters(lang),
            Block::Link { url, .. } | Block::Media { url, .. } => letters(url.as_str()),
            _ => 0,
        });
        let shown: usize = texts(&parsed).iter().map(|t| letters(t.as_str())).sum();
        prop_assert_eq!(shown + other.sum::<usize>(), letters(&source));
    }

    /// Экранированный текст показывается как есть.
    #[test]
    fn escaped_text_is_literal(text in "[-a-z*_`\\[\\]()\\\\#> ]{0,40}") {
        let escaped: String = text.chars().flat_map(|c| ['\\', c]).collect();
        let source = format!("x{escaped}x");
        prop_assert_eq!(paragraph(&source), format!("x{text}x"));
    }
}
