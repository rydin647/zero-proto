// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 rydin647

use proptest::prelude::*;

use super::*;
use crate::crypto::IdentityKey;
use crate::zerotext::{Block, Document};

const SPEC: &str = include_str!("../../SPEC.md");
const A: &str = "DgmxzQX61DxkAMkAubrgHVJb637fYYTdh7ouVqZGnJrp";
const TEXT: &str = "zero://blake3:DTHGJDnzv9VZgMkQ4xAwP79ZcKSnQRdJraPgF94uTCKx";

fn uri(text: &str) -> Uri {
    Uri::parse(text).unwrap_or_else(|error| panic!("{text:?}: {error}"))
}

fn path_of(text: &str) -> Path {
    match uri(text).target() {
        Target::Mutable { path, .. } => path.clone(),
        Target::Immutable { .. } => panic!("immutable"),
    }
}

#[test]
fn spec_vector() {
    let section = SPEC.split("### 9.14.").nth(1).unwrap();
    let section = section.split("### 9.15.").next().unwrap();
    let from_spec = |line: &str| {
        assert!(section.contains(line), "{line} is not in SPEC.md");
        line.replace("<A>", A)
    };

    let identities = [
        (0xA1, format!("zero://{A}")),
        (
            0xB1,
            "zero://5nfm4XZA9V88fZmQ218AzM4kanToFX5Z7QGrXvTZqX33".to_owned(),
        ),
    ];
    for (seed, text) in identities {
        let identity = IdentityKey::from_seed(&[seed; 32]).public();
        let path = Path::root();
        let expected = Uri::new(Target::Mutable { identity, path });
        assert_eq!(uri(&from_spec(&text)), expected);
        assert_eq!(expected.to_string(), text);
    }

    let merkle_root = crate::crypto::merkle_leaf(b"# Hello\n");
    assert_eq!(
        uri(&from_spec(TEXT)),
        Uri::new(Target::Immutable { merkle_root })
    );

    let short = uri(&from_spec("zero://<A>/блог/привет#раздел"));
    let canonical = from_spec("zero://<A>/%D0%B1%D0%BB%D0%BE%D0%B3/%D0%BF%D1%80%D0%B8%D0%B2%D0%B5%D1%82#%D1%80%D0%B0%D0%B7%D0%B4%D0%B5%D0%BB");
    assert_eq!(short, uri(&canonical));
    assert_eq!(short.to_string(), canonical);
    assert_eq!(short.fragment(), Some("раздел"));
    let path = path_of(&canonical);
    assert_eq!(path.as_str(), "блог/привет");
    let hash: String = path.hash().iter().map(|b| format!("{b:02x}")).collect();
    from_spec(&hash);
}

#[test]
fn root_has_one_spelling() {
    let plain = format!("zero://{A}");
    assert_eq!(uri(&plain), uri(&format!("{plain}/")));
    assert!(path_of(&plain).is_root());
    assert_eq!(path_of(&plain).hash(), path_hash("/"));
    assert_eq!(Path::parse("").unwrap(), Path::parse("/").unwrap());
    assert_eq!(
        uri(&format!("{plain}/#a")).to_string(),
        format!("{plain}#a")
    );
    assert_eq!(
        Uri::parse(&format!("{plain}//")),
        Err(UriError::Path("empty segment"))
    );
    assert_eq!(uri(&format!("{TEXT}/#a")).to_string(), format!("{TEXT}#a"));
}

#[test]
fn normalizes_to_nfc() {
    let composed = path_of(&format!("zero://{A}/caf\u{e9}"));
    for same in ["cafe\u{301}", "cafe%CC%81", "caf%C3%A9"] {
        let path = path_of(&format!("zero://{A}/{same}"));
        assert_eq!(path, composed);
        assert_eq!(path.to_string(), "caf%C3%A9");
        assert_eq!(path.hash(), composed.hash());
    }
    // Регистр не меняется (правило 2).
    assert_ne!(Path::parse("Blog"), Path::parse("blog"));
}

#[test]
fn invalid_paths() {
    let list = SPEC.split("**Инвалидные path → parse error:**").nth(1);
    let from_spec: Vec<_> = list
        .unwrap()
        .lines()
        .skip(1)
        .skip_while(|line| line.is_empty())
        .map_while(|line| line.strip_prefix("- `")?.split('`').next())
        .collect();
    assert_eq!(from_spec.len(), 6);

    let ours = [
        "a//",
        "//",
        ".",
        "..",
        "a/..",
        "a b",
        "a%20b",
        "a?b",
        "a:b",
        "a%2Fb",
        "%2E%2E",
        "a%",
        "a%D",
        "a%D0",
        "a%d0%b1",
        "a%D0/%B1",
        "a%+1",
        "a\0",
        "a\u{85}",
        "a\u{a0}b",
        "a\u{2028}b",
        "a\u{202e}b",
        "a%E2%80%AEb",
        // NFC превращает эти символы в ASCII `;` и `` ` ``.
        "a\u{37e}b",
        "a\u{1fef}b",
    ];
    for path in from_spec.into_iter().chain(ours) {
        assert!(Path::parse(path).is_err(), "{path:?}");
        assert!(
            Uri::parse(&format!("zero://{A}/{path}")).is_err(),
            "{path:?}"
        );
    }
    for path in [
        "...",
        ".a",
        "a.",
        "a/...",
        "~a_-.Z9",
        "日本",
        "a%F0%9F%98%80",
    ] {
        assert!(Path::parse(path).is_ok(), "{path:?}");
    }
}

#[test]
fn length_limits() {
    assert!(Path::parse(&"a".repeat(1024)).is_ok());
    assert!(Path::parse(&"a".repeat(1025)).is_err());
    // Считаются байты после декодирования.
    assert!(Path::parse(&"%D0%B1".repeat(512)).is_ok());
    assert!(Path::parse(&"б".repeat(513)).is_err());
    let anchored = |n| format!("{TEXT}#{}", "a".repeat(n));
    assert!(Uri::parse(&anchored(1024)).is_ok());
    assert!(Uri::parse(&anchored(1025)).is_err());
}

#[test]
fn invalid_addresses() {
    let weak = bs58::encode([0; 32]).into_string();
    let point = (0..=255u8)
        .map(|b| [b; 32])
        .find(|k| ed25519_dalek::VerifyingKey::from_bytes(k).is_err());
    let not_a_point = bs58::encode(point.unwrap()).into_string();
    for (text, error) in [
        (A.to_owned(), UriError::Scheme),
        (format!("ZERO://{A}"), UriError::Scheme),
        (format!("https://{A}"), UriError::Scheme),
        ("zero://".into(), UriError::Key),
        (format!("zero://{}", &A[2..]), UriError::Key),
        (format!("zero://{A}1"), UriError::Key),
        (format!("zero://{}", "z".repeat(44)), UriError::Key),
        (format!("zero://{}0", &A[1..]), UriError::Key),
        (format!("zero://{A}:80"), UriError::Key),
        (format!("zero://u@{A}"), UriError::Key),
        (format!("zero://{A}?q"), UriError::Key),
        (TEXT.replace("blake3", "BLAKE3"), UriError::Key),
        (format!("zero://{weak}"), UriError::Identity),
        (format!("zero://{not_a_point}"), UriError::Identity),
        (format!("{TEXT}/a"), UriError::ImmutablePath),
        (format!("{TEXT}//"), UriError::ImmutablePath),
        (format!("{TEXT}#"), UriError::Fragment("empty")),
        (
            format!("{TEXT}#a#b"),
            UriError::Fragment("forbidden character"),
        ),
        (
            format!("{TEXT}#a/b"),
            UriError::Fragment("forbidden character"),
        ),
    ] {
        assert_eq!(Uri::parse(&text), Err(error), "{text}");
        assert_eq!(text.parse::<Uri>(), Err(error));
    }
    // Нули в начале ключа Base58 передаёт единицами.
    assert!(Uri::parse(&format!("zero://blake3:{weak}")).is_ok());
}

/// Квадратичный Base58 не должен увидеть длинный ввод.
#[test]
fn long_input_is_linear() {
    let start = std::time::Instant::now();
    for digit in ["z", "1", "1z"] {
        assert!(Uri::parse(&format!("zero://{}", digit.repeat(2_000_000))).is_err());
    }
    assert!(Uri::parse(&format!("zero://{A}/{}", "%D0%B1".repeat(500_000))).is_err());
    assert!(start.elapsed().as_secs() < 5);
}

#[test]
fn fragment_finds_the_heading() {
    let page = Document::parse("# A\n## Привет, мир".as_bytes()).unwrap();
    let address = uri(&format!("{TEXT}#%D0%BF%D1%80%D0%B8%D0%B2%D0%B5%D1%82-мир"));
    let index = page.find_anchor(address.fragment().unwrap());
    assert!(matches!(page.blocks[index.unwrap()], Block::Heading { .. }));
}

proptest! {
    #[test]
    fn never_panics(text in "\\PC*") {
        let _ = Uri::parse(&text);
        let _ = Uri::parse(&format!("zero://{A}/{text}"));
    }

    /// Каноническая запись разбирается в то же значение и остаётся собой.
    #[test]
    fn canonical_form_is_stable(path in "[a-zа-яё\u{301}.~%0-9A-F/;é]{0,12}", anchor in "[a-zй\u{306}%]{0,6}") {
        let text = if anchor.is_empty() {
            format!("zero://{A}/{path}")
        } else {
            format!("zero://{A}/{path}#{anchor}")
        };
        if let Ok(parsed) = Uri::parse(&text) {
            let canonical = parsed.to_string();
            prop_assert!(canonical.is_ascii());
            let again = Uri::parse(&canonical).unwrap();
            prop_assert_eq!(&again, &parsed);
            prop_assert_eq!(again.to_string(), canonical);
        }
    }
}
