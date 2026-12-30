// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 rydin647

//! Адреса `zero://` (SPEC.md v1.0.14, §3.1–3.2): разбор, нормализация path и
//! каноническая запись.
//!
//! Разобранный [`Uri`] всегда нормализован: два адреса одного ресурса равны и
//! печатаются одинаково.

use std::fmt;
use std::str::FromStr;

use thiserror::Error;
use unicode_normalization::UnicodeNormalization;

use crate::crypto::{path_hash, Hash, IdentityPublicKey};
use crate::text::is_unsafe;

const SCHEME: &str = "zero://";
const IMMUTABLE_PREFIX: &str = "blake3:";
pub const MAX_PATH_LENGTH: usize = 1024;
pub const MAX_FRAGMENT_LENGTH: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum UriError {
    #[error("address must start with zero://")]
    Scheme,
    #[error("identity or merkle_root is not 32 bytes in Base58")]
    Key,
    #[error("identity is not a valid Ed25519 public key")]
    Identity,
    #[error("an immutable address has no path")]
    ImmutablePath,
    #[error("invalid path: {0}")]
    Path(&'static str),
    #[error("invalid fragment: {0}")]
    Fragment(&'static str),
}

/// На что указывает адрес.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    /// `zero://<identity>/<path>`: версию выбирает владелец.
    Mutable {
        identity: IdentityPublicKey,
        path: Path,
    },
    /// `zero://blake3:<merkle_root>`: содержимое не меняется никогда.
    Immutable { merkle_root: Hash },
}

/// Разобранный адрес `zero://`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Uri {
    target: Target,
    fragment: Option<String>,
}

impl Uri {
    pub fn new(target: Target) -> Self {
        Self {
            target,
            fragment: None,
        }
    }

    pub fn parse(uri: &str) -> Result<Self, UriError> {
        let rest = uri.strip_prefix(SCHEME).ok_or(UriError::Scheme)?;
        let (rest, fragment) = match rest.split_once('#') {
            Some((rest, fragment)) => (rest, Some(parse_fragment(fragment)?)),
            None => (rest, None),
        };
        let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));

        let target = if let Some(root) = authority.strip_prefix(IMMUTABLE_PREFIX) {
            if !path.is_empty() {
                return Err(UriError::ImmutablePath);
            }
            Target::Immutable {
                merkle_root: decode_key(root)?,
            }
        } else {
            // `Path::parse` принял бы "/" за корень, но здесь это `zero://<id>//`.
            if path.starts_with('/') {
                return Err(UriError::Path("empty segment"));
            }
            Target::Mutable {
                identity: IdentityPublicKey::from_bytes(&decode_key(authority)?)
                    .map_err(|_| UriError::Identity)?,
                path: Path::parse(path)?,
            }
        };
        Ok(Self { target, fragment })
    }

    pub fn target(&self) -> &Target {
        &self.target
    }

    /// Якорь без `#`, уже декодированный. Передайте его в
    /// [`Document::find_anchor`](crate::zerotext::Document::find_anchor).
    pub fn fragment(&self) -> Option<&str> {
        self.fragment.as_deref()
    }
}

impl FromStr for Uri {
    type Err = UriError;

    fn from_str(uri: &str) -> Result<Self, UriError> {
        Self::parse(uri)
    }
}

/// Каноническая запись: не-ASCII в percent-encoding, корень без `/` в конце.
impl fmt::Display for Uri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(SCHEME)?;
        match &self.target {
            Target::Mutable { identity, path } => {
                f.write_str(&bs58::encode(identity.as_bytes()).into_string())?;
                if !path.is_root() {
                    write!(f, "/{path}")?;
                }
            }
            Target::Immutable { merkle_root } => {
                let root = bs58::encode(merkle_root).into_string();
                write!(f, "{IMMUTABLE_PREFIX}{root}")?;
            }
        }
        if let Some(fragment) = &self.fragment {
            f.write_str("#")?;
            encode(fragment, f)?;
        }
        Ok(())
    }
}

/// Путь ресурса, прошедший 9 правил §3.2. Корень хранится как `/`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Path(String);

impl Path {
    /// Принимает и percent-encoded запись, и обычный текст: символ `%` сам по
    /// себе в пути недопустим, поэтому спутать их нельзя.
    pub fn parse(path: &str) -> Result<Self, UriError> {
        if path.is_empty() || path == "/" {
            return Ok(Self::root());
        }
        let path = decode(path).map_err(UriError::Path)?;
        let error = if path.len() > MAX_PATH_LENGTH {
            "longer than 1024 bytes"
        } else if !path.chars().all(|c| c == '/' || is_allowed(c)) {
            "forbidden character"
        } else if path.split('/').any(str::is_empty) {
            // Сюда же попадают ведущий и завершающий `/`.
            "empty segment"
        } else if path.split('/').any(|s| s == "." || s == "..") {
            "segment . or .."
        } else {
            return Ok(Self(path));
        };
        Err(UriError::Path(error))
    }

    pub fn root() -> Self {
        Self("/".to_owned())
    }

    pub fn is_root(&self) -> bool {
        self.0 == "/"
    }

    /// Декодированный путь в NFC, без ведущего `/`.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// `path_hash` для `GET_RESOURCE` и `RESOURCE_MANIFEST`.
    pub fn hash(&self) -> Hash {
        path_hash(&self.0)
    }
}

/// Percent-encoded запись.
impl fmt::Display for Path {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        encode(&self.0, f)
    }
}

fn parse_fragment(fragment: &str) -> Result<String, UriError> {
    let fragment = decode(fragment).map_err(UriError::Fragment)?;
    if fragment.is_empty() {
        Err(UriError::Fragment("empty"))
    } else if fragment.len() > MAX_FRAGMENT_LENGTH {
        Err(UriError::Fragment("longer than 1024 bytes"))
    } else if !fragment.chars().all(is_allowed) {
        Err(UriError::Fragment("forbidden character"))
    } else {
        Ok(fragment)
    }
}

/// Символ из `unreserved` (§3.1) после декодирования.
fn is_allowed(c: char) -> bool {
    if c.is_ascii() {
        c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '~')
    } else {
        !c.is_whitespace() && !is_unsafe(c)
    }
}

fn decode_key(text: &str) -> Result<[u8; 32], UriError> {
    // На 33-м байте декодер останавливается, поэтому длинный ввод не страшен.
    let mut key = [0; 32];
    match bs58::decode(text).onto(&mut key) {
        Ok(32) => Ok(key),
        _ => Err(UriError::Key),
    }
}

/// Снимает percent-encoding по правилу 9 и приводит к NFC.
fn decode(text: &str) -> Result<String, &'static str> {
    let mut out = Vec::with_capacity(text.len());
    let mut bytes = text.bytes();
    while let Some(byte) = bytes.next() {
        out.push(if byte == b'%' {
            let mut digit = || match bytes.next() {
                Some(c @ b'0'..=b'9') => Ok(c - b'0'),
                Some(c @ b'A'..=b'F') => Ok(c - b'A' + 10),
                _ => Err("percent-encoding must be % and two uppercase hex digits"),
            };
            let decoded = digit()? * 16 + digit()?;
            if decoded.is_ascii() {
                return Err("percent-encoded ASCII");
            }
            decoded
        } else {
            byte
        });
    }
    let text = String::from_utf8(out).map_err(|_| "not valid UTF-8")?;
    Ok(text.nfc().collect())
}

fn encode(text: &str, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    text.bytes().try_for_each(|byte| {
        if byte.is_ascii() {
            write!(f, "{}", char::from(byte))
        } else {
            write!(f, "%{byte:02X}")
        }
    })
}

#[cfg(test)]
mod tests;
