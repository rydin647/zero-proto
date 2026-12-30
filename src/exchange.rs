// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 rydin647

//! Запрос и выдача контента: PAYLOAD `GET_RESOURCE`, `CHUNK_REQ`, `CHUNK_DATA`
//! и подписки (SPEC.md v1.0.14, §7.2.4–7.2.5, §7.2.10).
//!
//! Манифесты и `DATA_RESPONSE` разбирает [`crate::resource`].

use crate::crypto::{Hash, MAX_PROOF_SIBLINGS};
use crate::resource::{ResourceError, CHUNK_SIZE};
use crate::wire::{expect_end, take, take_slice, take_u32, take_u8, Malformed};

/// PAYLOAD `GET_RESOURCE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GetResource {
    /// Последняя версия страницы. Ключ здесь ещё не проверен.
    Mutable { identity: [u8; 32], path_hash: Hash },
    /// Файл по хэшу.
    Immutable { merkle_root: Hash },
}

impl GetResource {
    pub fn parse(mut input: &[u8]) -> Result<Self, ResourceError> {
        let input = &mut input;
        let query = match take_u8(input)? {
            0 => Self::Mutable {
                identity: take(input)?,
                path_hash: take(input)?,
            },
            1 => Self::Immutable {
                merkle_root: take(input)?,
            },
            _ => return Err(ResourceError::Malformed("unknown mode")),
        };
        expect_end(input)?;
        Ok(query)
    }

    pub fn serialize(&self) -> Vec<u8> {
        match self {
            Self::Mutable {
                identity,
                path_hash,
            } => [&[0], &identity[..], path_hash].concat(),
            Self::Immutable { merkle_root } => [&[1], &merkle_root[..]].concat(),
        }
    }
}

/// PAYLOAD `CHUNK_REQ`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChunkRequest {
    pub merkle_root: Hash,
    pub index: u32,
    pub wants_proof: bool,
}

impl ChunkRequest {
    pub fn parse(mut input: &[u8]) -> Result<Self, ResourceError> {
        let input = &mut input;
        let request = Self {
            merkle_root: take(input)?,
            index: take_u32(input)?,
            wants_proof: match take_u8(input)? {
                0 => false,
                1 => true,
                _ => return Err(ResourceError::Malformed("wants_proof is not 0 or 1")),
            },
        };
        expect_end(input)?;
        Ok(request)
    }

    pub fn serialize(&self) -> Vec<u8> {
        let index = self.index.to_be_bytes();
        [&self.merkle_root[..], &index, &[self.wants_proof.into()]].concat()
    }
}

/// PAYLOAD `CHUNK_DATA`. Чанк ещё не проверен.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChunkData<'a> {
    pub merkle_root: Hash,
    pub index: u32,
    pub data: &'a [u8],
    /// Соседи от листа к корню, если их просили.
    pub proof: Option<Vec<Hash>>,
}

impl<'a> ChunkData<'a> {
    pub fn parse(mut input: &'a [u8]) -> Result<Self, ResourceError> {
        let input = &mut input;
        let (merkle_root, index) = (take(input)?, take_u32(input)?);
        let len = take_u32(input)?;
        if !(1..=CHUNK_SIZE).contains(&len) {
            return Err(ResourceError::Malformed("chunk length is not 1..=262144"));
        }
        let data = take_slice(input, len as usize)?;
        let proof = if input.is_empty() {
            None
        } else {
            let count = usize::from(take_u8(input)?);
            if count > MAX_PROOF_SIBLINGS {
                return Err(ResourceError::MerkleMismatch);
            }
            let siblings: Result<Vec<Hash>, Malformed> = (0..count).map(|_| take(input)).collect();
            Some(siblings?)
        };
        expect_end(input)?;
        Ok(Self {
            merkle_root,
            index,
            data,
            proof,
        })
    }

    /// Ошибка, если результат не принял бы [`parse`](Self::parse).
    pub fn serialize(&self) -> Result<Vec<u8>, ResourceError> {
        // Лишнее отсеет проверка ниже: приведения типов обрезают только его.
        let mut out = Vec::with_capacity(self.data.len() + 64);
        out.extend_from_slice(&self.merkle_root);
        out.extend_from_slice(&self.index.to_be_bytes());
        out.extend_from_slice(&(self.data.len() as u32).to_be_bytes());
        out.extend_from_slice(self.data);
        if let Some(proof) = &self.proof {
            out.push(proof.len().min(255) as u8);
            out.extend(proof.iter().flatten());
        }
        ChunkData::parse(&out)?;
        Ok(out)
    }
}

/// PAYLOAD `SUBSCRIBE` и `UNSUBSCRIBE` (§7.2.10). Immutable-ресурсы не
/// меняются, поэтому mode только mutable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Subscription {
    pub identity: [u8; 32],
    pub path_hash: Hash,
}

impl Subscription {
    pub fn parse(mut input: &[u8]) -> Result<Self, ResourceError> {
        let input = &mut input;
        if take_u8(input)? != 0 {
            return Err(ResourceError::Malformed("unknown subscription mode"));
        }
        let subscription = Self {
            identity: take(input)?,
            path_hash: take(input)?,
        };
        expect_end(input)?;
        Ok(subscription)
    }

    pub fn serialize(&self) -> Vec<u8> {
        [&[0], &self.identity[..], &self.path_hash[..]].concat()
    }
}

#[cfg(test)]
mod tests;
