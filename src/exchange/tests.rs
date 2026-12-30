// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 rydin647

use proptest::prelude::*;

use super::*;
use crate::crypto::{merkle_leaf, merkle_node, merkle_root, path_hash, IdentityKey};
use crate::resource::{Content, ImmutableManifest};

const SPEC: &str = include_str!("../../SPEC.md");

fn unhex(text: &str) -> Vec<u8> {
    let digits: Vec<_> = text.chars().filter_map(|c| c.to_digit(16)).collect();
    digits.chunks(2).map(|d| (d[0] * 16 + d[1]) as u8).collect()
}

/// Строки с отступом после первой строки, в которой есть `label`.
fn block(label: &str) -> Vec<u8> {
    let section = SPEC.split("### 9.16.").nth(1).unwrap();
    let body = section.split(label).nth(1).unwrap();
    let hex: Vec<_> = body
        .lines()
        .skip(1)
        .map_while(|line| line.strip_prefix("  "))
        .collect();
    unhex(&hex.concat())
}

fn malformed<T: std::fmt::Debug>(result: Result<T, ResourceError>) {
    assert!(
        matches!(result, Err(ResourceError::Malformed(_))),
        "{result:?}"
    );
}

#[test]
fn spec_vectors() {
    let (a, b) = (vec![0x61; 262_144], vec![0x62; 262_144]);
    let leaves = [merkle_leaf(&a), merkle_leaf(&b), merkle_leaf(b"ccc")];
    let root = merkle_root(&leaves).unwrap();
    let identity = *IdentityKey::from_seed(&[0xA1; 32]).public().as_bytes();
    let path_hash = path_hash("blog/post-1");

    for (label, query) in [
        (
            "GET_RESOURCE, mode=0x00",
            GetResource::Mutable {
                identity,
                path_hash,
            },
        ),
        (
            "GET_RESOURCE, mode=0x01",
            GetResource::Immutable { merkle_root: root },
        ),
    ] {
        assert_eq!(query.serialize(), block(label));
        assert_eq!(GetResource::parse(&block(label)), Ok(query));
    }

    let manifest = ImmutableManifest {
        content: Content {
            size: 524_291,
            merkle_root: root,
            mime: "application/octet-stream".to_owned(),
        },
        leaves: Some(leaves.to_vec()),
    };
    assert_eq!(
        manifest.serialize().unwrap(),
        block("PAYLOAD IMMUTABLE_MANIFEST")
    );

    let request = ChunkRequest {
        merkle_root: root,
        index: 2,
        wants_proof: true,
    };
    assert_eq!(request.serialize(), block("CHUNK_REQ, chunk_index=2"));
    let wire = request.serialize();
    assert_eq!(ChunkRequest::parse(&wire), Ok(request));

    let node = merkle_node(&leaves[0], &leaves[1]);
    let last = ChunkData {
        merkle_root: root,
        index: 2,
        data: b"ccc",
        proof: Some(vec![node]),
    };
    let wire = last.serialize().unwrap();
    assert_eq!(wire, block("CHUNK_DATA, chunk_index=2"));
    assert_eq!(ChunkData::parse(&wire), Ok(last));

    let first = ChunkData {
        merkle_root: root,
        index: 0,
        data: &a,
        proof: Some(vec![leaves[1], leaves[2]]),
    };
    let wire = first.serialize().unwrap();
    assert_eq!(wire.len(), 262_249);
    assert_eq!(wire[..40], block("первые 40 B:"));
    assert_eq!(wire[wire.len() - 65..], block("и последние 65 B"));
}

#[test]
fn every_length_is_checked() {
    let hash = [7; 32];
    let queries = [
        GetResource::Mutable {
            identity: hash,
            path_hash: hash,
        }
        .serialize(),
        GetResource::Immutable { merkle_root: hash }.serialize(),
    ];
    for mut wire in queries {
        for len in 0..wire.len() {
            malformed(GetResource::parse(&wire[..len]));
        }
        wire.push(0);
        malformed(GetResource::parse(&wire));
        wire[0] = 2;
        malformed(GetResource::parse(&wire));
    }

    let request = ChunkRequest {
        merkle_root: hash,
        index: 5,
        wants_proof: false,
    };
    let mut wire = request.serialize();
    for len in 0..wire.len() {
        malformed(ChunkRequest::parse(&wire[..len]));
    }
    wire.push(0);
    malformed(ChunkRequest::parse(&wire));
    wire.pop();
    *wire.last_mut().unwrap() = 2;
    malformed(ChunkRequest::parse(&wire));

    let chunk = ChunkData {
        merkle_root: hash,
        index: 5,
        data: b"abc",
        proof: Some(vec![hash; 2]),
    };
    let mut wire = chunk.serialize().unwrap();
    for len in 0..wire.len() {
        let result = ChunkData::parse(&wire[..len]);
        if len == 43 {
            // Ровно до `sibling_count`: так выглядит ответ без proof.
            assert_eq!(result.unwrap().proof, None);
        } else {
            malformed(result);
        }
    }
    wire.push(0);
    malformed(ChunkData::parse(&wire));
}

#[test]
fn chunk_limits() {
    let chunk = |data, siblings: usize| {
        ChunkData {
            merkle_root: [7; 32],
            index: 0,
            data,
            proof: Some(vec![[1; 32]; siblings]),
        }
        .serialize()
    };
    let full = vec![0; 262_145];
    assert!(chunk(&full[..262_144], 22).is_ok());
    malformed(chunk(&full, 0));
    malformed(chunk(b"", 0));
    for siblings in [23, 255, 256, 300] {
        assert_eq!(chunk(b"a", siblings), Err(ResourceError::MerkleMismatch));
    }
}

proptest! {
    #[test]
    fn parsers_never_panic(wire: Vec<u8>, len in 0u32..100) {
        if let Ok(query) = GetResource::parse(&wire) {
            prop_assert_eq!(query.serialize(), wire.clone());
        }
        let _ = ChunkRequest::parse(&wire);
        let head = [&[0; 36][..], &len.to_be_bytes(), &wire].concat();
        if let Ok(chunk) = ChunkData::parse(&head) {
            prop_assert_eq!(chunk.serialize().unwrap(), head);
        }
    }
}

#[test]
fn subscription_format() {
    let subscription = Subscription {
        identity: *IdentityKey::from_seed(&[0xA1; 32]).public().as_bytes(),
        path_hash: path_hash("/"),
    };
    assert_eq!(
        Subscription::parse(&subscription.serialize()),
        Ok(subscription)
    );
    // mode только 0x00, и payload ровно 65 байт.
    let mut bad_mode = subscription.serialize();
    bad_mode[0] = 1;
    malformed(Subscription::parse(&bad_mode));
    malformed(Subscription::parse(&subscription.serialize()[..64]));
    let mut trailing = subscription.serialize();
    trailing.push(0);
    malformed(Subscription::parse(&trailing));
}

#[test]
fn subscription_vector_19() {
    let section = SPEC.split("### 9.19.").nth(1).unwrap();
    let section = section.split("## 10.").next().unwrap();
    let hex: Vec<_> = section
        .lines()
        .filter(|line| {
            !line.is_empty() && line.len() > 10 && line.chars().all(|c| c.is_ascii_hexdigit())
        })
        .collect();
    let raw = unhex(&hex.concat());
    let expected = Subscription {
        identity: *IdentityKey::from_seed(&[0xA1; 32]).public().as_bytes(),
        path_hash: path_hash("/"),
    };
    assert_eq!(raw.len(), 16 + 65);
    assert_eq!(&raw[16..], expected.serialize().as_slice());
    assert_eq!(Subscription::parse(&raw[16..]), Ok(expected));
}
