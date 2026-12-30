// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 rydin647

//! Реализация протокола zero:// v1.0. Нормативный документ — `SPEC.md` v1.0.14.
#![forbid(unsafe_code)]

pub mod ai;
pub mod capability;
pub mod chain;
pub mod control;
pub mod crypto;
pub mod discovery;
pub mod exchange;
pub mod fetch;
pub mod frame;
pub mod identity;
pub mod peers;
pub mod resource;
pub mod seq;
pub mod storage;
pub mod stream;
mod text;
pub mod transport;
pub mod ui;
pub mod uri;
pub mod wasm;
pub mod webbridge;
mod wire;
pub mod zerotext;
