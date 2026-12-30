// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 rydin647

//! SEQ (SPEC.md v1.0.14, §4.3): счётчик своего устройства и окно приёма для чужого.

use std::io;
use std::ops::Range;
use std::sync::{Mutex, PoisonError};

use thiserror::Error;

pub const SEQ_WINDOW: u32 = 1024;
const WORDS: usize = SEQ_WINDOW as usize / 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum SeqError {
    /// (0x08)
    #[error("SEQ was already received")]
    Replay,
    /// (0x09) Сюда же относится 0: счётчик начинается с 1.
    #[error("SEQ is below the receive window")]
    TooOld,
}

/// Какие SEQ одного устройства уже приняты.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ReplayWindow {
    last: u32,
    /// Кольцо: SEQ хранится в бите `seq % 1024`.
    seen: [u64; WORDS],
}

impl ReplayWindow {
    /// Отмечает SEQ. Вызывать после проверки подписи, AEAD-тега или Noise-тега.
    pub fn accept(&mut self, seq: u32) -> Result<(), SeqError> {
        if seq == 0 || self.last.saturating_sub(seq) >= SEQ_WINDOW {
            return Err(SeqError::TooOld);
        }
        if seq > self.last {
            if seq - self.last >= SEQ_WINDOW {
                self.seen = [0; WORDS];
            } else {
                for skipped in self.last + 1..=seq {
                    let (word, bit) = position(skipped);
                    self.seen[word] &= !bit;
                }
            }
            self.last = seq;
        }
        let (word, bit) = position(seq);
        if self.seen[word] & bit != 0 {
            return Err(SeqError::Replay);
        }
        self.seen[word] |= bit;
        Ok(())
    }
}

fn position(seq: u32) -> (usize, u64) {
    let index = seq % SEQ_WINDOW;
    ((index / 64) as usize, 1 << (index % 64))
}

type Reserve = Box<dyn FnMut() -> io::Result<Range<u32>> + Send>;

/// Счётчик исходящих фреймов. Один на устройство, общий для всех его сессий.
///
/// Номера берутся блоками: `reserve` записывает на диск новую границу и только
/// потом возвращает блок. После сбоя часть номеров пропадёт, но ни один не
/// повторится.
pub struct SeqCounter {
    inner: Mutex<(Range<u32>, Reserve)>,
}

impl SeqCounter {
    pub fn new(reserve: impl FnMut() -> io::Result<Range<u32>> + Send + 'static) -> Self {
        Self {
            inner: Mutex::new((1..1, Box::new(reserve))),
        }
    }

    /// Следующий SEQ. Ошибка, если `reserve` не смог сохранить границу или
    /// вернул пустой либо уже выданный блок. Когда номера кончились, нужен новый
    /// device-ключ.
    #[allow(clippy::should_implement_trait)]
    pub fn next(&self) -> io::Result<u32> {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let (block, reserve) = &mut *inner;
        if block.start >= block.end {
            let fresh = reserve()?;
            if fresh.start >= fresh.end || fresh.start < block.start {
                return Err(io::Error::other("SEQ numbers are exhausted or reused"));
            }
            *block = fresh;
        }
        let seq = block.start;
        block.start += 1;
        Ok(seq)
    }
}

#[cfg(test)]
mod tests;
