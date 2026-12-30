// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 rydin647

//! Чтение полей big-endian с проверкой границ. Общее для всех манифестов.

/// Байты не соответствуют формату. Каждый модуль переводит в свою ошибку.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Malformed(pub &'static str);

const TRUNCATED: Malformed = Malformed("truncated");

pub(crate) fn take<const N: usize>(input: &mut &[u8]) -> Result<[u8; N], Malformed> {
    let (head, tail) = input.split_first_chunk::<N>().ok_or(TRUNCATED)?;
    *input = tail;
    Ok(*head)
}

pub(crate) fn take_slice<'a>(input: &mut &'a [u8], len: usize) -> Result<&'a [u8], Malformed> {
    let (head, tail) = input.split_at_checked(len).ok_or(TRUNCATED)?;
    *input = tail;
    Ok(head)
}

pub(crate) fn take_u8(input: &mut &[u8]) -> Result<u8, Malformed> {
    take::<1>(input).map(|[byte]| byte)
}

pub(crate) fn take_u16(input: &mut &[u8]) -> Result<u16, Malformed> {
    take(input).map(u16::from_be_bytes)
}

pub(crate) fn take_u32(input: &mut &[u8]) -> Result<u32, Malformed> {
    take(input).map(u32::from_be_bytes)
}

pub(crate) fn take_u64(input: &mut &[u8]) -> Result<u64, Malformed> {
    take(input).map(u64::from_be_bytes)
}

pub(crate) fn expect_end(input: &[u8]) -> Result<(), Malformed> {
    if input.is_empty() {
        Ok(())
    } else {
        Err(Malformed("trailing bytes"))
    }
}
