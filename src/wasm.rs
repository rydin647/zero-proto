// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 rydin647

//! ZeroWasm: детерминированная песочница приложений
//! (ROADMAP-v2.md §3, v2.0 wave-2).
//!
//! Runtime — `wasmi`: чистый интерпретатор без JIT. Собирается везде,
//! включая Android, и не требует своего `unsafe` (крейт под
//! `#![forbid(unsafe_code)]`).
//!
//! Гарантии §3.2:
//! - **Fuel metering** на запуск: [`SandboxConfig::fuel`] — сколько
//!   wasm-инструкций разрешено; кончилось — [`WasmError::OutOfFuel`].
//!   Fuel per-engine: для «консенсуса между устройствами» этого мало,
//!   для защиты от зацикливания достаточно (так и сказано в roadmap).
//! - **Изоляция памяти**: лимит [`SandboxConfig::memory_limit`]
//!   (по умолчанию 64 MiB — верхняя граница из §3.2) выдаётся
//!   `StoreLimits`; соседние приложения друг друга не видят.
//! - **Host-API только `zero.*`** и только перечисленное ниже. Ни сети,
//!   ни `fd_*` (§3.2: файловый доступ только через Storage Capability),
//!   ни модели CPU/ОС/экрана (fingerprint surface §3.2): функций для
//!   этого просто нет.
//! - `clock_seconds` отдаёт время с точностью до секунды — точное
//!   время запрещено §3.2, секундное достаточно для приложений.
//! - `random_bytes` разрешён §3.2.
//! - `storage_get`/`storage_put` работают только с capability
//!   `storage` и в пределах её квоты ([`crate::capability`]).
//!
//! Точка входа: экспортируемая `_start` (вызов без аргументов) или
//! `main` без аргументов, возвращающая `i32` кодом выхода.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use thiserror::Error;
use wasmi::{
    Caller, Config, Engine, Linker, Module, Store, StoreLimits, StoreLimitsBuilder, ValType,
};

use crate::capability::{CapabilityKind, Permissions};
use crate::peers::lock;

/// Топливо по умолчанию на запуск: десятки миллионов инструкций —
/// секунды работы простого приложения, но не бесконечность.
pub const DEFAULT_FUEL: u64 = 100_000_000;
/// Потолок линейной памяти по умолчанию (§3.2: 16–64 MiB).
pub const DEFAULT_MEMORY_LIMIT: usize = 64 << 20;
/// Один вызов `random_bytes`/`log` больше этого не читает и не пишет.
const MAX_HOST_IO: usize = 1 << 20;
/// Длиннее ключа хранилища быть не может.
const MAX_KEY_SIZE: usize = 4096;
/// Сколько строк и байт host-лог держит в памяти приложения.
const MAX_LOG_ENTRIES: usize = 1024;
const MAX_LOG_BYTES: usize = 1 << 20;

#[derive(Debug, Error)]
pub enum WasmError {
    #[error("module does not compile: {0}")]
    Compile(String),
    #[error("module does not instantiate: {0}")]
    Instantiate(String),
    #[error("module has no entry point (_start or main)")]
    NoEntry,
    #[error("unsupported entry point: {0}")]
    UnsupportedEntry(&'static str),
    #[error("out of fuel")]
    OutOfFuel,
    #[error("trapped: {0}")]
    Trap(String),
    #[error("sandbox setup failed: {0}")]
    Internal(String),
}

type Result<T> = std::result::Result<T, WasmError>;

/// Лимиты одного запуска.
#[derive(Debug, Clone, Copy)]
pub struct SandboxConfig {
    pub fuel: u64,
    pub memory_limit: usize,
}

impl Default for SandboxConfig {
    fn default() -> Self {
        Self {
            fuel: DEFAULT_FUEL,
            memory_limit: DEFAULT_MEMORY_LIMIT,
        }
    }
}

/// Итог запуска: код из `main` (или 0 для `_start`), лог приложения
/// и занятые байты его хранилища.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunOutcome {
    pub exit_code: i32,
    pub log: Vec<String>,
    pub storage_used: u64,
}

/// Состояние хоста, видимое гостевому модулю через `Caller`.
struct HostState {
    permissions: Permissions,
    storage: Arc<Mutex<HashMap<Vec<u8>, Vec<u8>>>>,
    storage_used: u64,
    log: Arc<Mutex<Vec<String>>>,
    limits: StoreLimits,
}

type Storage = Arc<Mutex<HashMap<Vec<u8>, Vec<u8>>>>;

/// Запускает модуль в песочнице. Хранилище приложения хост даёт вызывающий:
/// оно переживает перезапуски и принадлежит одному приложению.
pub fn run(
    wasm: &[u8],
    config: &SandboxConfig,
    permissions: Permissions,
    storage: Storage,
) -> Result<RunOutcome> {
    let mut engine_config = Config::default();
    engine_config.consume_fuel(true);
    let engine = Engine::new(&engine_config);
    let module =
        Module::new(&engine, wasm).map_err(|error| WasmError::Compile(error.to_string()))?;

    let limits = StoreLimitsBuilder::new()
        .memory_size(config.memory_limit)
        .build();
    let storage_used = lock(&storage)
        .values()
        .map(|value| value.len() as u64)
        .sum();
    let mut store = Store::new(
        &engine,
        HostState {
            permissions,
            storage,
            storage_used,
            log: Arc::new(Mutex::new(Vec::new())),
            limits,
        },
    );
    store.limiter(|state: &mut HostState| &mut state.limits);
    store
        .set_fuel(config.fuel)
        .map_err(|error| WasmError::Internal(error.to_string()))?;

    let mut linker = Linker::new(&engine);
    register_host(&mut linker).map_err(|error| WasmError::Internal(error.to_string()))?;
    let instance = linker
        .instantiate_and_start(&mut store, &module)
        .map_err(|error| WasmError::Instantiate(error.to_string()))?;

    let entry = instance
        .get_func(&store, "_start")
        .or_else(|| instance.get_func(&store, "main"))
        .ok_or(WasmError::NoEntry)?;
    let exit_code = call_entry(&entry, &mut store)?;

    let state = store.data();
    let log = lock(&state.log).clone();
    Ok(RunOutcome {
        exit_code,
        log,
        storage_used: state.storage_used,
    })
}

fn call_entry(entry: &wasmi::Func, store: &mut Store<HostState>) -> Result<i32> {
    let ty = entry.ty(&*store);
    if !ty.params().is_empty() {
        return Err(WasmError::UnsupportedEntry(
            "entry point must not take arguments",
        ));
    }
    let map = |error: wasmi::Error| {
        if error.as_trap_code() == Some(wasmi::TrapCode::OutOfFuel) {
            WasmError::OutOfFuel
        } else {
            WasmError::Trap(error.to_string())
        }
    };
    match ty.results() {
        [] => {
            entry
                .typed::<(), ()>(&*store)
                .map_err(|error| WasmError::Trap(error.to_string()))?
                .call(&mut *store, ())
                .map_err(map)?;
            Ok(0)
        }
        [ValType::I32] => entry
            .typed::<(), i32>(&*store)
            .map_err(|error| WasmError::Trap(error.to_string()))?
            .call(&mut *store, ())
            .map_err(map),
        _ => Err(WasmError::UnsupportedEntry(
            "entry point must return nothing or one i32",
        )),
    }
}

fn memory_of(caller: &Caller<'_, HostState>) -> Option<wasmi::Memory> {
    caller.get_export("memory")?.into_memory()
}

/// Читает из линейной памяти гостя; `None`, если адрес или длина негодны.
fn read_bytes(
    caller: &Caller<'_, HostState>,
    memory: wasmi::Memory,
    ptr: i32,
    len: i32,
) -> Option<Vec<u8>> {
    if ptr < 0 || len < 0 || len as usize > MAX_HOST_IO {
        return None;
    }
    let mut buf = vec![0u8; len as usize];
    let offset = usize::try_from(ptr).ok()?;
    memory.read(caller, offset, &mut buf).ok()?;
    Some(buf)
}

fn register_host(linker: &mut Linker<HostState>) -> std::result::Result<(), wasmi::Error> {
    linker.func_wrap(
        "zero",
        "clock_seconds",
        |_caller: Caller<'_, HostState>| -> std::result::Result<i64, wasmi::Error> {
            // Секунды с эпохи, без дробной части (§3.2).
            Ok(SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|elapsed| elapsed.as_secs() as i64)
                .unwrap_or(0))
        },
    )?;
    linker.func_wrap(
        "zero",
        "random_bytes",
        |mut caller: Caller<'_, HostState>,
         ptr: i32,
         len: i32|
         -> std::result::Result<i32, wasmi::Error> {
            let Some(memory) = memory_of(&caller) else {
                return Ok(-1);
            };
            let Ok(mut offset) = usize::try_from(ptr) else {
                return Ok(-1);
            };
            if len < 0 || len as usize > MAX_HOST_IO {
                return Ok(-1);
            }
            let len = len as usize;
            let mut filled = 0;
            while filled < len {
                let take = (len - filled).min(32);
                let chunk = crate::crypto::random::<32>()
                    .map_err(|error| wasmi::Error::new(error.to_string()))?;
                if memory.write(&mut caller, offset, &chunk[..take]).is_err() {
                    return Ok(-1);
                }
                offset += take;
                filled += take;
            }
            Ok(0)
        },
    )?;
    linker.func_wrap(
        "zero",
        "log",
        |mut caller: Caller<'_, HostState>,
         ptr: i32,
         len: i32|
         -> std::result::Result<(), wasmi::Error> {
            let Some(memory) = memory_of(&caller) else {
                return Ok(());
            };
            let Some(bytes) = read_bytes(&caller, memory, ptr, len) else {
                return Ok(());
            };
            let line = String::from_utf8_lossy(&bytes).into_owned();
            let state = caller.data_mut();
            let mut log = lock(&state.log);
            let total: usize = log.iter().map(|held| held.len()).sum();
            if log.len() < MAX_LOG_ENTRIES && total + line.len() <= MAX_LOG_BYTES {
                log.push(line);
            }
            Ok(())
        },
    )?;
    linker.func_wrap(
        "zero",
        "storage_get",
        |mut caller: Caller<'_, HostState>,
         key_ptr: i32,
         key_len: i32,
         val_ptr: i32,
         val_cap: i32|
         -> std::result::Result<i32, wasmi::Error> {
            Ok(storage_get_inner(
                &mut caller,
                key_ptr,
                key_len,
                val_ptr,
                val_cap,
            ))
        },
    )?;
    linker.func_wrap(
        "zero",
        "storage_put",
        |mut caller: Caller<'_, HostState>,
         key_ptr: i32,
         key_len: i32,
         val_ptr: i32,
         val_len: i32|
         -> std::result::Result<i32, wasmi::Error> {
            Ok(storage_put_inner(
                &mut caller,
                key_ptr,
                key_len,
                val_ptr,
                val_len,
            ))
        },
    )?;
    Ok(())
}

/// Коды возврата storage-хостов: `-2` — capability не выдана,
/// `-1` — негодные указатели, нет ключа или нет места в квоте.
fn storage_get_inner(
    caller: &mut Caller<'_, HostState>,
    key_ptr: i32,
    key_len: i32,
    val_ptr: i32,
    val_cap: i32,
) -> i32 {
    if !caller.data().permissions.check(CapabilityKind::Storage) {
        return -2;
    }
    let Some(memory) = memory_of(caller) else {
        return -1;
    };
    if val_cap < 0 {
        return -1;
    }
    let Some(key) = read_bytes(caller, memory, key_ptr, key_len) else {
        return -1;
    };
    let value = lock(&caller.data().storage).get(&key).cloned();
    let Some(value) = value else {
        return -1;
    };
    let write_len = (value.len()).min(val_cap as usize);
    if write_len > 0 {
        let Ok(offset) = usize::try_from(val_ptr) else {
            return -1;
        };
        if memory.write(caller, offset, &value[..write_len]).is_err() {
            return -1;
        }
    }
    i32::try_from(value.len()).unwrap_or(i32::MAX)
}

fn storage_put_inner(
    caller: &mut Caller<'_, HostState>,
    key_ptr: i32,
    key_len: i32,
    val_ptr: i32,
    val_len: i32,
) -> i32 {
    let state = caller.data();
    if !state.permissions.check(CapabilityKind::Storage) {
        return -2;
    }
    let Some(quota) = state.permissions.storage_quota() else {
        return -2;
    };
    let used = state.storage_used;
    let Some(memory) = memory_of(caller) else {
        return -1;
    };
    if key_len < 0 || key_len as usize > MAX_KEY_SIZE {
        return -1;
    }
    let Some(key) = read_bytes(caller, memory, key_ptr, key_len) else {
        return -1;
    };
    let Some(value) = read_bytes(caller, memory, val_ptr, val_len) else {
        return -1;
    };
    let new_used = {
        let mut storage = lock(&state.storage);
        let replaced = storage.get(&key).map_or(0, |old| old.len() as u64);
        if used - replaced + value.len() as u64 > quota {
            return -1;
        }
        let value_len = value.len() as u64;
        storage.insert(key, value);
        used - replaced + value_len
    };
    caller.data_mut().storage_used = new_used;
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capability::{Capability, Permissions};

    fn run_wat(
        wat: &str,
        config: &SandboxConfig,
        permissions: Permissions,
        storage: Storage,
    ) -> Result<RunOutcome> {
        run(wat.as_bytes(), config, permissions, storage)
    }

    fn empty_storage() -> Storage {
        Arc::new(Mutex::new(HashMap::new()))
    }

    fn storage_permissions(quota: u64) -> Permissions {
        let mut permissions = Permissions::new("app");
        permissions.grant(Capability::Storage { quota }).unwrap();
        permissions
    }

    #[test]
    fn main_returns_its_exit_code() {
        let wat = r#"(module
            (memory (export "memory") 1)
            (func (export "main") (result i32)
                i32.const 40
                i32.const 2
                i32.add))"#;
        let outcome = run_wat(
            wat,
            &SandboxConfig::default(),
            Permissions::new("app"),
            empty_storage(),
        )
        .unwrap();
        assert_eq!(outcome.exit_code, 42);
    }

    #[test]
    fn infinite_loop_runs_out_of_fuel() {
        let wat = r#"(module
            (func (export "_start")
                (loop (br 0))))"#;
        let config = SandboxConfig {
            fuel: 1000,
            ..SandboxConfig::default()
        };
        let error = run_wat(wat, &config, Permissions::new("app"), empty_storage()).unwrap_err();
        assert!(matches!(error, WasmError::OutOfFuel), "{error:?}");
    }

    #[test]
    fn memory_growth_is_capped() {
        let wat = r#"(module
            (memory (export "memory") 1)
            (func (export "main") (result i32)
                (memory.grow (i32.const 100))))"#;
        let tiny = SandboxConfig {
            memory_limit: 65_536,
            ..SandboxConfig::default()
        };
        let outcome = run_wat(wat, &tiny, Permissions::new("app"), empty_storage()).unwrap();
        assert_eq!(outcome.exit_code, -1);
        let outcome = run_wat(
            wat,
            &SandboxConfig::default(),
            Permissions::new("app"),
            empty_storage(),
        )
        .unwrap();
        assert_eq!(outcome.exit_code, 1);
    }

    const STORAGE_MODULE: &str = r#"(module
        (import "zero" "storage_put" (func $put (param i32 i32 i32 i32) (result i32)))
        (import "zero" "storage_get" (func $get (param i32 i32 i32 i32) (result i32)))
        (memory (export "memory") 1)
        (data (i32.const 0) "key")
        (data (i32.const 16) "hello")
        (func (export "main") (result i32)
            (call $put (i32.const 0) (i32.const 3) (i32.const 16) (i32.const 5))))"#;

    #[test]
    fn storage_needs_the_capability() {
        // Без разрешения — отказ -2, хранилище пусто.
        let storage = empty_storage();
        let outcome = run_wat(
            STORAGE_MODULE,
            &SandboxConfig::default(),
            Permissions::new("app"),
            storage.clone(),
        )
        .unwrap();
        assert_eq!(outcome.exit_code, -2);
        assert!(storage.lock().unwrap().is_empty());

        // С разрешением и квотой — записалось.
        let storage = empty_storage();
        let outcome = run_wat(
            STORAGE_MODULE,
            &SandboxConfig::default(),
            storage_permissions(1024),
            storage.clone(),
        )
        .unwrap();
        assert_eq!(outcome.exit_code, 0);
        assert_eq!(outcome.storage_used, 5);
        assert_eq!(
            storage.lock().unwrap().get(&b"key"[..]),
            Some(&b"hello"[..].to_vec())
        );
    }

    #[test]
    fn storage_quota_is_enforced() {
        let storage = empty_storage();
        let outcome = run_wat(
            STORAGE_MODULE,
            &SandboxConfig::default(),
            storage_permissions(4),
            storage.clone(),
        )
        .unwrap();
        assert_eq!(outcome.exit_code, -1);
        assert!(storage.lock().unwrap().is_empty());
    }

    #[test]
    fn log_clock_and_random_work() {
        let wat = r#"(module
            (import "zero" "log" (func $log (param i32 i32)))
            (import "zero" "random_bytes" (func $rand (param i32 i32) (result i32)))
            (import "zero" "clock_seconds" (func $clock (result i64)))
            (memory (export "memory") 1)
            (data (i32.const 0) "привет из wasm")
            (func (export "main") (result i32)
                (call $log (i32.const 0) (i32.const 22))
                (if (result i32)
                    (i64.gt_s (call $clock) (i64.const 1_000_000_000))
                    (then (call $rand (i32.const 100) (i32.const 8)))
                    (else (i32.const 9)))))"#;
        let outcome = run_wat(
            wat,
            &SandboxConfig::default(),
            Permissions::new("app"),
            empty_storage(),
        )
        .unwrap();
        assert_eq!(outcome.exit_code, 0);
        assert_eq!(outcome.log, ["привет из wasm"]);
    }

    #[test]
    fn missing_entry_is_an_error() {
        let wat = r#"(module (memory (export "memory") 1))"#;
        let error = run_wat(
            wat,
            &SandboxConfig::default(),
            Permissions::new("app"),
            empty_storage(),
        )
        .unwrap_err();
        assert!(matches!(error, WasmError::NoEntry), "{error:?}");
    }

    #[test]
    fn garbage_does_not_compile() {
        let error = run_wat(
            "this is not wasm",
            &SandboxConfig::default(),
            Permissions::new("app"),
            empty_storage(),
        )
        .unwrap_err();
        assert!(matches!(error, WasmError::Compile(_)), "{error:?}");
    }
}
