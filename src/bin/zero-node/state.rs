// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 rydin647

//! Каталог узла: ключи, SEQ, watermark и оба хранилища.

use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use zero_proto::chain::{Clock, Watermark};
use zero_proto::crypto::{
    DeviceCert, DeviceKey, IdentityKey, IdentityPublicKey, MAX_DEVICE_CERT_LIFETIME,
};
use zero_proto::identity::IdentityManifest;
use zero_proto::peers::Peers;
use zero_proto::seq::SeqCounter;
use zero_proto::storage::{write_atomically, Store};
use zero_proto::transport::Node;
use zero_proto::uri::{Target, Uri};
use zeroize::Zeroizing;

use crate::Result;

/// Сколько SEQ резервировать одной записью на диск.
const SEQ_BLOCK: u32 = 1000;
/// Сертификат продлевается, когда ему осталось меньше.
const RENEW_BEFORE: u64 = 30 * 86_400;

/// Каталог узла, открытый для работы.
pub struct State {
    pub node: Arc<Node>,
    /// Подписывает страницы.
    pub identity: IdentityKey,
    /// Опубликованное здесь. Раздаётся всем.
    pub site: Store,
    /// Скачанное у других. Не раздаётся.
    pub cache: Store,
}

/// Открывает каталог узла или создаёт новый identity.
pub fn open(dir: &Path) -> Result<State> {
    let clock = Clock::system();
    let Clock::Trusted(now) = clock else {
        return Err("системное время раньше 2026 года: исправьте часы".into());
    };
    let context = |path: PathBuf| move |error: io::Error| format!("{}: {error}", path.display());

    let peers_dir = dir.join("peers");
    fs::create_dir_all(&peers_dir).map_err(context(peers_dir.clone()))?;
    let _lock = lock(dir)?;
    let [identity_path, device_path, manifest_path] =
        ["identity", "device", "manifest"].map(|name| dir.join(name));

    if !identity_path.exists() {
        // `device` и `manifest` раньше: по файлу `identity` видно, что узел готов.
        let (seed, device) = (random_key()?, random_key()?);
        let identity = IdentityKey::from_seed(&seed);
        write_atomically(&device_path, &device_file(&device, 1))?;
        let cert = identity.issue_device_cert(
            DeviceKey::from_bytes(&device).public(),
            now,
            now + MAX_DEVICE_CERT_LIFETIME,
        )?;
        let manifest = IdentityManifest::first(now, vec![cert]);
        write_atomically(&manifest_path, &manifest.sign(&identity)?)?;
        write_atomically(&identity_path, &seed[..])?;
        println!("создан новый узел в {}", dir.display());
    }

    let seed = Zeroizing::new(fs::read(&identity_path).map_err(context(identity_path.clone()))?);
    let seed = seed.as_slice().try_into();
    let identity = IdentityKey::from_seed(seed.map_err(|_| "файл identity повреждён")?);
    let (device, _) = read_device(&device_path)?;
    let device = DeviceKey::from_bytes(&device);
    let mut wire = fs::read(&manifest_path).map_err(context(manifest_path.clone()))?;
    let manifest = IdentityManifest::open(&wire, &identity.public())?;
    let is_fresh = |cert: &DeviceCert| {
        cert.device_x25519 == device.public() && cert.not_after > now + RENEW_BEFORE
    };
    if !manifest.devices.iter().any(is_fresh) {
        let mut next = manifest.next(now)?;
        next.devices
            .retain(|cert| cert.device_x25519 != device.public());
        let until = now + MAX_DEVICE_CERT_LIFETIME;
        next.devices
            .push(identity.issue_device_cert(device.public(), now, until)?);
        wire = next.sign(&identity)?;
        write_atomically(&manifest_path, &wire)?;
        println!("сертификат устройства продлён");
    }

    // Граница перечитывается с диска под замком: два процесса на одном каталоге
    // получат разные номера.
    let seq_dir = dir.to_owned();
    let seq = SeqCounter::new(move || {
        let _lock = lock(&seq_dir)?;
        let (key, next) = read_device(&device_path)?;
        let end = next.saturating_add(SEQ_BLOCK);
        write_atomically(&device_path, &device_file(&key, end))?;
        Ok(next..end)
    });

    let watermarks = read_watermarks(&peers_dir)?;
    let peers = Peers::new(watermarks, move |identity, watermark| {
        let name = bs58::encode(identity.as_bytes()).into_string();
        write_atomically(&peers_dir.join(name), &watermark.to_bytes())
    });
    let public = identity.public();
    Ok(State {
        node: Node::new(public, wire, device, seq, peers, Clock::system)?,
        identity,
        site: Store::open(dir.join("site"))?,
        cache: Store::open(dir.join("cache"))?,
    })
}

/// Замок держится, пока жив файл.
fn lock(dir: &Path) -> io::Result<File> {
    let file = File::create(dir.join("lock"))?;
    file.lock()?;
    Ok(file)
}

fn random_key() -> Result<Zeroizing<[u8; 32]>> {
    let mut key = Zeroizing::new([0; 32]);
    getrandom::fill(&mut key[..]).map_err(|_| "нет источника случайных чисел")?;
    Ok(key)
}

/// Ключ и SEQ в одном файле: потерять счётчик отдельно от ключа нельзя (§4.3).
fn device_file(key: &[u8; 32], next_seq: u32) -> Zeroizing<Vec<u8>> {
    Zeroizing::new([&key[..], &next_seq.to_be_bytes()].concat())
}

fn read_device(path: &Path) -> io::Result<(Zeroizing<[u8; 32]>, u32)> {
    let bytes = Zeroizing::new(fs::read(path)?);
    let parsed = bytes.split_first_chunk().and_then(|(key, seq)| {
        Some((
            Zeroizing::new(*key),
            u32::from_be_bytes(seq.try_into().ok()?),
        ))
    });
    parsed.ok_or_else(|| io::Error::other("файл device повреждён"))
}

fn read_watermarks(dir: &Path) -> Result<Vec<(IdentityPublicKey, Watermark)>> {
    let mut out = Vec::new();
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path.extension().is_some_and(|ext| ext == "new") {
            continue;
        }
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        let identity = match Uri::parse(&format!("zero://{name}")).map(|uri| uri.target().clone()) {
            Ok(Target::Mutable { identity, .. }) => identity,
            _ => return Err(format!("посторонний файл {}", path.display()).into()),
        };
        let watermark = Watermark::from_bytes(&fs::read(&path)?)
            .ok_or_else(|| format!("{} повреждён", path.display()))?;
        out.push((identity, watermark));
    }
    Ok(out)
}
