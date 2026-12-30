// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 rydin647

//! Локальное хранилище: файлы, адресованные `merkle_root`, и манифесты с
//! watermark (SPEC.md v1.0.14, §5.4, §5.6, §8.6).
//!
//! Один [`Store`] — один каталог. Своё и скачанное держите в разных: раздавать
//! стоит только своё, иначе любой узнает, что пользователь читал (§8.5).
//!
//! С каталогом могут работать несколько процессов сразу: `publish` не мешает
//! узлу, который раздаёт страницы.
//!
//! ```text
//! lock              замок на время изменений
//! resources/<key>   identity || path_hash || u16 len || watermark || манифест
//! content/<root>    данные || дерево Меркла по уровням || mime || u64 size || u16 mime_len
//! parts/<root>      начало файла, который ещё скачивается
//! ```

use std::cmp::Reverse;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use thiserror::Error;

use crate::chain::{ChainError, Clock, Update, Watermark};
use crate::crypto::{
    ct_eq, merkle_leaf, merkle_parents, random, resource_manifest_key, verify_merkle_proof,
    ContentHasher, Hash, IdentityKey, IdentityPublicKey,
};
use crate::resource::{
    Content, ImmutableManifest, Published, ResourceError, ResourceManifest, ResourceState,
    CHUNK_SIZE, MAX_CHUNKS_INLINE, MAX_CONTENT_SIZE, MAX_MIME_SIZE,
};
use crate::wire::{take, take_slice, take_u16, Malformed};

const CHUNK: u64 = CHUNK_SIZE as u64;
/// `size || mime_len` в самом конце файла.
const TRAILER: u64 = 8 + 2;

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("storage: {0}")]
    Io(#[from] io::Error),
    /// Файл на диске не тот, что был записан.
    #[error("storage is damaged: {0}")]
    Corrupt(&'static str),
    /// Этот же файл скачивает другая задача или другой процесс.
    #[error("the same content is already being downloaded")]
    Busy,
    #[error(transparent)]
    Resource(#[from] ResourceError),
}

impl From<Malformed> for StoreError {
    fn from(Malformed(reason): Malformed) -> Self {
        Self::Corrupt(reason)
    }
}

impl From<ChainError> for StoreError {
    fn from(error: ChainError) -> Self {
        Self::Resource(error.into())
    }
}

type Result<T, E = StoreError> = std::result::Result<T, E>;

#[derive(Debug, Clone)]
pub struct Store {
    dir: PathBuf,
}

/// Манифест и всё, что узел помнит о ресурсе.
struct Record {
    state: ResourceState,
    wire: Vec<u8>,
}

impl Store {
    /// Открывает каталог или создаёт пустой.
    pub fn open(dir: impl Into<PathBuf>) -> io::Result<Self> {
        let dir = dir.into();
        for name in ["resources", "content", "parts"] {
            fs::create_dir_all(dir.join(name))?;
        }
        Ok(Self { dir })
    }

    /// Держится, пока жив файл. Внутри только короткие операции.
    fn lock(&self) -> io::Result<File> {
        let lock = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(self.dir.join("lock"))?;
        lock.lock()?;
        Ok(lock)
    }

    fn path(&self, kind: &str, key: &Hash) -> PathBuf {
        self.dir.join(kind).join(bs58::encode(key).into_string())
    }

    // ---------------------------------------------------------- манифесты

    fn record(&self, path: &Path) -> Result<Option<Record>> {
        let Some(bytes) = found(fs::read(path))? else {
            return Ok(None);
        };
        let mut input = &bytes[..];
        let (identity, path_hash) = (take(&mut input)?, take(&mut input)?);
        let identity = IdentityPublicKey::from_bytes(&identity)
            .map_err(|_| StoreError::Corrupt("manifest record"))?;
        let len = take_u16(&mut input)?;
        let watermark = Watermark::from_bytes(take_slice(&mut input, len.into())?)
            .ok_or(StoreError::Corrupt("watermark"))?;
        let state = ResourceState::restore(identity, path_hash, watermark, input)
            .map_err(|_| StoreError::Corrupt("manifest"))?;
        let wire = input.to_vec();
        Ok(Some(Record { state, wire }))
    }

    fn save(&self, key: (&IdentityPublicKey, &Hash), record: &Record) -> Result<()> {
        let (identity, path_hash) = key;
        let watermark = record.state.watermark().to_bytes();
        let bytes = [
            &identity.as_bytes()[..],
            path_hash,
            &(watermark.len() as u16).to_be_bytes(),
            &watermark,
            &record.wire,
        ]
        .concat();
        let key = resource_manifest_key(identity.as_bytes(), path_hash);
        write_atomically(&self.path("resources", &key), &bytes)?;
        Ok(())
    }

    /// Манифест с подписью для ответа на `GET_RESOURCE`. Ошибка
    /// [`ChainError::ForkDetected`], если владелец подписал две разные версии.
    pub fn manifest(&self, identity: &[u8; 32], path_hash: &Hash) -> Result<Option<Vec<u8>>> {
        let path = self.path("resources", &resource_manifest_key(identity, path_hash));
        match self.record(&path)? {
            Some(record) if record.state.watermark().compromised => {
                Err(ChainError::ForkDetected.into())
            }
            record => Ok(record.map(|record| record.wire)),
        }
    }

    /// Проверяет чужой манифест по §5.3 и запоминает его вместе с watermark.
    ///
    /// Успех ещё не значит, что страница доступна: спросите
    /// [`ResourceState::current`].
    pub fn accept(
        &self,
        identity: &IdentityPublicKey,
        path_hash: &Hash,
        wire: &[u8],
        clock: Clock,
    ) -> Result<(ResourceState, Update)> {
        let _lock = self.lock()?;
        let key = resource_manifest_key(identity.as_bytes(), path_hash);
        let Some(mut record) = self.record(&self.path("resources", &key))? else {
            let state = ResourceState::new(*identity, *path_hash, wire, clock)?;
            let wire = wire.to_vec();
            let record = Record { state, wire };
            self.save((identity, path_hash), &record)?;
            return Ok((record.state, Update::Accepted));
        };
        let before = record.state.watermark().clone();
        let result = record.state.update(wire, clock);
        if let Ok(Update::Accepted | Update::AcceptedOverGap) = result {
            record.wire = wire.to_vec();
        }
        // После форка возвращается ошибка, но пометка о нём уже в watermark.
        if *record.state.watermark() != before {
            self.save((identity, path_hash), &record)?;
        }
        Ok((record.state, result?))
    }

    /// Публикует файл по пути `path_hash` и удаляет то, на что больше никто не
    /// ссылается. Прежний файл с тем же MIME новой версии не создаёт.
    pub fn publish(
        &self,
        key: &IdentityKey,
        path_hash: &Hash,
        file: impl Read,
        mime: &str,
        now: u64,
    ) -> Result<ResourceManifest> {
        // `part` заперт до переименования, поэтому чужой `prune` его не тронет.
        let (part, path, published) = self.import(file, mime)?;
        let _lock = self.lock()?;
        rename(&path, &self.path("content", &published.content.merkle_root))?;
        drop(part);
        let manifest = self.sign(key, path_hash, now, |old| match old {
            None => Ok(ResourceManifest::first(*path_hash, now, published)),
            Some(old) if old.published.as_ref() == Some(&published) => Ok(old.clone()),
            Some(old) => old.next(now, published),
        })?;
        self.prune()?;
        Ok(manifest)
    }

    /// Публикует tombstone и удаляет файл, если он не нужен другим страницам.
    /// `None`, если такой страницы нет.
    pub fn unpublish(
        &self,
        key: &IdentityKey,
        path_hash: &Hash,
        now: u64,
    ) -> Result<Option<ResourceManifest>> {
        let _lock = self.lock()?;
        let identity = key.public();
        if self.manifest(identity.as_bytes(), path_hash)?.is_none() {
            return Ok(None);
        }
        let manifest = self.sign(key, path_hash, now, |old| match old {
            Some(old) if old.published.is_some() => old.tombstone(now),
            Some(old) => Ok(old.clone()),
            None => Err(ResourceError::NoManifest),
        })?;
        self.prune()?;
        Ok(Some(manifest))
    }

    /// Замок уже взят: иначе две публикации подписали бы один `sequence`.
    fn sign(
        &self,
        key: &IdentityKey,
        path_hash: &Hash,
        now: u64,
        next: impl FnOnce(Option<&ResourceManifest>) -> Result<ResourceManifest, ResourceError>,
    ) -> Result<ResourceManifest> {
        let (identity, clock) = (key.public(), Clock::Trusted(now));
        let id = resource_manifest_key(identity.as_bytes(), path_hash);
        let record = self.record(&self.path("resources", &id))?;
        let old = record.as_ref().and_then(|record| record.state.manifest());
        let manifest = next(old)?;
        if Some(&manifest) == old {
            return Ok(manifest);
        }
        let wire = manifest.sign(key)?;
        let state = match record {
            None => ResourceState::new(identity, *path_hash, &wire, clock)?,
            Some(Record { mut state, .. }) => {
                state.update(&wire, clock)?;
                state
            }
        };
        self.save((&identity, path_hash), &Record { state, wire })?;
        Ok(manifest)
    }

    /// Удаляет файлы, на которые не ссылается ни один манифест, и остатки
    /// прерванных публикаций. Замок уже взят.
    fn prune(&self) -> Result<()> {
        let mut used = Vec::new();
        for entry in fs::read_dir(self.dir.join("resources"))? {
            let path = entry?.path();
            if path.extension().is_some() {
                continue;
            }
            // Повреждённая запись — ошибка: файл, на который она ссылалась,
            // удалять нельзя.
            let record = self.record(&path)?;
            let manifest = record.as_ref().and_then(|record| record.state.manifest());
            if let Some(published) = manifest.and_then(|manifest| manifest.published.as_ref()) {
                used.push(self.path("content", &published.content.merkle_root));
            }
        }
        for entry in fs::read_dir(self.dir.join("content"))? {
            let path = entry?.path();
            if !used.contains(&path) {
                fs::remove_file(path)?;
            }
        }
        for entry in fs::read_dir(self.dir.join("parts"))? {
            remove_unlocked(&entry?.path())?;
        }
        Ok(())
    }

    // --------------------------------------------------------- содержимое

    /// Записывает файл во временный и считает его адрес. Возвращает его запертым.
    fn import(&self, mut file: impl Read, mime: &str) -> Result<(File, PathBuf, Published)> {
        let id: [u8; 32] = *random().map_err(ResourceError::from)?;
        let path = self.path("parts", &id);
        // Под замком каталога: чужой `prune` не застанет файл незапертым.
        let lock = self.lock()?;
        let part = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)?;
        part.lock()?;
        drop(lock);

        let mut import = || {
            let mut part = BufWriter::new(&part);
            let (mut leaves, mut hasher, mut size) = (Vec::new(), ContentHasher::new(), 0);
            let mut chunk = Vec::with_capacity(CHUNK_SIZE as usize);
            loop {
                chunk.clear();
                (&mut file).take(CHUNK).read_to_end(&mut chunk)?;
                if chunk.is_empty() {
                    break;
                }
                size += chunk.len() as u64;
                if oversized(size) {
                    return Err(ResourceError::Malformed("content_size over 1 TiB").into());
                }
                leaves.push(merkle_leaf(&chunk));
                hasher.update(&chunk);
                part.write_all(&chunk)?;
            }
            let merkle_root = write_tree(&mut part, leaves, mime, size)?
                .ok_or(ResourceError::Malformed("empty content"))?;
            part.flush()?;
            part.get_ref().sync_all()?;
            Ok(Published {
                content_hash: hasher.finish(),
                content: Content {
                    size,
                    merkle_root,
                    mime: mime.to_owned(),
                },
            })
        };
        match import() {
            Ok(published) => Ok((part, path, published)),
            Err(error) => {
                let _ = fs::remove_file(&path);
                Err(error)
            }
        }
    }

    /// Файл, все чанки которого уже на месте.
    pub fn content(&self, merkle_root: &Hash) -> Result<Option<Stored>> {
        match found(File::open(self.path("content", merkle_root)))? {
            Some(file) => Stored::open(file, merkle_root).map(Some),
            None => Ok(None),
        }
    }

    /// Начинает или продолжает загрузку файла `content`.
    ///
    /// Уже скачанные чанки хэшируются заново. Если есть список листьев, они
    /// сверяются с ним, а без него решит [`Partial::finish`].
    pub fn download(&self, content: &Content, leaves: Option<&[Hash]>) -> Result<Partial> {
        let lock = self.lock()?;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(self.path("parts", &content.merkle_root))?;
        match file.try_lock() {
            Ok(()) => drop(lock),
            Err(TryLockError::WouldBlock) => return Err(StoreError::Busy),
            Err(TryLockError::Error(error)) => return Err(error.into()),
        }
        let mut part = Partial {
            store: self.clone(),
            file,
            content: content.clone(),
            leaves: Vec::new(),
            hasher: ContentHasher::new(),
        };
        let full = part.file.metadata()?.len().min(content.size) / CHUNK;
        part.file.seek(SeekFrom::Start(0))?;
        let mut chunk = vec![0; CHUNK_SIZE as usize];
        for index in 0..full as usize {
            part.file.read_exact(&mut chunk)?;
            let leaf = merkle_leaf(&chunk);
            if leaves.is_some_and(|leaves| leaves.get(index) != Some(&leaf)) {
                break;
            }
            part.hasher.update(&chunk);
            part.leaves.push(leaf);
        }
        let end = part.leaves.len() as u64 * CHUNK;
        part.file.set_len(end)?;
        part.file.seek(SeekFrom::Start(end))?;
        Ok(part)
    }

    /// Удаляет файл, например повреждённый.
    pub fn remove(&self, merkle_root: &Hash) -> io::Result<()> {
        let _lock = self.lock()?;
        found(fs::remove_file(self.path("content", merkle_root))).map(|_| ())
    }

    /// Отмечает файл как только что открытый, чтобы [`trim`](Self::trim) удалил
    /// его последним.
    pub fn touch(&self, merkle_root: &Hash) -> io::Result<()> {
        let path = self.path("content", merkle_root);
        let file = OpenOptions::new().write(true).open(path)?;
        file.set_modified(SystemTime::now())
    }

    /// Удаляет самые давние файлы и загрузки, пока всё вместе не уложится в
    /// `limit` байт (§5.6). Watermark остаются. Только для скачанного: своё
    /// хранилище потеряло бы страницы.
    pub fn trim(&self, limit: u64) -> Result<()> {
        let _lock = self.lock()?;
        let mut files = Vec::new();
        for kind in ["content", "parts"] {
            for entry in fs::read_dir(self.dir.join(kind))? {
                let entry = entry?;
                let metadata = entry.metadata()?;
                files.push((metadata.modified()?, metadata.len(), entry.path()));
            }
        }
        files.sort_by_key(|(modified, ..)| Reverse(*modified));
        let mut total = 0u64;
        for (_, len, path) in files {
            total += len;
            if total > limit {
                total -= len;
                remove_unlocked(&path)?;
            }
        }
        Ok(())
    }
}

// ------------------------------------------------------------ готовый файл

/// Файл вместе с деревом Меркла.
#[derive(Debug)]
pub struct Stored {
    file: File,
    content: Content,
}

impl Stored {
    fn open(mut file: File, merkle_root: &Hash) -> Result<Self> {
        let damaged = |_| StoreError::Corrupt("content file");
        let len = file.metadata()?.len();
        let tail = len.checked_sub(TRAILER).ok_or(()).map_err(damaged)?;
        let mut trailer = [0; TRAILER as usize];
        read_at(&mut file, tail, &mut trailer)?;
        let (size, mime_len) = trailer.split_at(8);
        let size = u64::from_be_bytes(size.try_into().expect("8 bytes"));
        let mime_len = u16::from_be_bytes(mime_len.try_into().expect("2 bytes"));
        let content = Content {
            size,
            merkle_root: *merkle_root,
            mime: String::new(),
        };
        let expected = (1..=MAX_CONTENT_SIZE).contains(&size).then(|| {
            let nodes: u64 = levels(content.chunk_count()).sum();
            size + nodes * 32 + u64::from(mime_len)
        });
        if expected != Some(tail) || usize::from(mime_len) > MAX_MIME_SIZE {
            return Err(damaged(()));
        }
        let mut mime = vec![0; mime_len.into()];
        read_at(&mut file, tail - u64::from(mime_len), &mut mime)?;
        let mime = String::from_utf8(mime).map_err(|_| damaged(()))?;
        let content = Content { mime, ..content };
        Ok(Self { file, content })
    }

    /// `mime` — тот, под которым файл сохранили первым.
    pub fn content(&self) -> &Content {
        &self.content
    }

    /// Чанк и его Merkle proof. Всё, что прочитано с диска, сверяется с адресом
    /// файла. `None`, если чанка с таким номером нет.
    pub fn chunk(&mut self, index: u32) -> Result<Option<(Vec<u8>, Vec<Hash>)>> {
        let Some(len) = self.content.chunk_len(index) else {
            return Ok(None);
        };
        let mut chunk = vec![0; len];
        read_at(&mut self.file, u64::from(index) * CHUNK, &mut chunk)?;

        let mut proof = Vec::new();
        let (mut level, mut i) = (self.content.size, u64::from(index));
        for nodes in levels(self.content.chunk_count()) {
            if i ^ 1 < nodes {
                proof.push([0; 32]);
                let sibling = proof.last_mut().expect("just pushed");
                read_at(&mut self.file, level + (i ^ 1) * 32, sibling)?;
            }
            level += nodes * 32;
            i /= 2;
        }
        let (leaf, count) = (merkle_leaf(&chunk), self.content.chunk_count() as u32);
        let root = &self.content.merkle_root;
        if !verify_merkle_proof(&leaf, index, count, &proof, root) {
            return Err(StoreError::Corrupt("content does not match its address"));
        }
        Ok(Some((chunk, proof)))
    }

    /// `IMMUTABLE_MANIFEST` для ответа на `GET_RESOURCE`.
    pub fn manifest(&mut self) -> Result<ImmutableManifest> {
        let count = self.content.chunk_count() as usize;
        let mut leaves = None;
        if count <= MAX_CHUNKS_INLINE {
            let mut list = vec![[0; 32]; count];
            read_at(&mut self.file, self.content.size, list.as_flattened_mut())?;
            leaves = Some(list);
        }
        Ok(ImmutableManifest {
            content: self.content.clone(),
            leaves,
        })
    }

    /// Пишет весь файл, проверяя каждый чанк.
    pub fn copy_to(&mut self, mut out: impl Write) -> Result<()> {
        for index in 0..self.content.chunk_count() as u32 {
            let (chunk, _) = self.chunk(index)?.expect("index < chunk_count");
            out.write_all(&chunk)?;
        }
        out.flush()?;
        Ok(())
    }
}

// ------------------------------------------------------------ загрузка

/// Файл, который ещё скачивается. Если его бросить, начало останется на диске, и
/// [`Store::download`] продолжит с того же места.
pub struct Partial {
    store: Store,
    /// Заперт, пока жив этот объект.
    file: File,
    content: Content,
    leaves: Vec<Hash>,
    hasher: ContentHasher,
}

impl Partial {
    /// Номер чанка, который нужен следующим.
    pub fn next_index(&self) -> u32 {
        self.leaves.len() as u32
    }

    /// Дописывает следующий чанк. `chunk` уже сверен с деревом, `leaf` — его хэш.
    pub fn push(&mut self, chunk: &[u8], leaf: Hash) -> io::Result<()> {
        self.file.write_all(chunk)?;
        self.hasher.update(chunk);
        self.leaves.push(leaf);
        Ok(())
    }

    /// Сверяет весь файл с адресом и кладёт его к готовым. `content_hash` — из
    /// `RESOURCE_MANIFEST`, если он есть.
    ///
    /// Если что-то не сошлось, начало файла удаляется: дописывать его бесполезно.
    pub fn finish(self, content_hash: Option<&Hash>) -> Result<Stored> {
        let Self {
            store,
            file,
            content,
            leaves,
            hasher,
        } = self;
        let part = store.path("parts", &content.merkle_root);
        let mut out = BufWriter::new(&file);
        let root = write_tree(&mut out, leaves, &content.mime, content.size)?;
        out.flush()?;
        drop(out);
        let error = if !root.is_some_and(|root| ct_eq(&root, &content.merkle_root)) {
            Some(ResourceError::MerkleMismatch)
        } else if content_hash.is_some_and(|hash| !ct_eq(hash, &hasher.finish())) {
            Some(ResourceError::Malformed("content_hash does not match"))
        } else {
            None
        };
        if let Some(error) = error {
            fs::remove_file(part)?;
            return Err(error.into());
        }
        file.sync_all()?;

        // Замок каталога держится, пока файл не отперт: иначе другой процесс
        // открыл бы его как недокачанный и обрезал бы уже готовый.
        let path = store.path("content", &content.merkle_root);
        let lock = store.lock()?;
        rename(&part, &path)?;
        drop(file);
        drop(lock);
        Stored::open(File::open(path)?, &content.merkle_root)
    }
}

// ------------------------------------------------------------ помощники

/// Сколько узлов на каждом уровне дерева, от листьев до корня.
fn levels(chunk_count: u64) -> impl Iterator<Item = u64> {
    std::iter::successors(Some(chunk_count), |&n| (n > 1).then(|| n.div_ceil(2)))
}

/// Граница §5.4: ровно 1 TiB ещё помещается, байт сверх — нет. Отдельный
/// предикат, чтобы границу можно было проверить без терабайта на диске.
fn oversized(size: u64) -> bool {
    size > MAX_CONTENT_SIZE
}

/// Дописывает к данным дерево и описание. Возвращает корень, если листья есть.
fn write_tree(
    out: &mut impl Write,
    leaves: Vec<Hash>,
    mime: &str,
    size: u64,
) -> Result<Option<Hash>> {
    if mime.is_empty() || mime.len() > MAX_MIME_SIZE {
        return Err(ResourceError::Malformed("mime length is not 1..=255").into());
    }
    let mut level = leaves;
    out.write_all(level.as_flattened())?;
    while level.len() > 1 {
        level = merkle_parents(&level);
        out.write_all(level.as_flattened())?;
    }
    out.write_all(mime.as_bytes())?;
    out.write_all(&size.to_be_bytes())?;
    out.write_all(&(mime.len() as u16).to_be_bytes())?;
    Ok(level.first().copied())
}

fn read_at(file: &mut File, offset: u64, out: &mut [u8]) -> io::Result<()> {
    file.seek(SeekFrom::Start(offset))?;
    file.read_exact(out)
}

/// Отсутствие файла — не ошибка.
fn found<T>(result: io::Result<T>) -> io::Result<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

/// Удаляет файл, если с ним никто не работает.
fn remove_unlocked(path: &Path) -> io::Result<()> {
    let file = File::open(path)?;
    match file.try_lock() {
        Ok(()) => fs::remove_file(path),
        Err(TryLockError::WouldBlock) => Ok(()),
        Err(TryLockError::Error(error)) => Err(error),
    }
}

/// Заменяет файл целиком: после сбоя на диске либо старая версия, либо новая.
/// Два процесса не должны писать один файл одновременно.
pub fn write_atomically(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let temporary = path.with_extension("new");
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(&temporary)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    rename(&temporary, path)
}

/// После возврата замена переживёт и отключение питания.
fn rename(from: &Path, to: &Path) -> io::Result<()> {
    fs::rename(from, to)?;
    #[cfg(unix)]
    File::open(to.parent().unwrap_or(Path::new(".")))?.sync_all()?;
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests;
