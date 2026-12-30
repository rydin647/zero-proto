// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 rydin647

use std::sync::Barrier;
use std::thread;
use std::time::Duration;

use super::*;
use crate::chain::MIN_PLAUSIBLE_TIME;
use crate::crypto::{content_hash, merkle_root, path_hash};

const T0: u64 = MIN_PLAUSIBLE_TIME;
const NOW: Clock = Clock::Trusted(T0 + 1000);
const ZT: &str = "text/zerotext";

/// Каталог, который исчезает вместе с тестом.
pub(crate) struct TempDir(pub PathBuf);

impl TempDir {
    pub(crate) fn new() -> Self {
        let name = bs58::encode(&random::<16>().unwrap()[..]).into_string();
        Self(std::env::temp_dir().join(format!("zero-test-{name}")))
    }

    pub(crate) fn store(&self) -> Store {
        Store::open(&self.0).unwrap()
    }

    fn files(&self, kind: &str) -> usize {
        fs::read_dir(self.0.join(kind)).unwrap().count()
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn key() -> IdentityKey {
    IdentityKey::from_seed(&[0xA1; 32])
}

/// `size` байт, в которых все чанки разные.
pub(crate) fn sample(size: usize) -> Vec<u8> {
    (0..size).map(|i| (i % 251 + i / 262_144) as u8).collect()
}

fn publish(store: &Store, path: &str, file: &[u8], now: u64) -> Result<ResourceManifest> {
    store.publish(&key(), &path_hash(path), file, ZT, now)
}

fn read(store: &Store, root: &Hash) -> Vec<u8> {
    let mut out = Vec::new();
    let stored = store.content(root).unwrap();
    stored.unwrap().copy_to(&mut out).unwrap();
    out
}

fn wire(store: &Store, path: &str) -> Vec<u8> {
    let identity = key().public();
    let wire = store.manifest(identity.as_bytes(), &path_hash(path));
    wire.unwrap().unwrap()
}

fn describe(file: &[u8]) -> (Content, Vec<Hash>) {
    let leaves = file.chunks(CHUNK_SIZE as usize).map(merkle_leaf).collect();
    (Published::new(file, ZT).unwrap().content, leaves)
}

fn chain_error(error: ChainError) -> impl Fn(&StoreError) -> bool {
    move |e| matches!(e, StoreError::Resource(ResourceError::Chain(e)) if *e == error)
}

#[test]
fn published_file_comes_back_with_proofs() {
    let dir = TempDir::new();
    let store = dir.store();
    let chunk = CHUNK_SIZE as usize;
    for size in [1, 8, chunk - 1, chunk, chunk + 1, 3 * chunk, 5 * chunk + 7] {
        let file = sample(size);
        let manifest = publish(&store, "page", &file, T0).unwrap();
        let published = manifest.published.unwrap();
        // Потоковый подсчёт совпал с подсчётом в памяти.
        assert_eq!(published, Published::new(&file, ZT).unwrap());

        let root = published.content.merkle_root;
        assert_eq!(read(&store, &root), file);
        let mut stored = store.content(&root).unwrap().unwrap();
        assert_eq!(stored.content(), &published.content);
        let count = published.content.chunk_count() as u32;
        for index in 0..count {
            let (data, proof) = stored.chunk(index).unwrap().unwrap();
            let start = index as usize * chunk;
            assert_eq!(data, file[start..size.min(start + chunk)]);
            let leaf = merkle_leaf(&data);
            assert!(verify_merkle_proof(&leaf, index, count, &proof, &root));
        }
        assert!(stored.chunk(count).unwrap().is_none());
        assert!(stored.chunk(u32::MAX).unwrap().is_none());

        let expected = ImmutableManifest::new(&file, ZT).unwrap();
        assert_eq!(stored.manifest().unwrap(), expected);
        // Прежняя версия файла больше не нужна.
        assert_eq!((dir.files("content"), dir.files("parts")), (1, 0));
    }
}

/// Больше 256 чанков: список листьев в манифест уже не входит.
#[test]
fn large_file_has_no_list() {
    let dir = TempDir::new();
    let store = dir.store();
    for (chunks, listed) in [(256u64, true), (257, false)] {
        let file = io::repeat(7).take(chunks * CHUNK);
        let manifest = store.publish(&key(), &[1; 32], file, ZT, T0).unwrap();
        let root = manifest.published.unwrap().content.merkle_root;
        let mut stored = store.content(&root).unwrap().unwrap();
        let manifest = stored.manifest().unwrap();
        assert_eq!(manifest.leaves.is_some(), listed);
        manifest.serialize().unwrap();
        for index in [0, 128, 255, chunks as u32 - 1] {
            assert!(stored.chunk(index).unwrap().is_some());
        }
    }
}

#[test]
fn bad_input_publishes_nothing() {
    let dir = TempDir::new();
    let store = dir.store();
    assert!(publish(&store, "page", b"", T0).is_err());
    let long = "x".repeat(256);
    for mime in ["", &long] {
        let result = store.publish(&key(), &[1; 32], &b"a"[..], mime, T0);
        assert!(matches!(result, Err(StoreError::Resource(_))));
    }
    struct Broken;
    impl Read for Broken {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other("disk"))
        }
    }
    let result = store.publish(&key(), &[1; 32], b"abc".chain(Broken), ZT, T0);
    assert!(matches!(result, Err(StoreError::Io(_))));
    for kind in ["resources", "content", "parts"] {
        assert_eq!(dir.files(kind), 0, "{kind}");
    }
}

#[test]
fn versions_form_a_chain() {
    let (dir, reader) = (TempDir::new(), TempDir::new());
    let (store, reader) = (dir.store(), reader.store());
    let (identity, path) = (key().public(), path_hash("page"));
    assert!(store
        .manifest(identity.as_bytes(), &path)
        .unwrap()
        .is_none());

    let first = publish(&store, "page", b"one", T0).unwrap();
    assert_eq!(first.sequence, 1);
    let first_wire = wire(&store, "page");
    let accept = |wire: &[u8]| reader.accept(&identity, &path, wire, NOW);
    assert_eq!(accept(&first_wire).unwrap().1, Update::Accepted);
    assert_eq!(accept(&first_wire).unwrap().1, Update::Unchanged);

    // То же содержимое новой версии не создаёт.
    assert_eq!(publish(&store, "page", b"one", T0 + 5).unwrap(), first);
    assert_eq!(wire(&store, "page"), first_wire);

    // Другой MIME — это уже другая страница.
    let plain = store.publish(&key(), &path, &b"one"[..], "text/plain", T0 + 6);
    assert_eq!(plain.unwrap().sequence, 2);
    assert_eq!(accept(&wire(&store, "page")).unwrap().1, Update::Accepted);

    // Читатель пропустил третью версию.
    publish(&store, "page", b"three", T0 + 7).unwrap();
    let third = wire(&store, "page");
    publish(&store, "page", b"four", T0 + 8).unwrap();
    let (state, update) = accept(&wire(&store, "page")).unwrap();
    assert_eq!(update, Update::AcceptedOverGap);
    assert!(state.watermark().gap.is_some());
    let served = |store: &Store| store.manifest(identity.as_bytes(), &path).unwrap().unwrap();
    // Старая версия закрывает разрыв, но не заменяет новую.
    let (state, update) = accept(&third).unwrap();
    assert_eq!(update, Update::GapClosed);
    assert!(state.watermark().gap.is_none());
    assert_eq!(state.manifest().unwrap().sequence, 4);
    assert_eq!(served(&reader), wire(&store, "page"));
    let (state, _) = accept(&wire(&store, "page")).unwrap();
    assert!(state.watermark().gap.is_none());

    // Откат не пройдёт и после перезапуска: хранилище каждый раз читает диск.
    let error = accept(&first_wire).unwrap_err();
    let stale = ChainError::Stale {
        known: 4,
        received: 1,
    };
    assert!(chain_error(stale)(&error), "{error:?}");
}

#[test]
fn deleted_page_leaves_a_tombstone() {
    let dir = TempDir::new();
    let store = dir.store();
    let path = path_hash("a");
    assert!(store.unpublish(&key(), &path, T0).unwrap().is_none());
    let root = publish(&store, "a", b"text", T0).unwrap().published;
    let root = root.unwrap().content.merkle_root;
    publish(&store, "b", b"text", T0).unwrap();
    publish(&store, "c", b"other", T0).unwrap();

    let tombstone = store.unpublish(&key(), &path, T0 + 1).unwrap().unwrap();
    assert_eq!((tombstone.sequence, tombstone.published.clone()), (2, None));
    let again = store.unpublish(&key(), &path, T0 + 2).unwrap().unwrap();
    assert_eq!(again, tombstone);
    // Файл ещё нужен странице `b`.
    assert_eq!(read(&store, &root), b"text");
    store.unpublish(&key(), &path_hash("b"), T0 + 1).unwrap();
    assert!(store.content(&root).unwrap().is_none());
    assert_eq!(dir.files("content"), 1);

    let reader = TempDir::new();
    let (state, _) = reader
        .store()
        .accept(&key().public(), &path, &wire(&store, "a"), NOW)
        .unwrap();
    assert_eq!(state.current(NOW), Err(ResourceError::Deleted));
    assert_eq!(publish(&store, "a", b"back", T0 + 3).unwrap().sequence, 3);
}

/// Форк запоминается на диске, и такой манифест больше не раздаётся.
#[test]
fn fork_is_remembered() {
    let (one, two, reader) = (TempDir::new(), TempDir::new(), TempDir::new());
    publish(&one.store(), "p", b"one", T0).unwrap();
    publish(&two.store(), "p", b"two", T0).unwrap();
    let (identity, path) = (key().public(), path_hash("p"));
    let accept = |store: Store| {
        let wire = wire(&store, "p");
        reader.store().accept(&identity, &path, &wire, NOW)
    };
    let forked = chain_error(ChainError::ForkDetected);
    accept(one.store()).unwrap();
    assert!(forked(&accept(two.store()).unwrap_err()));
    assert!(forked(&accept(one.store()).unwrap_err()));
    let served = reader.store().manifest(identity.as_bytes(), &path);
    assert!(forked(&served.unwrap_err()));
    // Подписать следующую версию поверх форка тоже нельзя.
    assert!(forked(
        &publish(&reader.store(), "p", b"x", T0).unwrap_err()
    ));
}

/// Чужая подпись и чужой путь не оставляют следов.
#[test]
fn rejected_manifest_is_not_stored() {
    let (dir, reader) = (TempDir::new(), TempDir::new());
    publish(&dir.store(), "p", b"one", T0).unwrap();
    let mut bytes = wire(&dir.store(), "p");
    let (identity, path) = (key().public(), path_hash("p"));
    let store = reader.store();
    assert!(store.accept(&identity, &[0; 32], &bytes, NOW).is_err());
    *bytes.last_mut().unwrap() ^= 1;
    assert!(store.accept(&identity, &path, &bytes, NOW).is_err());
    assert_eq!(reader.files("resources"), 0);
}

/// Испорченная запись — ошибка, а не «страницы ещё не было».
#[test]
fn damaged_record_is_never_replaced() {
    let dir = TempDir::new();
    let store = dir.store();
    publish(&store, "p", b"one", T0).unwrap();
    let wire = wire(&store, "p");
    let path = fs::read_dir(dir.0.join("resources")).unwrap();
    let path = path.into_iter().next().unwrap().unwrap().path();
    let good = fs::read(&path).unwrap();
    for at in [0, 40, 65, 70, 90, good.len() - 1] {
        let mut bad = good.clone();
        bad[at] ^= 1;
        for bad in [&bad[..], &good[..at]] {
            fs::write(&path, bad).unwrap();
            let (identity, hash) = (key().public(), path_hash("p"));
            let corrupt = |error| matches!(error, StoreError::Corrupt(_));
            assert!(
                corrupt(publish(&store, "p", b"two", T0).unwrap_err()),
                "{at}"
            );
            let accepted = store.accept(&identity, &hash, &wire, NOW);
            assert!(corrupt(accepted.unwrap_err()));
            assert_eq!(fs::read(&path).unwrap(), bad);
        }
    }
}

#[test]
fn damaged_content_is_noticed() {
    let dir = TempDir::new();
    let store = dir.store();
    let file = sample(3 * CHUNK_SIZE as usize);
    let published = publish(&store, "p", &file, T0).unwrap().published.unwrap();
    let root = published.content.merkle_root;
    let path = store.path("content", &root);
    let good = fs::read(&path).unwrap();
    let len = good.len();
    assert_eq!(len, file.len() + (3 + 2 + 1) * 32 + ZT.len() + 10);

    // Данные, лист и узел дерева.
    for (at, broken) in [
        (0, vec![0]),
        (file.len(), vec![1]),
        (file.len() + 3 * 32, vec![2]),
        (len - 1, vec![0, 1, 2]),
        (len - 5, vec![0, 1, 2]),
    ] {
        let mut bad = good.clone();
        bad[at] ^= 1;
        fs::write(&path, bad).unwrap();
        for index in broken {
            let chunk = store
                .content(&root)
                .and_then(|stored| stored.unwrap().chunk(index));
            assert!(matches!(chunk, Err(StoreError::Corrupt(_))), "{at} {index}");
        }
    }
    for cut in [0, 5, 10, len - 1] {
        fs::write(&path, &good[..cut]).unwrap();
        assert!(matches!(store.content(&root), Err(StoreError::Corrupt(_))));
    }
    // Хвост, у которого длина сходится, а числа невозможны.
    let long = vec![b'a'; MAX_MIME_SIZE + 1];
    for (size, body, mime) in [(0u64, &[][..], &b"a/b"[..]), (1, &[0; 33], &long)] {
        let mime_len = (mime.len() as u16).to_be_bytes();
        let bad = [body, mime, &size.to_be_bytes(), &mime_len].concat();
        fs::write(&path, bad).unwrap();
        assert!(matches!(store.content(&root), Err(StoreError::Corrupt(_))));
    }
    store.remove(&root).unwrap();
    store.remove(&root).unwrap();
    assert!(store.content(&root).unwrap().is_none());
}

#[test]
fn download_resumes_after_a_break() {
    let dir = TempDir::new();
    let store = dir.store();
    let chunk = CHUNK_SIZE as usize;
    let file = sample(3 * chunk + 5);
    let (content, leaves) = describe(&file);
    let chunks: Vec<_> = file.chunks(chunk).collect();
    let push = |part: &mut Partial, i: usize| part.push(chunks[i], leaves[i]).unwrap();

    let mut part = store.download(&content, None).unwrap();
    push(&mut part, 0);
    push(&mut part, 1);
    let busy = store.download(&content, None);
    assert!(matches!(busy, Err(StoreError::Busy)));
    drop(part);
    assert!(store.content(&content.merkle_root).unwrap().is_none());

    // Обрыв посреди третьего чанка.
    let path = store.path("parts", &content.merkle_root);
    let mut torn = OpenOptions::new().append(true).open(&path).unwrap();
    torn.write_all(&chunks[2][..100]).unwrap();
    let mut part = store.download(&content, None).unwrap();
    assert_eq!(part.next_index(), 2);
    push(&mut part, 2);
    push(&mut part, 3);
    drop(part);
    // Последний чанк неполный, его скачаем снова.
    let mut part = store.download(&content, Some(&leaves)).unwrap();
    assert_eq!(part.next_index(), 3);
    push(&mut part, 3);
    let hash = content_hash(&file);
    assert_eq!(part.finish(Some(&hash)).unwrap().content(), &content);
    assert_eq!(read(&store, &content.merkle_root), file);
    assert_eq!(dir.files("parts"), 0);
}

#[test]
fn damaged_download_starts_over() {
    let dir = TempDir::new();
    let store = dir.store();
    let chunk = CHUNK_SIZE as usize;
    let file = sample(3 * chunk);
    let (content, leaves) = describe(&file);
    let path = store.path("parts", &content.merkle_root);
    let mut bad = file.clone();
    bad[chunk] ^= 1;

    // Список листьев сразу показывает, где испорчено.
    fs::write(&path, &bad).unwrap();
    let mut part = store.download(&content, Some(&leaves)).unwrap();
    assert_eq!(part.next_index(), 1);
    for (data, leaf) in file.chunks(chunk).zip(&leaves).skip(1) {
        part.push(data, *leaf).unwrap();
    }
    part.finish(None).unwrap();
    assert_eq!(read(&store, &content.merkle_root), file);
    store.remove(&content.merkle_root).unwrap();

    // Без списка порча видна только в конце.
    fs::write(&path, &bad).unwrap();
    let part = store.download(&content, None).unwrap();
    assert_eq!(part.next_index(), 3);
    let error = part.finish(None).unwrap_err();
    let mismatch = matches!(error, StoreError::Resource(ResourceError::MerkleMismatch));
    assert!(mismatch, "{error:?}");
    assert_eq!(store.download(&content, None).unwrap().next_index(), 0);

    // Лишнее отбрасывается, даже если файл длиннее нужного.
    fs::write(&path, [&file[..], b"tail"].concat()).unwrap();
    let part = store.download(&content, None).unwrap();
    assert!(part.finish(Some(&[0; 32])).is_err());
    assert_eq!((dir.files("parts"), dir.files("content")), (0, 0));

    fs::write(&path, [&file[..], b"tail"].concat()).unwrap();
    let part = store.download(&content, None).unwrap();
    part.finish(None).unwrap();
    assert_eq!(read(&store, &content.merkle_root), file);
}

/// Для того же адреса раньше назвали больший размер: лишнее не мешает.
#[test]
fn download_shrinks_to_the_new_size() {
    let dir = TempDir::new();
    let store = dir.store();
    let chunk = CHUNK_SIZE as usize;
    let file = sample(chunk + 5);
    let (content, leaves) = describe(&file);
    let path = store.path("parts", &content.merkle_root);
    fs::write(&path, [&file[..], &[7; 3 * CHUNK_SIZE as usize]].concat()).unwrap();
    let mut part = store.download(&content, None).unwrap();
    assert_eq!(part.next_index(), 1);
    part.push(&file[chunk..], leaves[1]).unwrap();
    part.finish(None).unwrap();
    assert_eq!(read(&store, &content.merkle_root), file);
}

#[test]
fn publication_removes_leftovers() {
    let dir = TempDir::new();
    let store = dir.store();
    fs::write(dir.0.join("resources/x.tmp"), b"torn").unwrap();
    fs::write(dir.0.join("parts/x"), b"torn").unwrap();
    publish(&store, "p", b"data", T0).unwrap();
    assert_eq!((dir.files("content"), dir.files("parts")), (1, 0));
}

#[test]
fn trim_removes_the_oldest() {
    let dir = TempDir::new();
    let store = dir.store();
    let mut roots = Vec::new();
    for n in 0..3u8 {
        let file = vec![n; 1000];
        let (content, leaves) = describe(&file);
        let mut part = store.download(&content, None).unwrap();
        part.push(&file, leaves[0]).unwrap();
        part.finish(None).unwrap();
        let path = store.path("content", &content.merkle_root);
        let past = SystemTime::now() - Duration::from_secs(1000 - u64::from(n));
        let file = OpenOptions::new().write(true).open(path).unwrap();
        file.set_modified(past).unwrap();
        roots.push(content.merkle_root);
    }
    let one = 1000 + 32 + ZT.len() as u64 + 10;
    let present = || [0, 1, 2].map(|i| store.content(&roots[i]).unwrap().is_some());
    store.trim(3 * one).unwrap();
    assert_eq!(present(), [true; 3]);
    store.touch(&roots[0]).unwrap();
    store.trim(3 * one - 1).unwrap();
    assert_eq!(present(), [true, false, true]);
    store.trim(one).unwrap();
    assert_eq!(present(), [true, false, false]);

    // Слишком большой файл не тянет за собой более старые.
    let mut big = File::create(dir.0.join("content/big")).unwrap();
    big.write_all(&[0; 5000]).unwrap();
    let soon = SystemTime::now() + Duration::from_secs(1000);
    big.set_modified(soon).unwrap();
    store.trim(one).unwrap();
    assert_eq!(present(), [true, false, false]);
    assert_eq!(dir.files("content"), 1);

    // Загрузку, которая идёт прямо сейчас, вытеснение не трогает.
    let (content, _) = describe(b"new");
    let part = store.download(&content, None).unwrap();
    part.file.set_len(100).unwrap();
    store.trim(0).unwrap();
    assert_eq!((dir.files("content"), dir.files("parts")), (0, 1));
    drop(part);
    store.trim(0).unwrap();
    assert_eq!(dir.files("parts"), 0);
}

/// Две одновременные публикации не подписывают один `sequence`.
#[test]
fn concurrent_publications_do_not_fork() {
    let dir = TempDir::new();
    let barrier = Barrier::new(4);
    thread::scope(|scope| {
        for writer in 0..4u8 {
            let (store, barrier) = (dir.store(), &barrier);
            scope.spawn(move || {
                barrier.wait();
                for n in 0..10 {
                    publish(&store, "p", &[writer, n], T0).unwrap();
                    let own = [writer];
                    publish(&store, std::str::from_utf8(&own).unwrap(), &[n], T0).unwrap();
                }
            });
        }
    });
    let store = dir.store();
    let identity = key().public();
    let state = store.accept(&identity, &path_hash("p"), &wire(&store, "p"), NOW);
    let manifest = state.unwrap().0.manifest().unwrap().clone();
    assert_eq!(manifest.sequence, 40);
    let root = manifest.published.unwrap().content.merkle_root;
    assert_eq!(read(&store, &root).len(), 2);
    assert_eq!(dir.files("parts"), 0);
}

#[test]
fn levels_match_the_tree() {
    for count in 1..70 {
        let leaves: Vec<Hash> = (0..count).map(|n| [n as u8; 32]).collect();
        let mut tree = Vec::new();
        let root = write_tree(&mut tree, leaves.clone(), "m", 1).unwrap();
        assert_eq!(root, merkle_root(&leaves));
        let nodes: u64 = levels(count).sum();
        assert_eq!(tree.len() as u64, nodes * 32 + 1 + TRAILER);
    }
}

/// MIME ровно в пределе проходит публикацию и чтение с диска.
#[test]
fn mime_at_the_limit_roundtrips() {
    let dir = TempDir::new();
    let store = dir.store();
    let mime = "x".repeat(MAX_MIME_SIZE);
    let manifest = store
        .publish(&key(), &path_hash("p"), &b"data"[..], &mime, T0)
        .unwrap();
    let published = manifest.published.unwrap();
    assert_eq!(published.content.mime, mime);
    let stored = store
        .content(&published.content.merkle_root)
        .unwrap()
        .unwrap();
    assert_eq!(stored.content(), &published.content);
}

/// Граница §5.4 в `import`: байт сверх терабайта не проходит.
#[test]
fn one_tib_is_in_and_the_byte_after_is_out() {
    assert!(!oversized(0));
    assert!(!oversized(MAX_CONTENT_SIZE - 1));
    assert!(!oversized(MAX_CONTENT_SIZE));
    assert!(oversized(MAX_CONTENT_SIZE + 1));
    assert!(oversized(u64::MAX));
}

/// Файл размером ровно в пределе открывается, байт сверх отклоняется.
/// Файл разреженный: настоящие данные только в хвосте, места на диске
/// он не занимает.
#[test]
fn largest_size_opens_and_the_next_is_refused() {
    let dir = TempDir::new();
    let store = dir.store();
    let craft = |root: Hash, size: u64| {
        let nodes: u64 = levels(size.div_ceil(CHUNK)).sum();
        let mime = b"a/b";
        let tail = size + nodes * 32 + mime.len() as u64;
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(store.path("content", &root))
            .unwrap();
        file.set_len(tail + TRAILER).unwrap();
        file.seek(SeekFrom::Start(tail - mime.len() as u64))
            .unwrap();
        file.write_all(mime).unwrap();
        file.write_all(&size.to_be_bytes()).unwrap();
        file.write_all(&(mime.len() as u16).to_be_bytes()).unwrap();
    };
    craft([1; 32], MAX_CONTENT_SIZE);
    let stored = store.content(&[1; 32]).unwrap().unwrap();
    assert_eq!(stored.content().size, MAX_CONTENT_SIZE);
    assert_eq!(stored.content().mime, "a/b");
    craft([2; 32], MAX_CONTENT_SIZE + 1);
    assert!(matches!(
        store.content(&[2; 32]),
        Err(StoreError::Corrupt(_))
    ));
}

/// Записи с watermark показывают, что читал пользователь: файл закрыт.
#[cfg(unix)]
#[test]
fn manifest_record_is_private() {
    use std::os::unix::fs::PermissionsExt;
    let dir = TempDir::new();
    let store = dir.store();
    publish(&store, "p", b"one", T0).unwrap();
    let mut checked = 0;
    for entry in fs::read_dir(dir.0.join("resources")).unwrap() {
        let mode = entry.unwrap().metadata().unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        checked += 1;
    }
    assert_eq!(checked, 1);
}
