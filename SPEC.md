# zero:// Protocol Specification — v1.0.14

- **Document status:** v1.0.14 — not yet reviewed externally.
- **Date:** 2026-12-25
- **Editors:** rydin647 (https://github.com/rydin647)
- **Intended category:** Standards Track (informational)
- **Version:** v1.0.14 (wire protocol version 0x01)
- **Document license:** CC BY 4.0 — see `LICENSE-SPEC.md`.
- **Patent grant:** royalty-free for conforming implementations — see `LICENSE-SPEC.md`.

> **Открытая спецификация — для всех людей.**
> Copyright (c) 2026 rydin647.
> Эта спецификация открыта для всех: вы можете свободно её читать, изучать и писать любые совместимые клиенты и серверы на любых языках программирования. Запрещается только изменять текст этого официального документа и использовать имя `zero://` для несовместимых версий протокола.

---

## Abstract

`zero://` — децентрализованный P2P-протокол для публикации контента, обмена сообщениями и файлами без центральных серверов, DNS и CA. Адресация основана на публичных ключах Ed25519, транспорт — QUIC/TCP + mesh (Wi-Fi Direct, BLE), шифрование — Noise_XX + ChaCha20-Poly1305 / XChaCha20-Poly1305, контент — content-addressed через BLAKE3. Страницы описаны языком ZeroText (без исполняемого кода). Протокол рассчитан на реализацию одним разработчиком на Rust.

---

## 0. Conventions and Terminology

### 0.1. Keywords

MUST, MUST NOT, REQUIRED, SHALL, SHALL NOT, SHOULD, SHOULD NOT, RECOMMENDED, MAY, OPTIONAL — согласно RFC 2119.

### 0.2. Notation

- u8, u16, u32, u64 — целые без знака; в wire-format — big-endian (BE), если не указано иное.
- `||` — конкатенация байт.
- `BLAKE3(x)` — 32-байтовый хэш.
- `Ed25519.Sign(k, m)`, `Ed25519.Verify(pk, m, sig)` — RFC 8032.
- `X25519(priv, pub)` — RFC 7748.
- `XChaCha20-Poly1305.Seal(k, n, p, aad)` — RFC draft-irtf-cfrg-xchacha.
- `HKDF(salt, ikm, info, len)` — RFC 5869, SHA-256.
- `be32(x)` — 4-байтовое big-endian представление x.
- Base58BTC — Bitcoin-алфавит: `123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz` (без 0, O, I, l).

### 0.3. Domain separators (v1.0, полный список)

| Контекст | Префикс |
|---|---|
| AEAD key derivation (HKDF info) | `zero-v1-aead\0` |
| Chunk DHT-ключ | `zero-v1-chunk\0` |
| Content hash | `zero-v1-content\0` |
| Device cert | `zero-v1-device\0` |
| DHT-запись | `zero-v1-dht\0` |
| Fragment hash | `zero-v1-frag\0` |
| Фрейм | `zero-v1-frame\0` |
| `IDENTITY_MANIFEST` | `zero-v1-idman\0` |
| Merkle leaf | `zero-v1-leaf\0` |
| `RESOURCE_MANIFEST` | `zero-v1-manifest\0` |
| Merkle node | `zero-v1-node\0` |
| Noise prologue | `zero-v1-noise\0` |
| Path hash | `zero-v1-path\0` |
| Peer DHT-ключ | `zero-v1-peer\0` |
| `previous_manifest_hash` | `zero-v1-prev\0` |
| Provider DHT-ключ | `zero-v1-provider\0` |
| Relay DHT-ключ | `zero-v1-relay\0` |
| Sender hint (фрагменты) | `zero-v1-sender\0` |
| Mailbox AAD | `zero-v1-mailbox\0` |

**Правило:** ни один криптографический объект v1.0 не подписывается/хэшируется без явного доменного префикса. Это исключает cross-protocol replay.

### 0.4. Constants

| Имя | Значение |
|---|---|
| `PROTOCOL_VERSION` | `0x01` |
| `HELLO_MIN_VERSION` | 1 |
| `HELLO_MAX_VERSION` | 1 |
| `FEATURE_PARALLEL_STREAMS` | бит 0 (`0x01`) в `features` HELLO |
| `FEATURE_PUSH_SUBSCRIBE` | бит 1 (`0x02`) в `features` HELLO |
| `MAX_STREAMS_PER_CONNECTION` | 8 |
| `HEADER_SIZE` | 16 |
| `SIGNATURE_SIZE` | 64 |
| `MAX_PAYLOAD_LENGTH` | 16 777 216 (16 MiB) |
| `CHUNK_SIZE` | 262 144 (256 KiB) |
| `MAX_PATH_LENGTH` | 1024 |
| `MAX_CHUNKS_INLINE` | 256 |
| `MAX_PROOF_SIBLINGS` | 22 |
| `MAX_CONTENT_SIZE` | 1 099 511 627 776 (1 TiB) |
| `MAX_TAGS` | 16 |
| `MAX_TAG_SIZE` | 64 |
| `MAX_DEVICES_PER_IDENTITY` | 16 |
| `MAX_REVOKED_PER_IDENTITY` | 32 |
| `MAX_DEVICE_CERT_LIFETIME` | 15 552 000 (180 дней) |
| `IDENTITY_MANIFEST_TTL` | 86 400 (24 ч) |
| `TOMBSTONE_TTL` | 2 592 000 (30 дней) |
| `PROVIDER_LIST_TTL` | 3600 (1 ч) |
| `PEER_ADDR_TTL` | 300 (5 мин) |
| `NEGATIVE_CACHE_TTL` | 300 (5 мин) |
| `MAILBOX_MAX_TTL` | 259 200 (72 ч) |
| `SEQ_WINDOW` | 1024 |
| `TTL_MAX_MESH` | 15 |
| `MAX_MESH_WIFI_FRAME` | 1400 (размер на проводе, включая nonce и Noise-тег) |
| `MAX_MESH_BLE_FRAME` | 512 (размер на проводе, включая nonce и Noise-тег) |
| `NOISE_NONCE_SIZE` | 8 (явный nonce, только mesh) |
| `NOISE_TAG_SIZE` | 16 |
| `FRAGMENT_META_SIZE` | 36 |
| `MAX_MESH_WIFI_FRAG_DATA` | 1324 (= 1400 − 16 − 36 − 8 − 16) |
| `MAX_MESH_BLE_FRAG_DATA` | 436 (= 512 − 16 − 36 − 8 − 16) |
| `DEDUP_CACHE_SIZE` | 8192 |
| `DEDUP_TTL` | 120 (сек) |
| `RELAY_RATE_MAX` | 1 048 576 (1 MiB/s) |
| `RELAY_FPS_MAX` | 100 |
| `MAX_NOISE_MESSAGE` | 65 535 (с Noise-тегом) |
| `HANDSHAKE_TIMEOUT` | 10 (сек) |
| `FRAME_TIMEOUT` | 30 (сек) |
| `KEEPALIVE_INTERVAL` | 30 (сек) |
| `SESSION_TIMEOUT` | 90 (сек) |
| `QUIC_HEAD_START` | 500 (мс) |
| `MAX_ZEROTEXT_INLINE` | 1 048 576 (1 MiB) |
| `MAX_DECOMPRESSED_SIZE` | 16 777 216 (16 MiB) |
| `COMPRESSION_MIN_SIZE` | 128 |

---

## 1. Introduction & Design Principles

### 1.1. Три принципа

1. Zero Overhead — фиксированный 16-байтовый заголовок, никаких текстовых метаданных в wire-формате.
2. Zero Centralization — нет DNS, нет CA, нет центральных серверов. Bootstrap-источники дают только адреса; доверие всегда криптографическое.
3. Zero Trust — каждый байт контента верифицируется Ed25519-подписью (публичные данные) или AEAD-тегом (приватные). Транспорт аутентифицируется Noise_XX.

### 1.2. Scope of v1.0

В v1.0 входит: identity/key management, DHT (Kademlia), ресурсы (mutable + immutable), мессенджер (приватные сообщения + лента), mailbox (72-часовое хранение), файлы/чанки, ZeroText, mesh (Wi-Fi + BLE control-only), QUIC/TCP транспорт, relay.

Вне scope v1.0 (см. §11): push-подписки, параллельные QUIC streams, классификация NAT, Bridge-to-Web, HELLO-negotiation, in-message Ed25519 подпись, таблицы/LaTeX в ZeroText.

### 1.3. Threat model (кратко)

| Угроза | Митигация |
|---|---|
| Пассивный eavesdropper | Noise_XX (X25519 + ChaCha20-Poly1305), forward secrecy |
| MITM на bootstrap/DNS | Ed25519 identity cert после handshake |
| Replay фреймов | SEQ + окно 1024 + session nonce Noise |
| Replay контента | подпись Ed25519 (публичное) / AEAD tag (приватное) |
| Tampering заголовка приватного фрейма | AAD в XChaCha20-Poly1305 |
| Tampering TTL/`MESH_TRANSIT` | TTL и `MESH_TRANSIT` не входят в подпись; изменения не меняют контент |
| Sybil / eclipse | bootstrap из нескольких источников; DHT-поиск идёт по Kademlia-ключам, не по identity |
| DoS на relay | rate limit 1 MiB/s + 100 fps per peer; Noise-аутентификация |
| Zip-bomb в Zstd | `MAX_DECOMPRESSED_SIZE=16 MiB` |
| CRIME/BREACH | сжатие запрещено для приватных сообщений с внешними вставками |
| Fork manifest | strict reject COMPROMISED при равном sequence |
| BLE junk | дедуп по `frame_hash` до реассемблирования |
| Mailbox flood | `MAX_MAILBOX_TTL=72h`, квоты на узел, `delete_after_delivery` |

---

## 2. Protocol Overview

```text
┌─────────────────────────────────────────────────────────────┐
│  Application: ZeroText browser / messenger / file sharer     │
├─────────────────────────────────────────────────────────────┤
│  §5 Commands: 21 TYPE, PAYLOAD-схемы, ошибки                 │
├─────────────────────────────────────────────────────────────┤
│  §4 Frame: 16B header + PAYLOAD + opt 64B SIGNATURE          │
│           Ed25519 | XChaCha20-Poly1305 | Zstd                │
├─────────────────────────────────────────────────────────────┤
│  §3 Identity & Keys: Ed25519 id → X25519 device cert         │
│           IDENTITY_MANIFEST (DHT, подписан)                  │
├─────────────────────────────────────────────────────────────┤
│  §6 Transport: QUIC | TCP | Mesh-WiFi | Mesh-BLE             │
│           Noise_XX handshake, Kademlia DHT, relay            │
└─────────────────────────────────────────────────────────────┘
```

**Ключевые решения:**

- Два слоя подписи. Транспортный (Noise_XX, device X25519) и контентный (Ed25519 identity). Они независимы.
- Два класса ресурсов. Mutable (path + identity → manifest) и immutable (BLAKE3-адрес).
- Merkle-дерево едино для 1 байта и для 1 ТБ: `merkle_root = leaf_0` при одном чанке.
- Заголовок инвариантен к mesh-транзиту — TTL и `MESH_TRANSIT` не входят в подпись.

---

## 3. Identity & Keys

### 3.1. Address

Адрес = Ed25519 public key (32 байта). В URI — Base58BTC без checksum. Внутри wire — сырые 32 байта.

```text
zero-uri = "zero://" authority [ "/" path ] [ "#" fragment ]
authority = identity_b58 | "blake3:" merkle_root_b58
path = 1*( unreserved / "/" )              ; UTF-8 NFC
unreserved = ALPHA / DIGIT / "-" / "_" / "." / "~" / pct-encoded / non-ascii
fragment = 1*( unreserved )                ; ≤ 1024 байт после декодирования
```

- Схема и `blake3:` — в нижнем регистре. Base58-часть декодируется ровно в 32 байта; `identity` MUST быть допустимым ключом Ed25519 (не малого порядка).
- `non-ascii` — символ вне ASCII, записанный как есть: `zero://…/блог` и `zero://…/%D0%B1%D0%BB%D0%BE%D0%B3` — один адрес. Каноническая запись — percent-encoded, у корневого ресурса — без `/` в конце.
- У immutable-адреса пути нет: после `merkle_root` допустимы только `/` и `#fragment`. `zero://<identity>//` — parse error, а не корень. Query (`?`) не поддерживается.

**Примеры:**

- `zero://7xKp9...vB2/blog/post-1` — mutable ресурс identity `7xKp9...vB2` по пути blog/post-1
- `zero://blake3:9fZq3...` — immutable ресурс с `merkle_root = 9fZq3...`
- `zero://7xKp9...vB2/` — корневой ресурс identity
- `zero://7xKp9...vB2/blog/post-1#section2` — anchor

### 3.2. Path normalization (9 правил)

1. UTF-8 NFC (обязательно).
2. Case-sensitive. Рекомендуется lowercase в интерфейсе; wire не нормализует.
3. Только `/` как разделитель (не `\`).
4. Запрещены сегменты `.` и `..`; пустые сегменты (`//`) запрещены.
5. Нет ведущего `/` у path (он уже после authority); `path=""` эквивалентен `path="/"`.
6. Trailing `/` запрещён, кроме корня: `path == "/"` единственный допустимый вариант, оканчивающийся на `/`. `path = "blog/"` → parse error.
7. `len(path) ≤ 1024` байт.
8. Из ASCII допустимы только символы `unreserved` и `/`. Из остальных запрещены пробельные, управляющие и символы направления U+202A..U+202E, U+2066..U+2069.
9. Percent-encoding — только для не-ASCII, upper-hex (%E2%82%AC, не %e2%82%ac).

**Порядок:** percent-decoding → проверка UTF-8 → NFC → правила 3–8. Проверка идёт после NFC, потому что NFC превращает некоторые символы в ASCII (U+037E → `;`). `path_hash` считается от декодированной строки. `%2F`, `%2E` и другие закодированные ASCII-символы — parse error, поэтому у пути одна запись.

**Path hash:**

```text
path_hash = BLAKE3("zero-v1-path\0" || path_utf8_nfc)   // 32 bytes
```

Для корня: `path_hash("/") = BLAKE3("zero-v1-path\0" || "/")`. `path=""` и `path="/"` дают один `path_hash`.

### 3.3. Ключи

| Роль | Алгоритм | Где живёт | Ротация |
|---|---|---|---|
| Identity (master) | Ed25519 | оффлайн, «холодный» | адрес меняется (новый identity) |
| Device (session) | X25519 | на устройстве | да, сертификат отзывается |
| Device (identity-подпись) | опц. Ed25519 | на устройстве | нет в v1.0 |

Единственный механизм связи: Identity Ed25519 подписывает Device Cert для X25519-ключа устройства. Даже при одном устройстве — один сертификат.

### 3.4. IDENTITY_MANIFEST

**DHT-ключ:** `key = BLAKE3("zero-v1-idman\0" || identity_pubkey)`.

**TTL:** 86 400 с. Подписывается identity Ed25519 с доменом `"zero-v1-idman\0"`.

```text
IDENTITY_MANIFEST body:
  version:              u8        // 0x01
  sequence:             u64 BE
  issued_at:            u64 BE    // unix sec
  device_count:         u8        // ≤ 16
  devices[device_count]:
    device_x25519:      32 B
    not_before:         u64 BE
    not_after:          u64 BE    // valid_until
    cert_signature:     64 B      // Ed25519(identity, "zero-v1-device\0" || device_x25519 || not_before || not_after)
  revoked_count:        u8        // ≤ 32
  revoked[revoked_count]:
    device_x25519:      32 B
    revoked_at:         u64 BE
  previous_manifest_hash: 32 B    // BLAKE3("zero-v1-prev\0" || prev_body_without_sig) или 0x00*32 для первого
  signature:            64 B      // Ed25519(identity, "zero-v1-idman\0" || body)
```

**Лимиты:** `device_count ≤ 16`, `revoked_count ≤ 32`. При переполнении revoked — самые старые (по `revoked_at`) автоматически удаляются после истечения `not_after`. Мёртвые (истёкшие) сертификаты отзывов не требуют.

**Срок жизни сертификата:** `0 < not_after − not_before ≤ 15 552 000` секунд (180 дней). Сертификат вне этих границ недействителен. Поэтому запись в revoked можно удалить, когда `now > revoked_at + 15 552 000`: сертификат, начавший действовать до отзыва, к этому моменту уже истёк.

**Проверка при приёме:**

1. signature валидна под `identity_pubkey`.
2. Если для identity есть `ManifestWatermark` (§8.6), манифест сверяется с ним:
   - `sequence < max_sequence` → drop, `ERROR 0x08 SEQUENCE_REPLAY` (попытка отката). Исключение — закрытие разрыва (§8.6).
   - `sequence == max_sequence` → см. шаг 5.
   - `sequence == max_sequence + 1` → MUST выполняться `previous_manifest_hash == max_body_hash`, иначе `ERROR 0x11 MANIFEST_INVALID`.
   - `sequence > max_sequence + 1` (gap-accept) → манифест принимается по подписи и монотонности. Несовпадение `previous_manifest_hash` не является ошибкой: промежуточных версий у узла нет. Разрыв записывается в watermark.
3. `not_before ≤ now` и `not_after ≥ now` для активных device (иначе скип).
4. `issued_at ≤ now + 300` (clock skew tolerance).
5. При равном sequence и разных телах → `FORK_DETECTED` (`0x0B`), identity COMPROMISED. Правило действует и для манифестов, принятых через разрыв.

### 3.5. Device Cert — формула

```text
cert_signature = Ed25519.Sign(identity_priv,
    "zero-v1-device\0" || device_x25519 || be64(not_before) || be64(not_after))
```

**Верификация device:**

1. Извлечь (`device_x25519`, `not_before`, `not_after`, `cert_sig`) из манифеста.
2. `Ed25519.Verify(identity_pub, "zero-v1-device\0" || device_x25519 || be64(not_before) || be64(not_after), cert_sig)`.
3. Проверить `now ∈ [not_before, not_after]` и `0 < not_after − not_before ≤ 15 552 000`.
4. Проверить, что `device_x25519 ∉ revoked`.

### 3.6. Два слоя аутентификации

| Слой | Механизм | Что доказывает |
|---|---|---|
| Транспорт | Noise_XX, статический ключ — `device_x25519` | «это соединение идёт с устройством D, сертифицированным identity I» |
| Контент | Ed25519 SIGNATURE (публичное) / AEAD tag (приватное) | «этот байт-в-байт контент создан identity I / ключом устройства D» |

**Правило:** оба слоя обязательны для публичного контента (SIGNATURE + Noise). Для приватного — Noise + AEAD (SIGNATURE опускается, экономия 64 байт).

У ресурсов слой контента — подпись `RESOURCE_MANIFEST` и `merkle_root` в нём. Ответы `RESOURCE_MANIFEST`, `IMMUTABLE_MANIFEST`, `DATA_RESPONSE` и `CHUNK_DATA` отправляются без `HAS_SIGNATURE`: раздающему узлу ключ identity не нужен, и он MAY раздавать чужой контент. Если `HAS_SIGNATURE=1` всё же стоит, получатель MAY не проверять подпись фрейма: доверия к содержимому она не добавляет.

---

## 4. Frame Format & Cryptography

### 4.1. 16-байтовый заголовок

| Offset | Size | Field | Description |
|---|---|---|---|
| 0 | 1 | VERSION | `0x01` |
| 1 | 1 | TYPE | команда (см. §7) |
| 2 | 1 | FLAGS | битовая маска (§4.2) |
| 3 | 1 | TTL | hops remaining, 0..15; при `MESH_TRANSIT=0` MUST быть `0x00` (§4.8) |
| 4 | 4 | `REQ_ID` | u32 BE, корреляция запрос/ответ; правило генерации — §4.7 |
| 8 | 4 | SEQ | монотонный u32 BE per-device |
| 12 | 4 | LENGTH | длина PAYLOAD, u32 BE, max `0x01000000` |
| 16 | N | PAYLOAD | N байт |
| 16+N | 64 | SIGNATURE | Ed25519, только если `HAS_SIGNATURE=1` |

Полный размер фрейма: `16 + LENGTH + (HAS_SIGNATURE ? 64 : 0)`.

### 4.2. FLAGS (8 бит)

| Бит | Маска | Имя | Значение |
|---|---|---|---|
| 0 | `0x01` | `COMPRESSED` | PAYLOAD сжат Zstd |
| 1 | `0x02` | `ENCRYPTED` | PAYLOAD зашифрован app-level AEAD |
| 2 | `0x04` | `MESH_TRANSIT` | фрейм идёт через mesh, TTL активен |
| 3 | `0x08` | `HAS_SIGNATURE` | после PAYLOAD идут 64 байта подписи |
| 4 | `0x10` | `RESPONSE` | этот фрейм — ответ на `REQ_ID` из запроса |
| 5 | `0x20` | `MORE_FRAGMENTS` | за этим фрагментом следуют ещё (0 на последнем) |
| 6 | `0x40` | `FRAGMENTED` | фрейм — фрагмент; PAYLOAD начинается с `fragment_meta` (36 B) |
| 7 | `0x80` | RESERVED | MUST be 0 в v1.0 |

**Правила:**

- `ENCRYPTED` и `HAS_SIGNATURE` взаимоисключающие в v1.0.
- Receiver MUST drop фрейм с `(FLAGS & 0x80) != 0` + `ERROR 0x04 NOT_SUPPORTED`.
- `FRAGMENTED=1` MUST стоять на всех фрагментах, включая последний. Последний фрагмент (`0x44`) этим отличается от целого mesh-фрейма (`0x04`).
- `MORE_FRAGMENTS=1` при `FRAGMENTED=0` недопустимо → `ERROR 0x05 BAD_REQUEST`.
- `COMPRESSED`, `ENCRYPTED`, `HAS_SIGNATURE` и `RESPONSE` при `FRAGMENTED=1` недопустимы → `ERROR 0x05 BAD_REQUEST`: они передаются в `orig_flags`, а подпись оригинала — внутри тела (§6.8).
- `MESH_TRANSIT` не входит в подпись (см. §4.4).

### 4.3. SEQ — монотонный счётчик

- SEQ — per-device (per `device_x25519`), монотонный, начинается с 1.
- SEQ инкрементируется для каждого исходящего фрейма от устройства. Все фрагменты одного фрейма имеют один SEQ: это одно логическое сообщение.
- Счётчик MUST переживать перезапуск. Записывать его на каждый фрейм не нужно: узел сохраняет границу вперёд (например, +1000) и после перезапуска продолжает с неё.
- Receiver трекает `last_seq[(identity, device_x25519)]` и битовое окно `WINDOW = 1024` (128 байт). Окно одно на устройство, а не на сессию.
- Чей SEQ стоит во фрейме: у `MSG_PRIVATE` и `MSG_FEED` — устройства-автора из PAYLOAD; окно обновляется только после проверки подписи или AEAD-тега. У остальных фреймов сессии — устройства на другом конце Noise.
- Приём: seq принят, если `seq > last_seq - WINDOW` и `seq ∉ bitmap`.
- `seq ≤ last_seq - WINDOW` → `ERROR 0x09 SEQUENCE_TOO_OLD`.
- `seq ∈ bitmap` → `ERROR 0x08 SEQUENCE_REPLAY`.
- Фрагменты (`FRAGMENTED=1`) имеют общий SEQ, поэтому по отдельности с окном не сверяются. SEQ проверяется и отмечается в bitmap один раз — после сборки исходного фрейма и проверки его SIGNATURE или AEAD-тега.
- Потеря состояния устройства → обязательная ротация device X25519 (новый сертификат), чтобы начать SEQ с 1.

### 4.4. Канонизация заголовка для подписи

**Проблема:** TTL и `MESH_TRANSIT` — транспортные метаданные, изменяемые relay-узлом. Подпись должна быть инвариантна.

**Канонический заголовок:**

```text
header_no_ttl = header[0..2] || (header[2] & 0xFB) || 0x00 || header[4..16]
                // FLAGS & ~0x04 (MESH_TRANSIT cleared), TTL = 0x00
```

**Формула подписи (публичный контент):**

```text
SIGNATURE = Ed25519.Sign(identity_priv,
    "zero-v1-frame\0" || header_no_ttl || PAYLOAD)
```

**Верификация:** receiver строит `header_no_ttl` из полученного фрейма (обнулив TTL и сбросив `MESH_TRANSIT`), проверяет подпись.

**MUST NOT:** включать реальный TTL или `MESH_TRANSIT` в подпись.

### 4.5. Порядок операций

Публичный контент (`ENCRYPTED=0`, `HAS_SIGNATURE=1`):

```text
1. plaintext    = application payload
2. if COMPRESSED and len(plaintext) >= 128 and not private:
     payload    = zstd(plaintext)
   else:
     payload    = plaintext
3. header       = build_header(VERSION=0x01, TYPE, FLAGS, TTL, REQ_ID, SEQ, LENGTH=len(payload))
4. header_no_ttl = header with TTL=0x00 and FLAGS &= ~0x04
5. signature    = Ed25519.Sign(identity_priv, "zero-v1-frame\0" || header_no_ttl || payload)
6. frame        = header || payload || signature
7. transport    = Noise_XX.Encrypt(frame)
8. send
```

Приватный контент (`ENCRYPTED=1`, `HAS_SIGNATURE=0`):

```text
1. plaintext    = application payload (например, тело сообщения ZeroText)
2. envelope     = build_envelope(...)          // message_id, to_identity, ... (см. §7.2.6)
3. nonce24      = random 24 bytes
4. aad          = header_no_ttl || envelope_fields    // см. §4.6
5. ct_tag       = XChaCha20-Poly1305.Seal(key_aead, nonce24, plaintext, aad)
6. PAYLOAD      = envelope || nonce24 || ct_tag
7. header       = build_header(..., FLAGS.ENCRYPTED=1, ..., LENGTH=len(PAYLOAD))
8. frame        = header || PAYLOAD
9. transport    = Noise_XX.Encrypt(frame) or relay forward
10. send
```

MUST NOT использовать sign-then-encrypt в v1.0. Приватный контент не подписывается Ed25519.

### 4.6. App-level AEAD: XChaCha20-Poly1305

- Nonce: 24 байта, случайный (os.urandom), препендуется к ciphertext.
- AAD: `header_no_ttl || envelope_fields`, где `envelope_fields` — все «открытые» поля PAYLOAD до `nonce24` (см. §7.2.6 для `MSG_PRIVATE`). Для `mailbox_entry` действует отдельная формула AAD — см. §7.2.7.
- Ключ: `key_aead = HKDF(salt=0x00*32, ikm=X25519(my_device_priv, peer_device_pub), info="zero-v1-aead\0", len=32)`. Формула одна для обоих концов: ECDH симметричен, поэтому отправитель и получатель получают один и тот же ключ. Защиту от отражения обеспечивает AAD, куда входят направленные поля `from_identity`, `from_device_pubkey`, `to_identity`, `to_device_pubkey`.
- Если общий секрет X25519 состоит из одних нулей (публичный ключ малого порядка), операция MUST завершиться ошибкой: иначе `key_aead` известен любому.
- Nonce в AAD не входит — XChaCha20-Poly1305 уже привязывает nonce к Poly1305-ключу через ChaCha20-состояние.

**MUST:** при `ENCRYPTED=1` receiver обязан построить `aad = header_no_ttl || envelope_fields` и передать в `XChaCha20-Poly1305.Open`. Любое изменение заголовка или envelope → тег не сходится → `ERROR 0x02 BAD_SIGNATURE`.

### 4.7. Replay protection — три уровня

| Уровень | Механизм | Защищает |
|---|---|---|
| Транспорт (Noise_XX) | ephemeral X25519 + monotonic nonce (в mesh — явный nonce + окно, §6.7) | replay внутри/между сессиями |
| Контент (SEQ) | per-device `last_seq` + bitmap 1024 | replay публичных фреймов |
| Запрос/ответ (`REQ_ID`) | responder кэширует `REQ_ID` (окно 60 с) | повторная обработка запросов |

`REQ_ID` vs SEQ:

- `REQ_ID` — не для дедупликации, только корреляция запрос ↔ ответ.
- SEQ — для дедупликации и replay-защиты.
- В streaming (чанки одного файла): `REQ_ID` не меняется, SEQ растёт.

**Генерация `REQ_ID`:** счётчик со случайным начальным смещением и шагом 2.

```text
offset  = random u32                 // один раз на сессию
first   = offset | 1                 // инициатор Noise-сессии: нечётные
first   = offset & ~1                // принимающий узел: чётные
REQ_ID  = first + 2 * n  (mod 2^32)  // n = 0, 1, 2, ... — номер запроса
```

Чётность разделяет значения двух сторон, а шаг 2 исключает повторы у одной стороны, поэтому в пределах сессии `REQ_ID` уникален для первых 2^31 запросов каждой стороны. Между сессиями значения могут совпадать: кэш `REQ_ID` ведётся отдельно для каждой сессии. Ответ повторяет `REQ_ID` запроса, поэтому его чётность определяет автор запроса.

### 4.8. TTL — только mesh

- При `MESH_TRANSIT=0` (internet) TTL MUST быть `0x00`.
- При `MESH_TRANSIT=1` (mesh) TTL MUST быть в диапазоне 0..15.
- Нарушение любого из двух правил → `ERROR 0x05 BAD_REQUEST`; фрейм отбрасывается при разборе заголовка.
- Originator выставляет TTL = 15.
- Каждый relay-узел, получив фрейм с `MESH_TRANSIT=1` и TTL > 0: MUST уменьшить TTL на 1 перед пересылкой.
- Relay получил `TTL=0` → MUST drop.
- Конечный получатель MAY обработать `TTL=0` (он — цель).
- Bridge, переводящий internet→mesh, выставляет `TTL=15` и `MESH_TRANSIT=1`. Bridge, переводящий mesh→internet, выставляет `TTL=0` и `MESH_TRANSIT=0`.

### 4.9. Compression (Zstd)

- MUST NOT сжимать приватные сообщения с внешними вставками (CRIME/BREACH).
- MAY сжимать публичный контент и immutable-чанки.
- MUST NOT сжимать payload < 128 байт.
- MUST проверять `len(decompressed) ≤ MAX_DECOMPRESSED_SIZE = 16 MiB` (zip-bomb).
- Relay MUST NOT пересжимать payload (иначе подпись сломается).

### 4.10. LENGTH и framing

- LENGTH = длина только PAYLOAD, без заголовка и без SIGNATURE.
- Полный размер: `16 + LENGTH + (HAS_SIGNATURE ? 64 : 0)`.
- Таймаут приёма фрейма: 30 с (для streaming).
- Квота: 1 незавершённый фрейм на сессию (защита от «висящих» `LENGTH=16MiB`).

---

## 5. Addressing & Resources

### 5.1. Два класса ресурсов

| Класс | URI | Владелец | Кэш | Подпись |
|---|---|---|---|---|
| Mutable | `zero://<identity_b58>/<path>` | identity | TTL 24 ч | `RESOURCE_MANIFEST` (Ed25519) |
| Immutable | `zero://blake3:<merkle_root_b58>` | никто (адрес = хэш) | вечный LRU | не нужна (хэш = подпись) |

**Правило:** mutable-ресурс всегда резолвится в manifest → manifest содержит `merkle_root` (immutable-указатель). Данные всегда хранятся по хэшу; mutable — обёртка.

### 5.2. DHT-ключи (полный список)

| Объект | DHT-ключ | `record_type` |
|---|---|---|
| `IDENTITY_MANIFEST` | `BLAKE3("zero-v1-idman\0" \|\| identity_pub)` | `0x01` |
| `RESOURCE_MANIFEST` | `BLAKE3("zero-v1-manifest\0" \|\| identity_pub \|\| path_hash)` | `0x02` |
| `PEER_ADDR` | `BLAKE3("zero-v1-peer\0" \|\| identity_pub)` | `0x03` |
| `PROVIDER_LIST` | `BLAKE3("zero-v1-provider\0" \|\| merkle_root)` | `0x04` |
| `RELAY_INFO` | `BLAKE3("zero-v1-relay\0" \|\| identity_pub)` | `0x05` |
| Chunk (pure content) | `BLAKE3("zero-v1-chunk\0" \|\| merkle_root \|\| be32(index))` | (не DHT, а peer lookup) |

### 5.3. RESOURCE_MANIFEST

**DHT-ключ:** `BLAKE3("zero-v1-manifest\0" || identity_pub || path_hash)`.

**Подпись:** `Ed25519(identity_priv, "zero-v1-manifest\0" || body)` (без signature в теле).

```text
RESOURCE_MANIFEST body:
  version:                u8        // 0x01
  path_hash:              32 B      // BLAKE3("zero-v1-path\0" || normalized_path)
  sequence:               u64 BE    // монотонный per (identity, path)
  issued_at:              u64 BE
  content_hash:           32 B      // BLAKE3("zero-v1-content\0" || raw_file) — контрольная сумма целиком
  content_size:           u64 BE    // 1..=2^40 (1 TiB); 0 только у tombstone
  chunk_size:             u32 BE    // MUST 0x00040000 (256 KiB) в v1.0
  chunk_count:            u32 BE    // ceil(content_size / chunk_size)
  merkle_root:            32 B      // см. §5.4
  mime_len:               u16 BE    // 1..=255; 0 только у tombstone
  mime:                   [mime_len]  // UTF-8, из реестра MIME
  previous_manifest_hash: 32 B      // BLAKE3("zero-v1-prev\0" || prev_body_without_sig) или 0x00*32 для первого
  flags:                  u8        // 0x01 = tombstone; остальные биты MUST быть 0
  extensions_len:         u16 BE    // ≤ 16384
  extensions:             [extensions_len]  // TLV (см. ниже), unknown MUST be skipped
  signature:              64 B      // Ed25519 (вне body)
```

**Лимит:** тело манифеста ≤ 65 536 байт (жёсткий), из них extensions ≤ 16 384.

**Привязка к пути:** `path_hash` входит в подписанное тело, поэтому манифест одного пути нельзя выдать за манифест другого. Без этого пир мог бы подменить страницу или вызвать ложный `FORK_DETECTED` чужим манифестом с тем же `sequence`.

**Tombstone** (`flags & 0x01`): ресурс удалён. Node инвалидирует кэш, хранит tombstone `TOMBSTONE_TTL = 30` дней.

- В tombstone `content_hash` и `merkle_root` — нули, `content_size`, `chunk_count` и `mime_len` равны 0. Иначе → `ERROR 0x11 MANIFEST_INVALID`.
- Манифест старее tombstone отклоняется по watermark (§8.6), в том числе после истечения `TOMBSTONE_TTL`. Владелец MAY опубликовать ресурс заново следующей версией.

**Extensions (TLV):**

```text
extensions = *( type: u8 || length: u16 BE || value: [length] )

type 0x01 = TAGS                      // не больше одного раза
  count:  u8                          // 1..=16
  tags:   count * ( len: u8 || tag )  // len 1..=64, UTF-8
```

`TAGS` — категории ресурса для каталогов и поиска. Остальные `type` зарезервированы: получатель их пропускает, но сохраняет в теле, иначе изменится хэш цепочки. TLV с выходом за границу `extensions`, повторный или неверный `TAGS` → `ERROR 0x11 MANIFEST_INVALID`.

**Проверки при приёме:**

1. signature валидна.
2. `manifest.path_hash == expected_path_hash`, иначе `ERROR 0x11 MANIFEST_INVALID`. MUST выполняться до обращения к watermark.
3. Сверка с `ManifestWatermark` пары `(identity, path_hash)` — по правилам §3.4, шаг 2, включая gap-accept.
4. `chunk_count == ceil(content_size / chunk_size)`.
5. `issued_at ≤ now + 300`.
6. При равном sequence и разных телах → `FORK_DETECTED`.

### 5.4. Chunking + Merkle

- `CHUNK_SIZE = 262 144` (256 KiB).
- `leaf_i = BLAKE3("zero-v1-leaf\0" || chunk_i)`.
- `node = BLAKE3("zero-v1-node\0" || left || right)`.
- Нечётный узел на уровне: последний узел без пары переходит на следующий уровень без изменений (promote). Он MUST NOT дублироваться: иначе файлы `[a, b, c]` и `[a, b, c, c]` имели бы один корень (CVE-2012-2459).
- Порядок: `i=0 … i=n-1`.
- Единая формула для single-chunk: `chunk_count = 1` → `merkle_root = leaf_0 = BLAKE3("zero-v1-leaf\0" || chunk_0)`. Идентификатор immutable-ресурса = `merkle_root`, не `content_hash`.
- `content_hash` в манифесте — отдельное поле = `BLAKE3("zero-v1-content\0" || raw_file)` (контрольная сумма; полезна для integrity при сборке).

**Merkle proof (`CHUNK_DATA` при `wants_proof=1`):** `sibling_hashes` идут от листьев к корню. На уровне, где узел поднимается без пары, sibling отсутствует и не передаётся, поэтому `sibling_count` может быть меньше `ceil(log2(chunk_count))`.

```text
verify(leaf, index, chunk_count, siblings, merkle_root):
  if index >= chunk_count or len(siblings) > 22: reject
  h = leaf;  i = index;  n = chunk_count
  while n > 1:
    if i is odd:        h = node(next(siblings), h)
    else if i + 1 < n:  h = node(h, next(siblings))
    // иначе узел без пары: h не меняется
    i = i / 2;  n = ceil(n / 2)
  accept iff siblings исчерпаны ровно и h == merkle_root
```

Нехватка или избыток siblings, а также `sibling_count > 22` → `ERROR 0x12 MERKLE_MISMATCH`. Граница 22 — глубина дерева для `chunk_count ≤ 2^22` (1 TiB при `CHUNK_SIZE` = 256 KiB). Файлы большего размера потребуют большего `CHUNK_SIZE` (v1.1). Proof подтверждает `index` только при верном `chunk_count`. Значение из неподписанного `IMMUTABLE_MANIFEST` подтверждается лишь тогда, когда проверены все чанки.

**Chunk list inline:**

- При `chunk_count ≤ 256` (≤ 64 MiB) — `leaf_i` инлайнятся в `IMMUTABLE_MANIFEST` (8 KiB).
- При `chunk_count > 256` — список не хранится; клиент получает `leaf_i` + siblings по запросу (`CHUNK_REQ`.`wants_proof=1`).

### 5.5. Chunk list inline — структура

```text
IMMUTABLE_MANIFEST (PAYLOAD, без подписи — immutable не подписывается):
  version:           u8
  merkle_root:       32 B
  content_size:      u64 BE
  chunk_size:        u32 BE
  chunk_count:       u32 BE
  mime_hint:         u8
  [mime_hint ≥ 0x80:] mime_len: u8 || mime_string
  list_present:      u8       // 0x00 | 0x01
  [list_present=1:]  count: u16 BE (≤ 256) || leaf_hashes[count] (32 B each)
```

**Верификация:** клиент строит Merkle-дерево по скачанным чанкам, сверяет с `merkle_root`. До этого манифест — hint, не доверенный.

**Проверки при приёме:**

1. `merkle_root` равен запрошенному, иначе `ERROR 0x12 MERKLE_MISMATCH`.
2. `content_size`, `chunk_size` и `chunk_count` — по правилам §5.3; `content_size = 0` недопустим.
3. При `list_present=1`: `count == chunk_count`, и дерево из `leaf_hashes` MUST давать `merkle_root`, иначе `ERROR 0x12 MERKLE_MISMATCH`.

Сошедшийся список ещё не доказывает `chunk_count` и `content_size`: вместо листьев пир может прислать промежуточные узлы того же дерева, и корень совпадёт. Подменить содержимое так нельзя, потому что ни один чанк не даст хэш узла (префиксы `zero-v1-leaf` и `zero-v1-node` различаются), но загрузка сорвётся. Поэтому размеры подтверждены только после проверки всех чанков. Если чанк не совпал с листом из такого списка, виноват может быть и источник списка: клиент MUST NOT наказывать за это источник чанка и SHOULD запросить `IMMUTABLE_MANIFEST` у другого пира. У mutable-ресурса `chunk_count` подписан в `RESOURCE_MANIFEST`, и список с тем же `count` и верным корнем доказан сразу.

**Кто виноват, если чанк не прошёл проверку.** От неподтверждённого `chunk_count` зависит и список, и Merkle proof, поэтому правило для них одно:

| Откуда `chunk_count` | Чанк не сошёлся с листом или proof |
|---|---|
| `RESOURCE_MANIFEST` | виноват источник чанка |
| `IMMUTABLE_MANIFEST` | неизвестно: источник чанка MUST NOT наказывать, сначала сменить источник манифеста |

Если чанк сошёлся, а его длина противоречит `content_size` (полные `chunk_size` у всех, кроме последнего), источник чанка прав, а неверен манифест.

`mime_hint` здесь ничем не подтверждён: `merkle_root` фиксирует только содержимое.

### 5.6. Кэш-политика

| Объект | TTL | Выгрузка |
|---|---|---|
| `IDENTITY_MANIFEST` | 24 ч (86 400 с) | LRU |
| `RESOURCE_MANIFEST` | 24 ч | LRU |
| Chunk (immutable) | вечный | LRU по `cache_size` (дефолт 1 GiB) |
| `PROVIDER_LIST` | 3600 с | TTL-истечение |
| `PEER_ADDR` | 300 с | TTL-истечение |
| Negative cache | 300 с | TTL-истечение |
| Tombstone | 30 дней | TTL-истечение |

Watermark (§8.6) в кэш не входит: он хранится отдельно и по TTL не удаляется.

Узел MUST NOT раздавать скачанное из кэша, пока пользователь явно этого не разрешил (§8.5). По умолчанию он раздаёт только опубликованное самим пользователем. На мобильном устройстве раздача чужого тратит ещё трафик и батарею.

**v1.0 push:** нет. Только pull. Push-подписки — в v1.1.

### 5.7. Резолвинг

**Mutable path:**

```text
1. path_norm    = normalize(path)
2. path_hash    = BLAKE3("zero-v1-path\0" || path_norm)
3. manifest_key = BLAKE3("zero-v1-manifest\0" || identity_pub || path_hash)
4. manifest     = DHT_GET(manifest_key, record_type=0x02)
5. verify(manifest, identity_pub, path_hash)
6. chunk_i      = CHUNK_REQ(peers, manifest.merkle_root, i, wants_proof=1)   // i = 0 … chunk_count−1
7. verify Merkle proof против manifest.merkle_root
8. verify(BLAKE3("zero-v1-content\0" || file) == manifest.content_hash), иначе ERROR 0x11
```

Если узел уже соединён с владельцем или с тем, у кого есть его страница, шаги 3–4 заменяет `GET_RESOURCE` с `mode=0x00`. `IMMUTABLE_MANIFEST` здесь не нужен: размер и MIME подписаны в `RESOURCE_MANIFEST`.

**Immutable:**

```text
1. provider_key = BLAKE3("zero-v1-provider\0" || merkle_root)
2. providers    = DHT_GET(provider_key, record_type=0x04)
3. peers        = alive(providers, max=64)
4. chunk_0      = CHUNK_REQ(peers, merkle_root, index=0, wants_proof=1) → CHUNK_DATA
5. verify(BLAKE3("zero-v1-leaf\0" || chunk_0) == leaf_0)
   (для single-chunk: leaf_0 == merkle_root)
6. для multi-chunk: verify Merkle proof против merkle_root
```

Если пир уже известен, размер, MIME и список листьев даёт `GET_RESOURCE` с `mode=0x01`. При наличии списка proof не нужен: `CHUNK_REQ` отправляется с `wants_proof=0`, а чанк сверяется с `leaf_hashes[i]`.

Скачивание чанков MAY идти параллельно по нескольким сессиям (§6.2, §7.2.9), но сборка файла всегда по порядку индексов, а проверка каждого чанка и правила «кто виноват» (§5.5) от параллельности не зависят.

### 5.8. Fork detection

При получении двух валидных манифестов с одинаковым sequence и разным телом:

- MUST отклонить оба.
- MUST вернуть `ERROR 0x0B FORK_DETECTED` (или пометить ресурс COMPROMISED в UI v1.1).
- MUST NOT сравнивать `issued_at` для разрешения конфликта (часы сбиваются).

### 5.9. MIME hint в DATA_RESPONSE

```text
DATA_RESPONSE (0x23):
  mime_hint:    u8
  [mime_hint ≥ 0x80:] mime_len: u8 || mime_string
  chunk_index:  u32 BE
  chunk_count:  u32 BE
  data:         [rest]
```

**Hint-таблица:**

| Значение | MIME |
|---|---|
| `0x01` | text/zerotext |
| `0x02` | image/avif |
| `0x03` | video/av1 |
| `0x04` | application/octet-stream |
| `0x05` | text/plain |
| `0x06` | application/json |
| `0x07` | audio/opus |
| `0x08` | application/zip |
| `0x09..0x7F` | reserved |
| `0x80..0xFF` | custom: `mime_len \|\| mime_string`, `mime_len ≥ 1`; отправитель ставит `0x80` |

**Правило:** `mime_hint` сначала переводится в строку MIME по таблице; `0x80` со строкой `text/plain` равен `0x05`. Строка MUST побайтово совпадать с mime из `RESOURCE_MANIFEST` (или `IMMUTABLE_MANIFEST`). Несовпадение → `ERROR 0x02 BAD_SIGNATURE`.

---

## 6. Transport & Mesh

### 6.1. Четыре транспортных домена

| Домен | Транспорт | `MAX_FRAME` | Использование |
|---|---|---|---|
| Internet-UDP | QUIC (UDP) | 16 MiB | основной |
| Internet-TCP | TCP + length-prefixed | 16 MiB | fallback при блокировке UDP |
| Mesh-WiFi | Wi-Fi Direct / mDNS | 1400 B | локально, оффлайн |
| Mesh-BLE | BLE (GATT notify / L2CAP CoC) | 512 B | только control, без файлов |

Для Mesh-WiFi и Mesh-BLE `MAX_FRAME` — размер на проводе вместе с 8-байтовым nonce и 16-байтовым Noise-тегом (§6.7).

Mesh-WiFi — это обмен без IP-сессии, где фреймы пересылают соседи. Узлы одной обычной сети Wi-Fi, нашедшие друг друга через mDNS (§6.4.1), соединяются по QUIC или TCP, и предел в 1400 B на них не распространяется.

**BLE policy:** BLE MUST NOT использоваться для `DATA_RESPONSE`, `CHUNK_DATA`, `RESOURCE_MANIFEST`, `IMMUTABLE_MANIFEST`. Только для: `PING`, `PONG`, `FIND_NODE`, `NODES`, `MSG_PRIVATE` (фрейм ≤ 488 B, 512 B на проводе), `MSG_FEED` (фрейм ≤ 488 B, 512 B на проводе), `MSG_ACK`, `STORE_MAILBOX`, `GET_MAILBOX`, `MAILBOX_RESPONSE`, ERROR, control-фрагменты.

### 6.2. QUIC mapping (v1.0)

- Один bidirectional stream = одна сессия: полный Noise_XX и HELLO на каждый stream, фреймы разных streams не перемешиваются.
- Фреймы мультиплексируются внутри stream по LENGTH (см. §4.1).
- Backpressure — через QUIC flow control.
- Параллельные запросы — через `REQ_ID`, а с битом `PARALLEL_STREAMS` (§7.2.9) — также через параллельные streams.
- 0-RTT MUST NOT использоваться.
- Session resumption: полный Noise_XX handshake на каждую новую сессию (1 RTT).

**TLS.** QUIC без TLS 1.3 не бывает (RFC 9001), но узлу он ничего не доказывает. Собеседника проверяет только Noise_XX, который идёт внутри stream байт в байт как в TCP: те же записи, те же проверки, тот же порядок закрытия (§6.3).

- ALPN — `zero/1`.
- Сервер предъявляет самоподписанный сертификат. Он MUST быть новым при каждом запуске и MUST NOT содержать identity, имя или другие данные узла: по постоянному сертификату узел узнавали бы.
- Клиент MUST NOT считать сертификат доказательством чего-либо и MUST NOT отказывать из-за него. SNI и клиентский сертификат он не отправляет.
- Возобновление TLS-сессий выключено, session tickets сервер не выдаёт.

**Соединение.**

- Streams открывает только клиент. Без бита `PARALLEL_STREAMS` — ровно один bidirectional stream на соединение, и клиент сразу шлёт в нём Noise-сообщение 1. С этим битом инициатор MAY открыть до `MAX_STREAMS_PER_CONNECTION` одновременных bidirectional streams; каждый такой stream — отдельная сессия по §6.3, и прикладные фреймы на нём идут только после его HELLO. Сервер streams сам не открывает. Unidirectional streams и datagrams не разрешены ни в каком режиме.
- `max_idle_timeout` MUST быть не меньше `SESSION_TIMEOUT`: иначе QUIC разорвал бы сессию раньше первого `PING`.
- Закрывая сессию, узел завершает её stream (FIN) и ждёт подтверждения последних байт, но не дольше 5 с. Закрытие одного stream не обязано закрывать соединение и другие streams; закрытие соединения завершает все streams сразу. Если сессий на соединении больше нет, узел закрывает соединение так же осторожно: `CONNECTION_CLOSE` отбросил бы всё, что ещё в пути, например последний ERROR.

**Выбор между QUIC и TCP.** Узел, который принимает QUIC, SHOULD принимать и TCP на порту с тем же номером. Инициатор начинает с QUIC. Если тот отказал или не соединился за `QUIC_HEAD_START` (500 мс), инициатор начинает TCP, не прекращая QUIC. Рукопожатие Noise_XX идёт только в соединении, которое открылось первым, второе закрывается.

### 6.3. TCP fallback

- Один TCP-сокет = одна сессия.
- MUST NOT использовать TLS: Noise_XX поверх TCP.
- Порядок обеспечивает TCP; SEQ всё равно проверяется (replay между сессиями).

**Рукопожатие.** Имя протокола — `Noise_XX_25519_ChaChaPoly_SHA256`, prologue — `"zero-v1-noise\0"`, статический ключ — `device_x25519`. Каждое Noise-сообщение, в том числе после рукопожатия, передаётся записью:

```text
record = length: u16 BE || noise_message: [length]      // 1..=65535

1. инициатор  → e                       payload пуст, длина ровно 32 B
2. инициатор  ← e, ee, s, es            payload = auth, длина ≤ 3315 B
3. инициатор  → s, se                   payload = auth, длина ≤ 3283 B

auth = identity_pubkey: 32 B || IDENTITY_MANIFEST       // body || signature, §3.4
```

Получив `auth`, узел MUST проверить:

1. `identity_pubkey` — допустимый ключ. Если узел соединялся по адресу `zero://<identity>`, ключ MUST с ним совпадать.
2. `IDENTITY_MANIFEST` проходит проверки §3.4, в том числе по watermark. Если у узла уже есть более новый манифест, устаревший не принимается, а устройство сверяется с более новым.
3. Статический ключ Noise собеседника — действующее устройство этого манифеста (§3.5).

При неудаче инициатор MUST закрыть соединение, не отправляя сообщение 3: так чужой узел не узнает identity инициатора. Отвечающий узел шлёт ERROR уже внутри сессии и закрывает её. Всё рукопожатие длится не дольше `HANDSHAKE_TIMEOUT`.

Отвечающий узел раскрывает свой identity любому, кто к нему подключился. Watermark он заводит только для identity, с которыми работает сам (§8.6), но не для каждого входящего соединения.

**Согласование версии (HELLO).** Рукопожатие не меняется. Сразу после него инициатор MUST отправить HELLO первым фреймом сессии, а отвечающий MUST ответить своим HELLO первым своим фреймом (`RESPONSE=1`, тот же `REQ_ID`). Формат PAYLOAD — §7.2.9. Поле `VERSION` в заголовке по-прежнему `0x01`: HELLO согласует не её, а minor-версию процедурных возможностей (`0` — базовая v1.0, `1` — v1.1). Согласованный minor — `min(max локальный, max собеседника)`; если он меньше `max(min локальный, min собеседника)`, общей версии нет: `ERROR 0x13 VERSION_UNSUPPORTED` и закрытие сессии. Биты `features` согласованы побитовым AND, неизвестные стороны биты игнорируются; определены два бита — `0x01` `PARALLEL_STREAMS` (§7.2.9) и `0x02` `PUSH_SUBSCRIBE` (§7.2.10), прочие биты узел MUST NOT выставлять, пока их не определит ревизия SPEC. Пока HELLO не согласован, возможности minor ≥ 1 недоступны.

Собеседник без HELLO (v1.0) ответит на HELLO `ERROR 0x04 NOT_SUPPORTED`: это означает minor `0`, и сессия продолжается по правилам v1.0. Если первым фреймом собеседника пришёл не HELLO, он тоже считается v1.0; HELLO после любого другого фрейма не принимается (`ERROR 0x05`). По mesh/BLE HELLO не ходит: датаграммная сессия без HELLO считается minor `0`.

**Фреймы.** Фрейм делится на записи: в каждой, кроме последней, ровно 65 519 байт открытого текста (`MAX_NOISE_MESSAGE − 16`). В одной записи не бывает байт двух фреймов. Первая запись всегда содержит весь 16-байтовый заголовок, из него получатель узнаёт длину фрейма. Nonce неявный: с 0 в каждую сторону, +1 на запись.

- Таймаут приёма фрейма: `FRAME_TIMEOUT` от первого байта до последнего.
- Получатель MUST NOT выделять память по `LENGTH` заранее: буфер растёт по мере прихода данных.
- Запись, которая не расшифровалась или имеет неверную длину, `VERSION ≠ 0x01`, обрыв посреди фрейма → закрыть сессию без ERROR.
- `LENGTH > MAX_PAYLOAD_LENGTH` → `ERROR 0x06` и закрыть сессию.
- Остальные ошибки фрейма → ERROR с его `REQ_ID`; сессия продолжается, потому что граница фрейма известна.
- `MESH_TRANSIT=1` или `FRAGMENTED=1` в TCP → `ERROR 0x05`.
- Запрос с `REQ_ID` не той чётности (§4.7) → `ERROR 0x05`. Исключение — `MSG_PRIVATE` и `MSG_FEED`: их заголовок составил автор, и при пересылке он не меняется.
- На фрейм с `RESPONSE=1` и на `ERROR` узел MUST NOT отвечать ERROR: иначе два узла обменивались бы ошибками бесконечно.

### 6.4. Bootstrap

**Четыре источника, все опциональны:**

| Источник | Механизм | По умолчанию | Доверие |
|---|---|---|---|
| Hardcoded seeds | список `zero://`-адресов в бинарнике | включён | адресный |
| DNS seeds | `_zero._udp.bootstrap.<domain>` → A/AAAA | выключен | адресный |
| Manual peer | пользователь вводит адрес (QR, ссылка) | всегда доступен | адресный |
| mDNS | поиск в локальной сети (§6.4.1) | искать — всегда, объявлять себя — при раздаче | адресный |

**Правило:** bootstrap даёт только адреса. Доверие к peer'у проверяется Ed25519 после `FIND_NODE` → `NODES` → `IDENTITY_MANIFEST`. Отравленный DNS-seed → только availability-issue, не content-issue.

**MUST:** реализация обязана работать без bootstrap, если пользователь передал адрес пира вручную.

#### 6.4.1. mDNS: узлы в локальной сети

Узел, который раздаёт страницы, объявляет себя через DNS-SD (RFC 6763) поверх mDNS (RFC 6762): группа `224.0.0.251`, порт 5353. IPv4 обязателен, IPv6 (`ff02::fb`) — MAY.

```text
_zero._udp.local.              PTR  <label>._zero._udp.local.
<label>._zero._udp.local.      SRV  0 0 <port> <label>.local.
<label>._zero._udp.local.      TXT  "v=1" "id=<Base58 identity_pubkey>"
<label>.local.                 A    адрес узла в этой сети
```

- `<label>` — случайное имя, новое при каждом запуске, не короче 64 бит. Имя устройства и модель туда попадать MUST NOT. Проверять, свободно ли случайное имя (probing), не нужно.
- `<port>` — порт QUIC. TCP на том же номере — SHOULD (§6.2).
- `v` — `PROTOCOL_VERSION` десятичным числом. Запись без `v`, с другим `v` или с недопустимым `id` пропускается. Незнакомые ключи TXT игнорируются.
- TTL записей — 120 с, при остановке узел рассылает их с TTL 0. Повторные объявления — по RFC 6762, §8.3; после смены сети счёт начинается заново.

**Ответы.** Узел отвечает только на пакеты из своей локальной сети. Если запрос пришёл не с порта 5353 или просит личного ответа (бит QU), узел отвечает лично отправителю, иначе — всей группе. В ответе на PTR узел SHOULD сразу приложить SRV, TXT и A.

**Поиск.** Ищущий спрашивает PTR `_zero._udp.local.` и сам выбирает нужный identity.

- Он MUST NOT называть в запросе identity, который ищет: иначе вся сеть узнала бы, чью страницу открывают.
- Запрос SHOULD уходить со случайного порта, чтобы ответ пришёл лично. Мобильные устройства часто не принимают multicast, а личные пакеты принимают.
- Телефон, который сам раздаёт, общего запроса может не услышать. Поэтому, не найдя узел за 3 с, ищущий MAY один раз отправить тот же запрос лично каждому адресу своей сети (RFC 6762, §5.5), если это сеть /24 или меньше.
- Адрес узла — это адрес отправителя пакета и порт из SRV. Пакеты не из своей сети и не с порта 5353 отбрасываются. Адресу из записи A ищущий MUST NOT верить: по нему чужой узел направил бы нас на любой хост.

**Доверие.** Объявить чужой identity может любой узел сети, поэтому найденное — только адрес для попытки. Подлинность доказывает рукопожатие (§6.3). Если identity не совпал, узел MUST пробовать остальные найденные адреса. Число попыток SHOULD быть ограничено.

### 6.5. NAT traversal

**Три механизма:**

1. STUN-подобный запрос — `PING` с `mode=0x01` в PAYLOAD, ответ `PONG` с `ip_version || ip_bytes || port` (см. §7.2.1).
2. DHT rendezvous — публикация `PEER_ADDR` (`record_type=0x03`) с `{observed_ip, observed_port, nat_hint?, timestamp}`, TTL 300 с. `nat_hint` — reserved, не используется в v1.0.
3. Relay fallback — если hole punching не удался за 5 с → соединение через relay-узел. Relay-возможности публикуются как `RELAY_INFO` (`record_type=0x05`).

**v1.0:** без классификации NAT (full-cone/restricted/symmetric). Простая логика: attempt direct → if fail within 5 s → relay.

### 6.6. Relay policy

- Relay MUST аутентифицировать отправителя через Noise_XX.
- Relay MUST NOT проверять Ed25519-подпись контента (privacy + CPU).
- Relay MUST NOT декодировать PAYLOAD (opaque forward).
- Relay MUST применить rate-limit: 1 MiB/s per-peer, 100 fps per-peer.
- Relay MUST применить dedup cache (§6.9).
- Relay MUST NOT пересылать `STORE_MAILBOX` (это работа mailbox-узла, отдельная роль).
- Relay не гарантирует доставку (best-effort, fire-and-forget).
- Relay MUST NOT store-and-forward в v1.0.

### 6.7. Mesh: MTU и фрагментация

| Домен | `MAX_FRAME` | HEADER | `fragment_meta` | MAX `fragment_chunk` | Noise nonce | Noise-тег |
|---|---|---|---|---|---|---|
| Mesh-WiFi | 1400 B | 16 B | 36 B | 1324 B | 8 B | 16 B |
| Mesh-BLE | 512 B | 16 B | 36 B | 436 B | 8 B | 16 B |

Фрагмент на проводе = `nonce(8) || Noise.Encrypt(HEADER(16) || fragment_meta(36) || fragment_chunk(≤ MAX_*_FRAG_DATA))`. Noise_XX добавляет к каждому транспортному сообщению 16 байт Poly1305-тега, поэтому `16 + 36 + MAX_*_FRAG_DATA + 8 + 16 == MAX_MESH_*_FRAME` ровно. Сам фрейм `zero://` вместе с заголовком и подписью не превышает `MAX_FRAME − 24`: 1376 B для Wi-Fi и 488 B для BLE. Фрейм большего размера MUST быть фрагментирован.

**Явный nonce (только mesh):** в Mesh-WiFi и Mesh-BLE сообщения могут теряться и приходить не по порядку, поэтому каждому транспортному сообщению предшествует его Noise nonce (u64 BE, открытым текстом). Отправитель MUST увеличивать nonce на 1 для каждого сообщения и MUST NOT повторять его в пределах сессии. Получатель MUST вести скользящее окно на 1024 nonce, отбрасывать уже виденные и более старые и обновлять окно только после успешной проверки тега. В QUIC stream и TCP порядок гарантирован, там nonce остаётся неявным.

1400 B — Wi-Fi MTU без IP-фрагментации. 512 байт — максимальный размер полезной нагрузки ATT-атрибута в BLE 5.0 (при согласованном ATT MTU до 517 байт).

Реализация MUST использовать `MAX_FRAME = min(512, ATT_MTU − 3)` для BLE (3 байта — заголовок ATT). При `ATT_MTU < 515` предел данных уменьшается до `MAX_FRAME − 76`, и число фрагментов растёт (до 65535, см. §6.8).

Для Wi-Fi Direct — аналогично `MAX_FRAME = min(1400, path_MTU − IP_hdr − UDP_hdr)` при передаче через UDP.

**Правило:** originator фрагментирует; relay MUST NOT фрагментировать и MUST NOT реассемблировать.

Что фрагментируется: PAYLOAD исходного фрейма (и SIGNATURE, если она есть). SIGNATURE — последние 64 байта тела; она режется вместе с ним и может пересекать границу фрагментов. Заголовок не фрагментируется — каждый фрагмент имеет свой 16B заголовок с тем же SEQ, `REQ_ID`, TYPE, но с `FRAGMENTED=1` (для всех) и `MORE_FRAGMENTS=1` (для всех, кроме последнего).

### 6.8. Fragment format (FRAGMENTED=1)

PAYLOAD каждого фрагмента = `fragment_meta (36 байт) || fragment_chunk`:

```text
fragment_meta (36 bytes):
  orig_body_length:       u32 BE   // длина PAYLOAD(+SIGNATURE) оригинала; HEADER не входит
  fragment_index:         u16 BE   // 0..N-1
  fragment_count:         u16 BE   // общее число фрагментов, 1..=65535
  orig_signature_at_end:  u8       // 1 если оригинал заканчивается на SIGNATURE
  orig_flags:             u8       // FLAGS исходного целого фрейма; биты 0x04, 0x20, 0x40 обнулены
  reserved:               2 B      // MUST быть 0x00*2, иначе BAD_REQUEST
  fragment_hash:          16 B     // BLAKE3("zero-v1-frag\0" || fragment_index_be16 || fragment_chunk)[0..16]
  sender_hint:            8 B      // BLAKE3("zero-v1-sender\0" || sender_device_x25519)[0..8]

fragment_chunk:           [var]    // часть оригинального PAYLOAD (или SIGNATURE)
```

`orig_body_length = orig_payload_len + (orig_HAS_SIGNATURE ? 64 : 0)`. 16-байтовый HEADER исходного фрейма не фрагментируется и не входит в `orig_body_length`. Получатель восстанавливает исходный фрейм как `orig_header || reassembled_body`, где `orig_header` берётся из заголовка любого фрагмента с заменами:

- `FLAGS := orig_flags` (`MESH_TRANSIT`, `MORE_FRAGMENTS` и `FRAGMENTED` в нём равны 0)
- `TTL := 0x00`
- `LENGTH := orig_body_length − (orig_signature_at_end ? 64 : 0)`

При `orig_signature_at_end = 1` последние 64 байта собранного тела — это SIGNATURE; они передаются в `Ed25519.Verify`.

**Правила:**

- `FRAGMENTED=1` на всех фрагментах, включая последний.
- `MORE_FRAGMENTS=1` на фрагментах `0..N-2`, `MORE_FRAGMENTS=0` на последнем (N-1).
- FLAGS фрагмента содержит только транспортные биты: `MESH_TRANSIT`, `MORE_FRAGMENTS`, FRAGMENTED. `HAS_SIGNATURE` MUST быть 0; `COMPRESSED`, `ENCRYPTED`, `HAS_SIGNATURE` и `RESPONSE` исходного фрейма передаются в `orig_flags`.
- `orig_signature_at_end` MUST совпадать с битом `HAS_SIGNATURE` в `orig_flags`; иначе → `ERROR 0x05 BAD_REQUEST`.
- `fragment_count` — u16 BE, допустимый диапазон `1..=65535`; 0 → `ERROR 0x05 BAD_REQUEST`.
- SEQ, `REQ_ID`, TYPE, VERSION — одинаковые у всех фрагментов.
- TTL декрементируется каждым relay'ем на каждом фрагменте.
- Реассемблирование (только конечным получателем): по `(sender_hint, SEQ)` + `fragment_index`, буфер до `orig_body_length`, таймаут 60 с, максимум 32 одновременных реассемблирований на peer.
- `sender_hint` одинаков у всех фрагментов фрейма и указывает на устройство, создавшее фрейм, а не на relay. Он нужен только для выбора буфера сборки и MUST NOT использоваться как доказательство отправителя.
- После сборки — проверка SIGNATURE или AEAD-тега исходного фрейма, затем проверка SEQ (§4.3).
- `fragment_hash` — для ранней отбраковки битых фрагментов (BLE часто теряет пакеты), не для криптографии.

### 6.9. Dedup cache (relay)

- Ключ: `frame_hash = BLAKE3("zero-v1-frame\0" || canonical_header_no_ttl || PAYLOAD)`.
  - Для фрагментов: `frame_hash = BLAKE3("zero-v1-frame\0" || canonical_header_no_ttl || fragment_meta || fragment_chunk)`.
  - MUST NOT дедуплицировать только по `(identity, SEQ)` — это отбросит все фрагменты, кроме первого.
- Размер: `DEDUP_CACHE_SIZE = 8192` записей (LRU, ~1 MiB памяти).
- TTL записи: `DEDUP_TTL = 120` с.
- Если `frame_hash` в кэше → drop (без ERROR, это не ошибка).
- `TTL=0` при `MESH_TRANSIT=1` → drop (без ERROR).

### 6.10. Bridge Node

- Bridge — Full Node с выходом в internet.
- MUST выставить `FLAGS.MESH_TRANSIT=1`, `TTL=15` при переходе internet→mesh.
- MUST NOT менять PAYLOAD или SIGNATURE.
- MUST NOT декодировать ZeroText.
- MUST NOT работать как relay без явного opt-in.
- v1.0: Bridge = только mesh↔internet мост. Bridge-to-Web (HTML→ZeroText шлюз) — вне scope v1.0 (см. §11).

### 6.11. Keepalive и сессии

- `PING`, если узел сам ничего не отправлял `KEEPALIVE_INTERVAL` (30 с).
- `SESSION_TIMEOUT = 90` с без единого принятого фрейма → разрыв.
- Узел MUST перепроверять устройство собеседника не реже, чем раз в 30 с: сертификат мог истечь, а новый манифест — отозвать его. При неудаче → ERROR (`0x07`, `0x0A`, `0x0B`, `0x0C`) и разрыв.
- Сессионные ключи — только в RAM; при рестарте теряются.
- 0-RTT MUST NOT использоваться.
- Forward secrecy: ephemeral X25519 в каждом Noise_XX handshake.

---

## 7. Commands & ZeroText

### 7.1. Реестр TYPE

| TYPE | Имя | Класс | Направление |
|---|---|---|---|
| `0x01` | `PING` | Control | request → `PONG` |
| `0x02` | `PONG` | Control | response |
| `0x03` | `HELLO` | Control | request → `HELLO` (response) |
| `0x10` | `FIND_NODE` | DHT | request → `NODES` |
| `0x11` | `NODES` | DHT | response |
| `0x12` | `DHT_PUT` | DHT | request → `DHT_ACK` |
| `0x13` | `DHT_GET` | DHT | request → `DHT_VALUE` |
| `0x14` | `DHT_VALUE` | DHT | response |
| `0x15` | `DHT_ACK` | DHT | response |
| `0x20` | `GET_RESOURCE` | Resources | request → MANIFEST / DATA / ERROR |
| `0x21` | `RESOURCE_MANIFEST` | Resources | response (mutable) |
| `0x22` | `IMMUTABLE_MANIFEST` | Resources | response (immutable multi-chunk) |
| `0x23` | `DATA_RESPONSE` | Resources | response (inline data) |
| `0x24` | `CHUNK_REQ` | Resources | request → `CHUNK_DATA` |
| `0x25` | `CHUNK_DATA` | Resources | response |
| `0x26` | `SUBSCRIBE` | Resources | request → `RESOURCE_MANIFEST`/`ERROR` |
| `0x27` | `UNSUBSCRIBE` | Resources | request → `SUBSCRIBE_ACK` |
| `0x28` | `SUBSCRIBE_ACK` | Resources | response |
| `0x30` | `MSG_PRIVATE` | Messaging | request → `MSG_ACK` |
| `0x31` | `MSG_FEED` | Messaging | fire-and-forget |
| `0x32` | `MSG_ACK` | Messaging | response |
| `0x40` | `STORE_MAILBOX` | Mailbox | request → `MSG_ACK` |
| `0x41` | `GET_MAILBOX` | Mailbox | request → `MAILBOX_RESPONSE` |
| `0x42` | `MAILBOX_RESPONSE` | Mailbox | response |
| `0xFF` | ERROR | Control | response / unsolicited |

**Правила:**

- Все request MUST получить парный response или ERROR с тем же `REQ_ID`.
- `MSG_FEED` — исключение (fire-and-forget).
- Ответы имеют `FLAGS.RESPONSE=1` и `REQ_ID` запроса.
- Неизвестный TYPE → `ERROR 0x04 NOT_SUPPORTED` (если есть сессия).
- `HELLO` существует только в minor ≥ 1 (§6.3); в minor-0-сессии это неизвестный TYPE.
- `SUBSCRIBE`/`UNSUBSCRIBE`/`SUBSCRIBE_ACK` требуют согласованного бита `PUSH_SUBSCRIBE` (§7.2.10); без него — `ERROR 0x04`.
- `0x00`, `0x04..0x0F`, `0x16..0x1F`, `0x29..0x2F`, `0x33..0x3F`, `0x43..0x4F`, `0x50..0xFE` — reserved.

### 7.2. PAYLOAD-схемы

#### 7.2.1. PING / PONG

```text
PING (0x01):
  mode:    u8       // 0x00 = normal, 0x01 = request observed address
  nonce:   u64 BE   // echoed in PONG

PONG (0x02):
  nonce:      u64 BE
  [mode=0x01 from PING:]
  ip_version: u8          // 4 or 6
  ip_bytes:   4 or 16 B
  port:       u16 BE
```

#### 7.2.2. FIND_NODE / NODES

```text
FIND_NODE (0x10):
  target_key: 32 B

NODES (0x11):
  count:   u8       // ≤ 20
  peers[count]:
    identity_pubkey: 32 B
    device_pubkey:   32 B
    ip_version:      1 B
    ip_bytes:        4 or 16 B
    port:            u16 BE
    last_seen:       u64 BE
```

#### 7.2.3. DHT_PUT / DHT_GET / DHT_VALUE / DHT_ACK

```text
DHT_PUT (0x12):
  key:               32 B
  record_type:       u8        // 0x01..0x05
  ttl_seconds:       u32 BE    // ≤ 86400 (manifests), ≤ 3600 (provider/peer)
  record_data_len:   u32 BE
  record_data:       [var]
  signer_identity:   32 B
  record_signature:  64 B      // Ed25519(signer, "zero-v1-dht\0" || key || record_type || be32(ttl) || record_data)

DHT_GET (0x13):
  key:          32 B
  record_type:  u8     // hint

DHT_VALUE (0x14):
  key:               32 B
  record_type:       u8
  ttl_remaining:     u32 BE
  record_data_len:   u32 BE
  record_data:       [var]
  signer_identity:   32 B
  record_signature:  64 B

DHT_ACK (0x15):
  status: u8      // 0x00 = stored, 0x01 = rejected
```

#### 7.2.4. GET_RESOURCE

```text
GET_RESOURCE (0x20):
  mode: u8
    // 0x00 = mutable path
    // 0x01 = immutable
  [mode=0x00:]
    identity_pubkey:  32 B
    path_hash:        32 B
  [mode=0x01:]
    merkle_root:      32 B
```

| Запрос | Что есть у узла | Ответ |
|---|---|---|
| `mode=0x00` | манифест | `RESOURCE_MANIFEST`: `body \|\| signature` (§5.3), в том числе tombstone |
| `mode=0x01` | файл из одного чанка | `DATA_RESPONSE` с `chunk_index=0`, `chunk_count=1` |
| `mode=0x01` | файл из нескольких чанков | `IMMUTABLE_MANIFEST` (§5.5) |
| любой | ничего | `ERROR 0x01 NOT_FOUND` |

- Ответ ровно один. Клиент MUST принимать `IMMUTABLE_MANIFEST` и для файла из одного чанка.
- Неизвестный `mode`, нехватка или избыток байт → `ERROR 0x05`.
- Обнаружив форк, узел MUST NOT отдавать манифест этого ресурса и отвечает `ERROR 0x0B`.
- Подписанный tombstone — это ответ, а не ошибка: только так клиент отличит удаление, подтверждённое владельцем, от `NOT_FOUND`, который может вернуть любой узел.

#### 7.2.5. CHUNK_REQ / CHUNK_DATA

```text
CHUNK_REQ (0x24):
  merkle_root:  32 B
  chunk_index:  u32 BE
  wants_proof:  u8       // 0x00 | 0x01

CHUNK_DATA (0x25):
  merkle_root:     32 B
  chunk_index:     u32 BE
  chunk_data_len:  u32 BE
  chunk_data:      [var]
  [wants_proof=1:]
    sibling_count:  u8          // 0..=22, иначе ERROR 0x12 MERKLE_MISMATCH
    sibling_hashes: [count]*32 B   // от листьев к корню; узел без пары sibling не имеет (§5.4)
```

- `sibling_count` присутствует тогда и только тогда, когда в запросе `wants_proof=1`; у файла из одного чанка он равен 0. Лишние байты в конце — ошибка.
- `chunk_data_len` — 1..=`CHUNK_SIZE`. `merkle_root` и `chunk_index` MUST повторять запрос.
- `wants_proof`, кроме 0 и 1, → `ERROR 0x05`. Нет файла или чанка с таким номером → `ERROR 0x10 CHUNK_NOT_FOUND`.
- Раздающий узел SHOULD сверить чанк с деревом перед отправкой: испорченный на диске файл — это `0x10`, а не чужая вина.
- Клиент MAY держать несколько `CHUNK_REQ` в полёте. Порядок ответов не гарантируется, они различаются по `REQ_ID`.

#### 7.2.6. MSG_PRIVATE / MSG_FEED / MSG_ACK

```text
MSG_PRIVATE (0x30):   // FLAGS.ENCRYPTED=1, FLAGS.HAS_SIGNATURE=0
  message_id:           16 B     // random
  to_identity:          32 B
  to_device_pubkey:     32 B
  from_identity:        32 B
  from_device_pubkey:   32 B
  nonce24:              24 B
  ciphertext:           [var]    // XChaCha20-Poly1305.Seal(key_aead, nonce24, plaintext, AAD)
  // AAD = header_no_ttl || message_id || to_identity || to_device_pubkey
  //       || from_identity || from_device_pubkey
  // key_aead = HKDF(salt=0x00*32, ikm=X25519(from_device_priv, to_device_pubkey),
  //                 info="zero-v1-aead\0", len=32)
  // plaintext = ZeroText message body

MSG_FEED (0x31):      // FLAGS.HAS_SIGNATURE=1, FLAGS.ENCRYPTED=0
  post_id:              16 B
  author_identity:      32 B
  author_device_pubkey: 32 B     // привязка SEQ (§4.3) и проверка device cert
  content_len:          u32 BE
  content:              [var]    // ZeroText
  // outer SIGNATURE = Ed25519(author_identity, "zero-v1-frame\0" || header_no_ttl || PAYLOAD)

MSG_ACK (0x32):
  message_id:  16 B
  status:      u8
    // 0x00 = DELIVERED
    // 0x01 = MAILBOX_STORED
    // 0x02 = REJECTED
```

Фан-аут `MSG_PRIVATE`: отправитель шлёт N отдельных копий — по одной на каждое устройство получателя из `IDENTITY_MANIFEST` (до 16). Каждая копия имеет свой `nonce24`, свой `to_device_pubkey`, свой ciphertext (ECDH с конкретным устройством). Все копии имеют один `message_id`, чтобы получатель мог дедуплицировать и отправитель — корреллировать ACK.

Верификация `MSG_PRIVATE` на получателе:

1. `from_device_pubkey ∈ from_identity.devices` (по актуальному `IDENTITY_MANIFEST`).
2. device cert не истёк и не в revoked.
3. `key_aead = HKDF(salt=0x00*32, ikm=X25519(my_device_priv, from_device_pubkey), info="zero-v1-aead\0", len=32)`.
4. `plaintext = XChaCha20-Poly1305.Open(key_aead, nonce24, ciphertext, AAD)`.
5. Если Open вернул ошибку → `ERROR 0x02 BAD_SIGNATURE`.
6. Если `message_id` уже виден → drop (dedup).

Верификация `MSG_FEED` на получателе:

1. `author_device_pubkey ∈ author_identity.devices` (по актуальному `IDENTITY_MANIFEST`), device cert не истёк и не в revoked.
2. SIGNATURE валидна под `author_identity`.
3. SEQ проверяется по `(author_identity, author_device_pubkey)` (§4.3), в том числе если фрейм пришёл через relay.

#### 7.2.7. STORE_MAILBOX / GET_MAILBOX / MAILBOX_RESPONSE

```text
mailbox_entry (общий формат для STORE_MAILBOX и MAILBOX_RESPONSE):
  message_id:           16 B
  from_identity:        32 B
  from_device_pubkey:   32 B
  to_device_pubkey:     32 B
  nonce24:              24 B
  ciphertext_len:       u32 BE
  ciphertext:           [var]
  stored_at:            u64 BE   // sender MUST set 0x00*8 в STORE_MAILBOX; mailbox node заполняет на приёме

STORE_MAILBOX (0x40):           // без ENCRYPTED и HAS_SIGNATURE; FLAGS — см. ниже
  to_identity:  32 B            // кому адресовано (identity получателя)
  mailbox_ttl:  u32 BE          // ≤ 259200 (72 ч)
  entry:        mailbox_entry   // ПОЛНЫЙ формат, без урезаний

GET_MAILBOX (0x41):
  identity:       32 B
  since_timestamp: u64 BE   // 0 = с начала
  cursor:         32 B      // 0x00*32 = первая страница
  max_entries:    u16 BE    // ≤ 100

MAILBOX_RESPONSE (0x42):
  count:        u16 BE
  entries:      [count] * mailbox_entry
  next_cursor:  32 B        // 0x00*32 = больше нет
```

FLAGS в `STORE_MAILBOX`: `ENCRYPTED` и `HAS_SIGNATURE` MUST быть 0.

- Напрямую через internet: `FLAGS = 0x00` (или `0x01` при сжатии).
- Через Mesh/BLE: дополнительно `MESH_TRANSIT` (`0x04`), а при фрагментации — `FRAGMENTED` (`0x40`) и `MORE_FRAGMENTS` (`0x20`). Relay по-прежнему не пересылает `STORE_MAILBOX` (§6.6).

Причина запрета `ENCRYPTED` и `HAS_SIGNATURE`: mailbox-узел не является получателем и не имеет ключей для расшифровки; конфиденциальность и аутентичность обеспечиваются внутри ciphertext через AEAD, тег которого привязан к метаданным через AAD (см. ниже). Frame-level Ed25519-подпись на `STORE_MAILBOX` не ставится: mailbox-узел её не проверяет (по §6.6), а получатель получает `mailbox_entry` в `MAILBOX_RESPONSE` уже без внешнего конверта.

AAD для ciphertext в `mailbox_entry` (MUST):

```text
AAD = "zero-v1-mailbox\0"
    || message_id
    || to_identity
    || to_device_pubkey
    || from_identity
    || from_device_pubkey
```

где `to_identity` берётся из `STORE_MAILBOX.to_identity` (на этапе записи) либо из `GET_MAILBOX.identity` (на этапе выдачи — они равны). Поле `stored_at` не входит в AAD (это метадата mailbox-узла; её изменение не должно ломать расшифровку).

**Ключ:**

```text
// отправитель: ikm = X25519(from_device_priv, to_device_pubkey)
// получатель:  ikm = X25519(my_device_priv,   from_device_pubkey)
key_aead = HKDF(salt=0x00*32, ikm, info="zero-v1-aead\0", len=32)
```

Верификация на получателе (в `MAILBOX_RESPONSE`) — получатель обязан:

1. Проверить `entry.to_device_pubkey` ∈ активных устройств его `IDENTITY_MANIFEST`.
2. По `entry.from_identity` получить актуальный `IDENTITY_MANIFEST` отправителя (из кэша или DHT).
3. Проверить, что `entry.from_device_pubkey` ∈ devices этого манифеста, `stored_at ∈ [not_before, not_after]` и ключ ∉ revoked. Кроме того, MUST выполняться `now − MAILBOX_MAX_TTL ≤ stored_at ≤ now + 300`: иначе mailbox-узел мог бы указать старую дату и провести истёкший сертификат. При провале — drop entry без расшифровки.
4. Построить AAD с `to_identity = GET_MAILBOX.identity`.
5. Вычислить `key_aead` и выполнить `XChaCha20-Poly1305.Open(key_aead, nonce24, ciphertext, AAD)`.
6. При провале — drop entry с `ERROR 0x02 BAD_SIGNATURE`.
7. `message_id` в dedup-кэше → drop.

Шаги 2–3 MUST NOT пропускаться: AEAD доказывает только владение ключом `from_device_pubkey`, а его принадлежность `from_identity` подтверждает только device cert.

**Правила:**

- `stored_at` устанавливается mailbox-узлом в момент приёма `STORE_MAILBOX` (unix seconds UTC). Отправитель в `STORE_MAILBOX` MUST передать `stored_at = 0x0000000000000000`; mailbox-узел MUST перезаписать это поле. В `MAILBOX_RESPONSE` `stored_at` — фактическое время хранения.
- `since_timestamp` в `GET_MAILBOX` фильтрует именно по `stored_at` (не по времени отправителя). Других timestamp в mailbox-контексте нет; `stored_at` доверяют только в границах, проверяемых получателем (шаг 3).
- `delete_after_delivery` — безусловно в v1.0. Запись удаляется сразу после подтверждённой выдачи в `MAILBOX_RESPONSE`. MUST NOT интерпретировать `mailbox_ttl` как битовую маску: это u32 секунд, никаких флагов внутри `mailbox_ttl` нет.
- Авторизация `GET_MAILBOX`: сервер проверяет Noise peer → device cert → `identity == GET_MAILBOX.identity`. Если нет → `ERROR 0x0C UNAUTHORIZED`.
- `STORE_MAILBOX` отправитель шлёт N копий (по одной на устройство получателя), каждая с отдельным `nonce24` и ciphertext.
- Квота mailbox-узла: `MAILBOX_FULL` (`0x0E`) при переполнении.
- `mailbox_ttl > 72 ч` → `ERROR 0x0F MAILBOX_TTL_EXCEEDED`.

#### 7.2.8. ERROR

```text
ERROR (0xFF):
  code:          u8
  message_len:   u16 BE
  message:       [var]        // UTF-8, ≤ 512 B
  related_req_id: u32 BE      // 0 = unsolicited
```


#### 7.2.9. HELLO

```text
HELLO (0x03):
  min_version: u8       // наименьший minor, который узел умеет (текущий: 1)
  max_version: u8       // наибольший minor, который узел умеет (текущий: 1)
  features:    u64 BE   // битовая маска возможностей; лишние биты молча игнорируются
```

| Бит | Имя | Смысл |
|---|---|---|
| `0x01` | `PARALLEL_STREAMS` | получатель принимает параллельные сессии для чанков: по QUIC — дополнительные streams того же соединения (§6.2), по TCP — отдельные соединения к тому же адресу |
| `0x02` | `PUSH_SUBSCRIBE` | получатель принимает `SUBSCRIBE` и шлёт push о новых версиях (§7.2.10) |

Ровно 10 B. `min_version > max_version` — `ERROR 0x05`. Направление и порядок — §6.3: запрос только от инициатора, только первым фреймом; ответ только первым фреймом отвечающего.

#### 7.2.10. SUBSCRIBE / UNSUBSCRIBE / SUBSCRIBE_ACK и push

```text
SUBSCRIBE (0x26) и UNSUBSCRIBE (0x27):
  mode:       u8        // 0x00 = mutable; прочие значения в этой редакции не определены
  identity:   32 B
  path_hash:  32 B
```

- `SUBSCRIBE` на существующий ресурс отвечает текущим `RESOURCE_MANIFEST` (`RESPONSE=1`, тот же `REQ_ID`) и создаёт подписку на этой сессии. Ресурса нет — `ERROR 0x01 NOT_FOUND`, подписка не создаётся. Неизвестный `mode` — `ERROR 0x05`.
- `UNSUBSCRIBE` отвечает пустым `SUBSCRIBE_ACK` (`0x28`, `RESPONSE=1`, тот же `REQ_ID`) и снимает подписку этой сессии. Идемпотентно: подписки не было — всё равно `SUBSCRIBE_ACK`.
- Push: сведения о новой версии манифеста. Отправляется только на живой сессии, только при согласованном бите `PUSH_SUBSCRIBE` и только если `sequence` больше уже отправленной этому подписчику: та же версия повторно не шлётся. Формат — обычный `RESOURCE_MANIFEST`, но `RESPONSE=0` и `REQ_ID=0` (незапрошенный). Подписываться на immutable-ресурс бессмысленно: он не меняется, и `mode` для него в этой редакции не определён.
- Подписка живёт только пока жива сессия. После её закрытия она исчезает у обеих сторон; возобновление — новым `SUBSCRIBE` на новой сессии. Как часто проверять обновления и доставать чанки, решает реализация: push несёт манифест, а чанки подписчик запрашивает сам (`CHUNK_REQ`, §5.7).

### 7.3. Реестр ошибок

| Код | Имя | Когда |
|---|---|---|
| `0x00` | OK | reserved (не используется в ERROR) |
| `0x01` | `NOT_FOUND` | ресурс/manifest/запись не найдены |
| `0x02` | `BAD_SIGNATURE` | Ed25519/AEAD-тег невалиден, или `mime hint ≠ manifest.mime` |
| `0x03` | `RATE_LIMIT` | превышен лимит relay/сервера |
| `0x04` | `NOT_SUPPORTED` | неизвестный TYPE/VERSION/флаг |
| `0x05` | `BAD_REQUEST` | malformed PAYLOAD |
| `0x06` | `TOO_LARGE` | `PAYLOAD > MAX_FRAME` |
| `0x07` | EXPIRED | TTL истёк / запись просрочена |
| `0x08` | `SEQUENCE_REPLAY` | SEQ в окне, но уже виден; манифест старее `max_sequence` (§8.6) |
| `0x09` | `SEQUENCE_TOO_OLD` | `SEQ < last_seq - WINDOW` |
| `0x0A` | `KEY_REVOKED` | device cert отозван / identity manifest revoked |
| `0x0B` | `FORK_DETECTED` | два валидных манифеста с одинаковым sequence |
| `0x0C` | UNAUTHORIZED | `GET_MAILBOX` / `STORE_MAILBOX` от чужого identity |
| `0x0D` | TIMEOUT | не дождались ответа |
| `0x0E` | `MAILBOX_FULL` | квота mailbox-узла превышена |
| `0x0F` | `MAILBOX_TTL_EXCEEDED` | `mailbox_ttl > 72 ч` |
| `0x10` | `CHUNK_NOT_FOUND` | чанк отсутствует у пира |
| `0x11` | `MANIFEST_INVALID` | manifest не проходит проверки |
| `0x12` | `MERKLE_MISMATCH` | Merkle proof не сходится |
| `0x13` | `VERSION_UNSUPPORTED` | `VERSION ≠ 0x01` |

### 7.4. ZeroText — грамматика v1.0

Line-based, без HTML/CSS/JS, без исполняемого кода.

**Подготовка текста** (до разбора, в этом порядке):

1. Документ больше 1 MiB → отклонить (`ERROR 0x06 TOO_LARGE`).
2. Невалидный UTF-8 → отклонить (`ERROR 0x05 BAD_REQUEST`).
3. Удалить BOM в начале, управляющие символы направления U+202A..U+202E и U+2066..U+2069, а также C0, DEL и C1, кроме `\n` и `\t`. Удаление `\r` превращает CRLF в LF. Удаление ESC не даёт документу управлять терминалом. ZWJ и ZWNJ сохраняются.

Других причин отклонить документ нет. Строка, не подходящая ни под один блок, — это paragraph. Разметка, не подходящая под правила ниже, в том числе ссылка с запрещённым URL, показывается исходным текстом.

**Block-level:**

```text
block         := heading | subheading | subsubheading | quote | list_item
               | hr | link_block | media_block | code_block | paragraph

heading       := "#" SP text NEWLINE
subheading    := "##" SP text NEWLINE
subsubheading := "###" SP text NEWLINE
quote         := quote_line+
quote_line    := ">" (SP text)? NEWLINE
list_item     := ("*" | number ".") SP text NEWLINE
number        := 1*3DIGIT
hr            := "---" NEWLINE
link_block    := "=>" SP url SP text NEWLINE
media_block   := "!>" SP url (SP text)? NEWLINE
code_block    := "```" lang NEWLINE content "```" NEWLINE
paragraph     := (text NEWLINE)+
```

- Пробелы в конце строки отбрасываются (кроме `content`). `text` в блоках не пуст. Последняя строка может не иметь NEWLINE.
- Маркер блока стоит в самом начале строки. Пустая строка завершает paragraph и quote.
- Нумерация: первый нумерованный пункт получает написанный номер, каждый следующий подряд — на 1 больше предыдущего, что бы ни было написано. Пустые строки между пунктами её не прерывают.
- `lang` не содержит `` ` ``. `content` не разбирается. Если закрывающей строки `` ``` `` нет, открывающая строка — paragraph, а остальные разбираются как обычно.
- `text` в `link_block` не содержит вложенных ссылок: `[a](url)` там — обычный текст.

**Inline:**

```text
text   := inline*
inline := plain | bold | italic | code | link | escape
bold   := "**" non_empty "**"
italic := ("*" non_empty "*") | ("_" non_empty "_")
code   := "`" non_backtick+ "`"
link   := "[" text "]" "(" url ")"
escape := "\" ANY_CHAR
```

Разметка не переходит на другую строку. Разбор идёт слева направо:

1. `escape` и `code` важнее остального: внутри `code` нет ни `escape`, ни другой разметки. `\` в конце строки — обычный символ.
2. Текст ссылки не содержит `[` и `]` вне `escape` и `code`, поэтому `link` начинается с последней `[` перед `]`. Он не пуст, url не содержит пробелов и скобок `(`, `)` (их пишут как `%28`, `%29`).
3. Маркер `**`, `*` или `_` закрывает последний открытый такой же маркер, если между ними есть текст. Маркеры, открытые между ними, становятся текстом. Если закрывать нечего, маркер открывает новый элемент, а прежний открытый такой же становится текстом. Ссылка — отдельная область: пары через её границу не образуются.
4. Маркер не открывает элемент перед пробелом и не закрывает его после пробела. `_` не открывает элемент после буквы или цифры и не закрывает его перед ними, поэтому `snake_case_name` остаётся как есть. Для серии `*` подряд учитываются символы вокруг всей серии.
5. Подряд идущие `*` читаются парами. Исключение: если их не меньше трёх, а последним открыт `*`, первая звёздочка закрывает его. Поэтому `***a***` — жирный курсив.
6. Глубина вложенности bold, italic, code и link — не больше 2. Маркеры более глубокой разметки остаются текстом.

**URL-валидация:**

- Разрешены схемы `zero://` и `https://` (в нижнем регистре) и якорь `#anchor` в пределах той же страницы. Других относительных адресов нет.
- Якорь не пуст и не содержит второго `#`. Он ищется по правилам Anchor ID ниже; в `media_block` недопустим. Только так страница по адресу `zero://blake3:…` может ссылаться на себя: вписать в неё собственный хэш нельзя.
- `javascript:`, `data:`, `file:`, `http://` — запрещены (рендерятся как plain text).
- Max URL length = 2048 байт.
- URL с userinfo (`user:pass@host`) — запрещены. `@` после первого `/`, `?` или `#` допустим.
- Запрещены пробелы, управляющие символы, `\` (браузеры читают его как `/`) и пустой host.
- Адрес `zero://` полностью проверяется по §3.1–3.2 при переходе, а не при разборе документа.

Media block (`!> url`):

- Не загружается автоматически.
- Placeholder с кнопкой «Load» (кроме случая явного разрешения для `zero://` в mesh).
- MIME определяется из `RESOURCE_MANIFEST`/`IMMUTABLE_MANIFEST`, не из расширения URL.

**Лимиты** (символ — Unicode scalar value после подготовки текста):

| Параметр | Значение | При превышении |
|---|---|---|
| Max inline document size | 1 MiB | отклонить |
| Max line length | 10 000 символов | первые 10 000, `truncated` |
| Max block elements | 1 000 | первые 1 000, `truncated` |
| Max inline elements per line | 100 | первые 100, `truncated` |
| Max heading length | 200 символов (без разметки) | первые 200, `truncated` |
| Max link URL | 2048 байт | plain text |
| Max code block size | 100 KiB | первые 100 KiB по границе символа, `truncated` |
| Max inline nesting | 2 уровня | plain text |
| Max empty lines between blocks | 1 | лишние не отображаются |
| Max decompressed size | 16 MiB | отклонить фрейм (§4) |

Inline element для лимита — непрерывный фрагмент строки с одинаковым оформлением и одной ссылкой. Блоки после обрезанной строки, заголовка или кода разбираются как обычно; `truncated` — один признак на весь документ.

**Правила рендеринга:**

1. MUST NOT исполнять код.
2. MUST NOT загружать внешние ресурсы автоматически.
3. MUST NOT следовать redirect за пользователя.
4. При `truncated` — показать разобранные блоки и плашку «truncated».
5. `https://` — открывать внешним браузером, не встраивать webview.
6. `zero://` — резолвить внутри браузера (если разрешено).
7. `#anchor` — прокрутить текущую страницу, без обращения к сети.

**Anchor ID (v1.0)** строится из текста заголовка без разметки, после обрезки до 200 символов:

1. NFC, затем lowercase.
2. Пробельные символы → `-`. Удалить всё, кроме букв и цифр (Unicode Alphabetic и Numeric), `-` и `_`.
3. Схлопнуть повторы `-` и убрать `-` по краям.
4. Если такой slug уже занят, добавить `-1`, `-2` и так далее до первого свободного.

Заголовок без букв, цифр и `_` якоря не имеет. Fragment в URI (`#anchor`) декодируется из percent-encoding, приводится к NFC и ищется в карте `{slug → block_index}`. Явные `{#id}` — в v1.1.

Что НЕ поддерживается в v1.0: таблицы, сноски, определения, вложенные списки, HTML, CSS, JS, формы, iframe, автоплей, внешние шрифты, tracking pixels, inline SVG/math/LaTeX, `data:` URLs.

### 7.5. Версионирование и forward compatibility

- `VERSION = 0x01` в v1.0.
- Unknown VERSION → drop silently + log (не отвечать ERROR: собеседник может говорить на другой версии).
- Unknown TYPE (в v1.0-сессии) → `ERROR 0x04 NOT_SUPPORTED` (если есть active session).
- Unknown FLAGS-бит (`0x80`) → ERROR `0x04`.
- Unknown ERROR code → отобразить «unknown error: 0xXX», не падать.
- Unknown `record_type` в `DHT_VALUE` → игнорировать запись.
- Unknown TLV в manifest extensions → молча пропустить.
- Manifest с `version > 1` → `ERROR 0x11 MANIFEST_INVALID`.
- HELLO-frame не используется в v1.0. В v1.1 это первый фрейм сессии (§6.3): `VERSION` заголовка не меняется, согласуются minor-версия и feature-биты; отсутствие HELLO означает базовую v1.0.

---

## 8. Security Considerations

### 8.1. Криптографические домены

Три независимых префикса — `"zero-v1-frame\0"`, `"zero-v1-manifest\0"`, `"zero-v1-dht\0"` — исключают cross-protocol replay. Подпись фрейма невозможно предъявить как подпись manifest и наоборот.

### 8.2. Forward secrecy

Каждая сессия использует ephemeral X25519 в Noise_XX. 0-RTT отключён. Компрометация долгосрочного device X25519 не раскрывает прошлые сессии.

**Ограничение v1.0:** это относится только к транспорту. На уровне приложения (`MSG_PRIVATE`, `mailbox_entry`) forward secrecy нет: `key_aead` выводится из двух долгосрочных device-ключей и одинаков для всех сообщений этой пары устройств. Кто получил один из двух ключей и сохранённые ciphertext, прочитает всю их переписку. Это осознанный компромисс, как в PGP. Double Ratchet / One-Time Prekeys — в v1.1 (§11.1).

### 8.3. Compromise of a device key

- Отзыв device cert в `IDENTITY_MANIFEST` → все узлы, обновившие манифест, перестают принимать фреймы с этим device.
- Компрометация device X25519 не раскрывает другие устройства: у каждого свой ECDH.
- Компрометация identity Ed25519 = полная компрометация identity. Восстановления нет — адрес меняется.

### 8.4. DoS

- Relay rate limits (1 MiB/s, 100 fps).
- Dedup cache (8192 записей).
- `TTL=0` → drop.
- Zip-bomb: `MAX_DECOMPRESSED_SIZE = 16 MiB`.
- Frame timeout 30 с, quota 1 active frame per session.
- BLE: `MAX_FRAME=512 B`, no file transfer.
- Negative cache 5 мин (DHT flood).
- Mailbox: `MAILBOX_TTL ≤ 72h`, `delete_after_delivery` unconditional, quota на узел.
- Manifest extensions ≤ 16 KiB, body ≤ 64 KiB.
- revoked ≤ 32, devices ≤ 16 — предотвращает раздувание identity manifest.
- Path ≤ 1024 байт, document ≤ 1 MiB inline.

### 8.5. Privacy

- Relay не проверяет подпись, не декодирует PAYLOAD.
- Mailbox-узел видит только `to_identity`, `from_identity`, `stored_at` — но не plaintext (AEAD).
- Bootstrap DNS-seed выключен по умолчанию — DNS-провайдер не видит запросы.
- Provider list — публично видимая метадата (кто раздаёт какой контент). Пользователь MAY отключить публикацию provider list для своих чанков (тогда — только manual peer).
- ZeroText не загружает внешние ресурсы без клика.
- Объявление в mDNS (§6.4.1) показывает identity всем в локальной сети, а по нему устройство можно узнать и в другой сети. Поэтому объявлять себя узел MUST только на время раздачи, и пользователь MUST иметь возможность это отключить. Поиск identity ищущего не раскрывает.
- Скачанное узел отдаёт другим только с согласия пользователя: иначе любой, кто к нему подключится, узнает запросами `GET_RESOURCE`, что пользователь читал. По умолчанию раздаётся лишь опубликованное им самим.

### 8.6. Fork & rollback

- Fork detection (равный sequence, разные тела) → строгий reject.
- Без локального состояния `previous_manifest_hash` от отката не защищает: сравнить его не с чем. От отката защищает watermark (ниже).
- Tombstone и watermark защищают от «воскрешения» удалённых постов: tombstone — новые узлы (30 дней), watermark — узлы, которые его уже видели (бессрочно).
- `issued_at` не используется для разрешения конфликтов (часы сбиваются).

**Watermark.** Узел MUST хранить вне TTL-кэша запись `ManifestWatermark` для каждого известного identity (`IDENTITY_MANIFEST`) и для каждой известной пары `(identity, path_hash)` (`RESOURCE_MANIFEST`). Известный — тот, чей манифест узел принял для собственных проверок. Узел, который только хранит или пересылает чужие DHT-записи, watermark для них не создаёт: иначе поток новых identity заполнил бы его диск.

```text
ManifestWatermark {                  // локальное состояние, не wire-формат
    identity_pubkey:    [u8; 32]     // ключ записи; для RESOURCE_MANIFEST ещё path_hash
    max_sequence:       u64
    max_body_hash:      [u8; 32]     // BLAKE3("zero-v1-prev\0" || body)
    first_seen_at:      u64          // 0 = часам нельзя было верить (§8.8)
    last_accepted_at:   u64          // 0 = часам нельзя было верить
    compromised:        bool         // обнаружен форк
    gap: Option {
        gap_since_sequence: u64      // последняя версия до разрыва
        gap_since_hash:     [u8; 32]
        link_sequence:      u64      // какой версии не хватает следующей, сверху вниз
        link_hash:          [u8; 32] // её хэш из previous_manifest_hash
    }
}
```

- Запись MUST NOT удаляться по истечении `IDENTITY_MANIFEST_TTL` или `TOMBSTONE_TTL`. Удаление — только по явному действию пользователя (полный сброс доверия), с записью в audit-лог.
- `max_sequence` MUST NOT уменьшаться.
- При `compromised = true` ни один манифест этого identity (или ресурса) не принимается.

**Gap-accept.** v1.0 не позволяет запросить пропущенную версию, поэтому узел, который был оффлайн, принимает более новый манифест через разрыв (§3.4, шаг 2).

- Если `previous_manifest_hash == max_body_hash`, цепочка непрерывна и разрыв не записывается, даже когда номера идут не подряд.
- UI и лог SHOULD показывать «принято через разрыв», пока `gap` не пуст.
- Частота gap-accept не ограничивается: новый манифест подписывает только владелец identity, а задержка могла бы отложить отзыв украденного устройства.

**Закрытие разрыва.** Пропущенные версии можно получить позже любым путём. Они проверяются сверху вниз и `max_sequence` не меняют:

```text
m = манифест с валидной подписью, gap_since_sequence <= m.sequence < max_sequence
h = BLAKE3("zero-v1-prev\0" || m.body)

if m.sequence > link_sequence:                      drop, ERROR 0x08
if m.sequence == gap_since_sequence:                h == gap_since_hash ? drop : FORK_DETECTED
if h != link_hash:                                  m.sequence == link_sequence ? FORK_DETECTED : drop
if m.previous_manifest_hash == gap_since_hash:      gap = None          // цепочка восстановлена
else if m.sequence == gap_since_sequence + 1:       FORK_DETECTED
else: link_sequence = m.sequence - 1;  link_hash = m.previous_manifest_hash
```

Если до закрытия разрыва возник новый, `gap_since_*` не меняется, а `link_*` берётся из нового манифеста.

**Чего это не лечит:** форк внутри пропущенного участка остаётся незамеченным, пока узел не увидит одну из конфликтующих версий или их потомков. При первом знакомстве с identity watermark ещё нет, и узел не отличит устаревший манифест от последнего.

### 8.7. BLE / mesh

- Фрагментация с `fragment_hash` (16 B) — ранняя отбраковка.
- Originator-only фрагментация — relay не перефрагментирует.
- Dedup по `frame_hash` включает `fragment_meta` — фрагменты не коллидируют.
- Mesh не поддерживает store-and-forward (кроме explicit `STORE_MAILBOX`).
- Bridge-to-Web не реализуется в v1.0 (юридические и privacy риски).

### 8.8. Тайминги и часы

- `issued_at` допустимо отклонение ≤ 300 с.
- Mailbox `stored_at` — по часам mailbox-узла, не отправителя (защита от подмены времени).
- `since_timestamp` в `GET_MAILBOX` — фильтр по `stored_at` mailbox-узла.

**Мягкий режим (правило реализации):** если узел работает в изолированном mesh-домене без доступа к NTP/internet либо его системное время раньше 2026-01-01, проверки `not_before` / `not_after` и `issued_at` не приводят к отказу. Узел опирается на монотонность sequence и на `previous_manifest_hash` соседних версий (§3.4, §8.6). Проверки подписей, revoked и срока жизни сертификата (180 дней) MUST выполняться всегда. После восстановления часов узел MUST повторить пропущенные проверки.

### 8.9. Implementation notes

- Rust: snow (Noise_XX), quinn (QUIC), x25519-dalek, ed25519-dalek, chacha20poly1305 (XChaCha20), blake3, zstd, hkdf, sha2.
- Парсер ZeroText — без regex, линейный (защита от ReDoS).
- Все буферы — с явными лимитами (никаких unbounded Vec на wire-данных).
- Constant-time сравнение для хэшей/тегов (использовать subtle).
- Ed25519: строгая проверка (`verify_strict`), публичные ключи малого порядка отклоняются.
- Секретные ключи обнуляются при освобождении (zeroize).

---

## 9. Test Vectors

Все векторы воспроизводимы. Они посчитаны двумя независимыми реализациями: на Python (libsodium, OpenSSL, blake3) и на Rust (`src/`).

**Ключи и общие данные.** Только для тестов.

```text
identity A:  seed = 0xA1 * 32
  public     = bc7cbcb5636375fa1d82434d466724d92377f53b980695dd49d26d0ce12205a5
device A:    X25519 private = 0xA2 * 32
  public     = 3c5c6ce2dd99e10d2c3de05d773aa15e3e6d971ed4e41389c93b4bbdda177212
identity B:  seed = 0xB1 * 32
  public     = 4721b5b632272e65a68dda7ac25b4185f8b01916db185c14287db92e2b770fae
device B:    X25519 private = 0xB2 * 32
  public     = db48257e1237976a74ad8cfedca00213408fe89ac6251f1b930245f242b5c31a

key_aead (device A <-> device B, §4.6)
             = 12b212aad42f7cd9240245e02fb638c641557471249f3a66396c277f23479341
TEXT         = "# Hello\n"  (23 20 48 65 6c 6c 6f 0a)
```

### 9.1. Заголовок — визуальная раскладка

```text
Byte  0    1    2    3    4    5    6    7    8    9   10   11   12   13   14   15
     ┌────┬────┬────┬────┬────────────────┬────────────────┬────────────────┐
     │VER │TYPE│FLG │TTL │    REQ_ID      │      SEQ       │     LENGTH     │
     └────┴────┴────┴────┴────────────────┴────────────────┴────────────────┘
     │ 1B │ 1B │ 1B │ 1B │    4B BE       │    4B BE       │    4B BE       │
```

### 9.2. Test Vector 1 — PING (minimal)

```text
VERSION     = 0x01
TYPE        = 0x01 (PING)
FLAGS       = 0x00
TTL         = 0x00
REQ_ID      = 0x00000001
SEQ         = 0x00000001
LENGTH      = 0x00000009  (PAYLOAD = mode(1) + nonce(8))
PAYLOAD     = 0x00 || 0x00 0x00 0x00 0x00 0x00 0x00 0x00 0x01
HAS_SIGNATURE = 0

Full frame (25 bytes):
01 01 00 00 00 00 00 01 00 00 00 01 00 00 00 09 00 00 00 00 00 00 00 00 01
```

**Разбор:**

- `01` VERSION
- `01` `TYPE=PING`
- `00` FLAGS
- `00` TTL
- `00 00 00 01` `REQ_ID`
- `00 00 00 01` SEQ
- `00 00 00 09` `LENGTH=9`
- `00` `PING.mode=0` (normal)
- `00 00 00 00 00 00 00 01` PING.nonce=1

### 9.3. Test Vector 2 — DATA_RESPONSE с подписью

```text
VERSION     = 0x01
TYPE        = 0x23 (DATA_RESPONSE)
FLAGS       = 0x18 (RESPONSE|HAS_SIGNATURE)
TTL         = 0x00
REQ_ID      = 0x12345678
SEQ         = 0x00000042
LENGTH      = 0x00000011  (PAYLOAD = mime(1) + chunk_index(4) + chunk_count(4) + data(8))
PAYLOAD     = 0x01 || 0x00000000 || 0x00000001 || "# Hello\n"
HAS_SIGNATURE = 1

Header (16 B):
01 23 18 00 12 34 56 78 00 00 00 42 00 00 00 11

PAYLOAD (17 B):
01 00 00 00 00 00 00 00 01 23 20 48 65 6c 6c 6f 0a
   ^mime=0x01 (ZeroText)

header_no_ttl (16 B):
01 23 18 00 12 34 56 78 00 00 00 42 00 00 00 11
   (TTL уже 0x00, FLAGS&~0x04 = 0x18 — без изменений)

Signing input (14 + 16 + 17 = 47 B):
"zero-v1-frame\0" || header_no_ttl || PAYLOAD

SIGNATURE (64 B):
Ed25519(identity A, signing_input) =
  3ba072693e36c1e47f6d81f05294aed51b262cae3c872ce216fe85d8cc9f2ced
  5b55c3d1f22243a8e00f7643895d82a4a4daed6d6293440bf06cc02073497b0d
```

### 9.4. Test Vector 3 — MSG_PRIVATE

```text
VERSION     = 0x01
TYPE        = 0x30 (MSG_PRIVATE)
FLAGS       = 0x02 (ENCRYPTED)
TTL         = 0x00
REQ_ID      = 0xABCDEF01
SEQ         = 0x00000099
LENGTH      = 0x000000C0  (envelope(144) + nonce24(24) + ct(8) + tag(16))

Header (16 B):
01 30 02 00 ab cd ef 01 00 00 00 99 00 00 00 c0

PAYLOAD (192 B):
  message_id:           00 01 02 ... 0f
  to_identity:          identity B
  to_device_pubkey:     device B
  from_identity:        identity A
  from_device_pubkey:   device A
  nonce24:              40 41 42 ... 57
  ciphertext:           ct || 16 B Poly1305 tag =
    bfe42a3bbddb9694c433e869b74f570981786e23a96d7e27

plaintext = TEXT
AAD = header_no_ttl
    || message_id || to_identity || to_device_pubkey
    || from_identity || from_device_pubkey      // 16 + 144 = 160 B
```

### 9.5. Test Vector 4 — single-chunk immutable

```text
raw_file = chunk_0 = TEXT

merkle_root = leaf_0 = BLAKE3("zero-v1-leaf\0" || chunk_0)
  = b907bbce9bff6d6b1fe70c3f927b74f234494f261abffbe922c17aada0522907
content_hash = BLAKE3("zero-v1-content\0" || raw_file)
  = 21b68a0f76427e745b87ccbad7f24813a9dda677391684a1756cfd13e29fb2cb
DHT provider key = BLAKE3("zero-v1-provider\0" || merkle_root)
  = fa1770e1d6aa89058220558eef99f24385e1c679c980d01c30a9dd566b21ec39
Chunk DHT key = BLAKE3("zero-v1-chunk\0" || merkle_root || 0x00000000)
  = 3c51d98753d2865ccf522df3eece8411b26a2eaf320aceaf8e09cf7d3a19081e
Chunk DHT key, index 1 (только проверка порядка байт)
  = 6ef38180c6dfdffa1e68fff3c63eda44a4460047d4710927a9b37d5ba1fd08e7
```

### 9.6. Test Vector 5 — path hash

```text
path = "blog/post-1"
path_hash = BLAKE3("zero-v1-path\0" || "blog/post-1")
  = 7c41baed77c860e9982c929449493c6aae605438c50a094b77d8f465f7c5494f
manifest_key = BLAKE3("zero-v1-manifest\0" || identity_pub || path_hash)   // identity A
  = f7c94d75ec5c11747369ac8088ef155e3e85601935ae17b8e3a4a041bc731596

path = "" или "/"
path_hash = BLAKE3("zero-v1-path\0" || "/")
  = 38515b1a329d905e005d703a32622869a0898d23a8462d86269fc2dfe5d586fd
```

**Инвалидные path → parse error:**

- `/blog/post-1` — ведущий `/`
- `blog/` — trailing slash
- `blog//post` — пустой сегмент
- `../etc` — сегмент `..`
- `blog/./post` — сегмент `.`
- `blog\post` — запрещённый символ `\`

### 9.7. Test Vector 6 — fragment (BLE)

```text
Orig frame: 16 B HEADER + 700 B PAYLOAD, no signature (HAS_SIGNATURE=0)
PAYLOAD[i] = i mod 256; sender_device = device A
orig_body_length = 700
orig_flags = 0x00

Mesh-BLE: MAX_FRAME=512, HEADER=16, fragment_meta=36, nonce=8, Noise-тег=16, MAX_FRAG_DATA=436
fragment_count = ceil(700 / 436) = 2

Fragment 0 (MORE_FRAGMENTS=1):
  HEADER (16 B):
    VERSION=0x01, TYPE=same, FLAGS=0x64 (FRAGMENTED|MORE_FRAGMENTS|MESH_TRANSIT),
    TTL=0x0F, REQ_ID=same, SEQ=same, LENGTH=36+436=472 (0x000001D8)
  PAYLOAD (472 B):
    fragment_meta (36 B):
      orig_body_length       = 0x000002BC (700)
      fragment_index         = 0x0000
      fragment_count         = 0x0002
      orig_signature_at_end  = 0x00
      orig_flags             = 0x00
      reserved               = 0x00 0x00
      fragment_hash          = BLAKE3("zero-v1-frag\0" || 0x0000 || chunk_0)[0..16]
                             = 0895f16e4b12d894381dd710bf716968
      sender_hint            = BLAKE3("zero-v1-sender\0" || sender_device_x25519)[0..8]
                             = 9542b5476d4a8642
    fragment_chunk (436 B):
      payload[0..436]
  Frame = 16 + 472 = 488 B; on wire = 8 (nonce) + 488 + 16 (Noise tag) = 512 B (== MAX_FRAME, ровно)

Fragment 1 (last, MORE_FRAGMENTS=0):
  HEADER (16 B):
    VERSION=0x01, TYPE=same, FLAGS=0x44 (FRAGMENTED|MESH_TRANSIT),
    TTL=0x0F, REQ_ID=same, SEQ=same, LENGTH=36+264=300 (0x0000012C)
  PAYLOAD (300 B):
    fragment_meta (36 B):
      orig_body_length       = 0x000002BC (700)
      fragment_index         = 0x0001
      fragment_count         = 0x0002
      orig_signature_at_end  = 0x00
      orig_flags             = 0x00
      reserved               = 0x00 0x00
      fragment_hash          = BLAKE3("zero-v1-frag\0" || 0x0001 || chunk_1)[0..16]
                             = f3b2240d42e35518ba45c4c84e4d01a8
      sender_hint            = same
    fragment_chunk (264 B):
      payload[436..700]
  Frame = 16 + 300 = 316 B; on wire = 8 (nonce) + 316 + 16 (Noise tag) = 340 B

Reassembly:
  orig_header   = reconstruct from fragment[0].HEADER:
                    LENGTH := orig_body_length - (orig_signature_at_end ? 64 : 0) = 700
                    FLAGS  := orig_flags = 0x00
                    TTL    := 0x00
  orig_frame    = orig_header || reassembled_body
  verify(orig_frame): Ed25519 / AEAD / Merkle — как обычно
```

### 9.8. Test Vector 7 — MSG_FEED

```text
Header (16 B): TYPE=0x31, FLAGS=0x08, REQ_ID=3, SEQ=0x43, LENGTH=0x5C (92)
01 31 08 00 00 00 00 03 00 00 00 43 00 00 00 5c

PAYLOAD (92 B):
  post_id:              10 11 12 ... 1f
  author_identity:      identity A
  author_device_pubkey: device A
  content_len:          00 00 00 08
  content:              TEXT

SIGNATURE = Ed25519(identity A, "zero-v1-frame\0" || header_no_ttl || PAYLOAD) =
  edfc7fa311e0172d0d09cd6e3b8c2cfc4744ca7e081d44876a7ab12cc76b0133
  055004a5c8ec403ebce73ae44762defca20e0d897a0b841ec4b09fd14956c101
```

### 9.9. Test Vector 8 — mailbox_entry

```text
message_id = 20 21 22 ... 2f;  nonce24 = 58 59 5a ... 6f;  plaintext = TEXT
from = identity A / device A;  to = identity B / device B

AAD = "zero-v1-mailbox\0" || message_id || to_identity || to_device_pubkey
    || from_identity || from_device_pubkey      // 16 + 144 = 160 B
ciphertext = ct || 16 B Poly1305 tag =
  7d47118fda55591c36d68c194197fc4b25ee9321cf414c3c
```

### 9.10. Test Vector 9 — остальные домены

`body` и `record_data` здесь — произвольные строки: проверяется только формула подписи.

```text
Device cert: identity A, device A, not_before=1767225600, not_after=1782777600
cert_signature =
  bb6a899e48cab23e4e3a58a014aa16d86fcedc6cea04b538fa8a21e5445b9db3
  5e6c19fb0f4ce297e48f2566d5ff32717f058ebfb354bd9f07e29af752ffc50b

IDENTITY_MANIFEST key (identity A)
  = 30cf0243a6d66965022e677f5c499d0397f2f494f3e4080037456946fa897959
PEER_ADDR key (identity A)
  = c27b69e8e1bbbfa074a02634ac869e9230a22146ddba599e3a0eb6d104007306
RELAY_INFO key (identity A)
  = 659a84063f0f558d180192b5a3a58e3014103d49bd29949a3bbf9d45d16bb900

Merkle node: left = leaf("# Hello\n"), right = leaf("# World\n")
  = 2aa68b5d05b1a76f52005940c09ea099db8fd7ad1a14e1b8f1a53e71bd816ea2

Merkle root, 3 чанка: "# Hello\n", "# World\n", "# Zero\n"
leaf_1 = f76eadb10337f38f491b0e8ac1f4de20d8ab15864335d38c57f180ad5a5f50f2
leaf_2 = ce7ddf34ba84b799b1cb7a48fe85981b9c809be0c21c1bd93abb78ec3b85439b
root = node(node(leaf_0, leaf_1), leaf_2)      // leaf_2 поднят без пары
  = 74cd5e292f681f3c438feec5165fd9878d38cd3319028c878c94df2901a212ac
proof(index=2) = [ node(leaf_0, leaf_1) ]      // sibling_count = 1

IDENTITY_MANIFEST signature: identity A, body = "body"
  2a05ab0e68d57676e75327636a310e45cb110bbb1aa8305ff5bb3c2596f63fad
  a914098005f454852f12aefe35a3034c6a2a0c35a9f874469c2df64b0f07d00a
RESOURCE_MANIFEST signature: identity A, body = "body"
  f61b4eeb63f4ed99da388f4cd3758fcd271de109141b5fab9ae195e736309905
  36add5cf844d257094068f6324e34b7918f6bf0e07771ede6a1c7bb9f3983702
DHT record signature: identity A, key = PEER_ADDR key, record_type=0x03, ttl=300, record_data = "record"
  091571c5d1ffa6f20f4b0bbd294a86fac19e0aac0d191c542588491bb450e273
  922fb4fdf666f0488e8665aa41ecb3e42ab6d8e3059cdbf6aa49721321acdc08
```

### 9.11. Test Vector 10 — цепочка IDENTITY_MANIFEST

```text
device A2: X25519 private = 0xA3 * 32
  public  = 5fc2f8a124437afcee7d4567fe31e02c2d042939de96f07b06e28c0c4c3af740

Manifest 1 (body 163 B, вместе с signature 227 B):
  version=0x01, sequence=1, issued_at=1767225600
  devices = [ device A, cert из §9.10 ]
  revoked = []
  previous_manifest_hash = 0x00 * 32
  signature =
    d735f0c323ed15b0d59fcfe8dd171c2cbea989e6f9988da88ceea703d8684a96
    852aeb03e75498a73bf558592308fab00cbf804745786751785f5c62ff1a1f00

BLAKE3("zero-v1-prev\0" || body_1)
  = c489ca93769fcd79e9c7943a78bdf1174e36566be0adddcb4b16c0935e90c379

Manifest 2 (body 203 B, вместе с signature 267 B): device A отозван, добавлен A2
  version=0x01, sequence=2, issued_at=1767312000
  devices = [ device A2, not_before=1767312000, not_after=1775088000,
    cert_signature =
      f41b05f09c4be8f50cad1a1bb6d484282f79cb84f4541b5dfb14bda1e3f1f859
      bdc5559e0d4f60c3cded591153c4044b9f5fad5db9fd45772908514b315b6906 ]
  revoked = [ device A, revoked_at=1767312000 ]
  previous_manifest_hash = значение выше
  signature =
    2f6dfaccf04a9ce4a9a37f9aa23aa0bc476ce289db5044e29f6c6411b3102fd7
    f35e26534cc699d21747ca9d2d91d1352b6b0b7ff9c0fbd41e7aacd451630d02
```

### 9.12. Test Vector 11 — RESOURCE_MANIFEST и tombstone

```text
identity A, path = "blog/post-1" (path_hash и manifest_key — §9.6)

Manifest 1 (body 204 B, вместе с signature 268 B):
  version=0x01, sequence=1, issued_at=1767225600
  content_hash, merkle_root: файл TEXT (§9.5), content_size=8, chunk_count=1
  mime = "text/zerotext"
  previous_manifest_hash = 0x00 * 32
  flags = 0x00
  extensions = TAGS ["p2p", "протокол"] =
    010016020370327010d0bfd180d0bed182d0bed0bad0bed0bb
  signature =
    bf849e332b47c680080febbdb91cc105c054f09ec068f7b8b351ae907cf9c131
    8c8a279ad24cfc619b1e9504c9a86faf9fe797b3753463fe07362b986948830d

BLAKE3("zero-v1-prev\0" || body_1)
  = ce14d0a3a455f3cd207d48c0292a70e104b1c7a9c1169ec266ba7b48e1e74970

Manifest 2, tombstone (body 166 B, вместе с signature 230 B):
  version=0x01, sequence=2, issued_at=1767312000
  content_hash, merkle_root = 0x00 * 32, content_size=0, chunk_count=0, mime_len=0
  previous_manifest_hash = значение выше
  flags = 0x01, extensions_len = 0
  signature =
    60b3416a435e7003b6cfab6b5addc508b87c41b6c66db8b0645a6188440d4727
    85f85e2e3802a71f06909bafe467ea9bce182a9d79c7a7662ab6ab17fc8e8708

IMMUTABLE_MANIFEST файла TEXT (85 B, mime_hint=0x01, list_present=1):
  01b907bbce9bff6d6b1fe70c3f927b74f234494f261abffbe922c17aada05229
  070000000000000008000400000000000101010001b907bbce9bff6d6b1fe70c
  3f927b74f234494f261abffbe922c17aada0522907
```

### 9.13. Test Vector 12 — ZeroText

Слева строка документа, справа результат. `{b:…}` — bold, `{i:…}` — italic, `{bi:…}` — оба, `{c:…}` — code, `{l:текст|url}` — ссылка (с буквами оформления впереди, если оно есть).

```text
**a** *b* _c_ `d`                 →  {b:a} {i:b} {i:c} {c:d}
***a***                           →  {bi:a}
**a *b***                         →  {b:a }{bi:b}
*a**b**c*                         →  {i:a}{bi:b}{i:c}
**a *b** c*                       →  {b:a *b} c*
snake_case_name и 2 * 3 * 4       →  snake_case_name и 2 * 3 * 4
**** и ** a**                     →  **** и ** a**
\*a\* \\ `\*`                     →  *a* \ {c:\*}
**_`a`_**                         →  {bi:`a`}
[a *b*](https://e.org/x)          →  {l:a |https://e.org/x}{il:b|https://e.org/x}
**[a](zero://k/p#s)**             →  {bl:a|zero://k/p#s}
[a [b](https://e.org)             →  [a {l:b|https://e.org}
*a [b*](https://e.org)            →  *a {l:b*|https://e.org}
[a](http://e.org)                 →  [a](http://e.org)
[a](javascript:alert)             →  [a](javascript:alert)
[a](https://u:p@e.org)            →  [a](https://u:p@e.org)
[a](https://e.org/@u)             →  {l:a|https://e.org/@u}
[a](https://e.org\@x.org)         →  [a](https://e.org@x.org)
[a](#привет-мир)                  →  {l:a|#привет-мир}
[a](#)                            →  [a](#)
[a](#b#c)                         →  [a](#b#c)
```

Якоря для заголовков одного документа, по порядку:

```text
# Hello, World!                   →  hello-world
## **Hello** — World              →  hello-world-1
### Привет,  МИР                  →  привет-мир
# snake_case -- v1.0              →  snake_case-v10
# !!!                             →  нет якоря
```

### 9.14. Test Vector 13 — адреса

```text
identity A:  zero://DgmxzQX61DxkAMkAubrgHVJb637fYYTdh7ouVqZGnJrp
identity B:  zero://5nfm4XZA9V88fZmQ218AzM4kanToFX5Z7QGrXvTZqX33
файл TEXT:   zero://blake3:DTHGJDnzv9VZgMkQ4xAwP79ZcKSnQRdJraPgF94uTCKx

zero://<A>/блог/привет#раздел
каноническая запись:
  zero://<A>/%D0%B1%D0%BB%D0%BE%D0%B3/%D0%BF%D1%80%D0%B8%D0%B2%D0%B5%D1%82#%D1%80%D0%B0%D0%B7%D0%B4%D0%B5%D0%BB
path_hash("блог/привет")
  = 65e5a474a9bd626d5d645fedede0a9b73d60262f1a2d83d8aada1162ae83c51e
```

### 9.15. Test Vector 14 — рукопожатие Noise_XX

Инициатор — device A, отвечающий — device B. Ephemeral-ключи заданы только для вектора.

```text
ephemeral private: инициатор 0xE1 * 32, отвечающий 0xE2 * 32
auth A = identity A || манифест 1 из §9.11
auth B = identity B || IDENTITY_MANIFEST:
  sequence=1, issued_at=1767225600, revoked_count=0, previous_manifest_hash = 0x00 * 32
  device B, not_before=1767225600, not_after=1782777600
  cert_signature =
    543b50b6428cc4add4d8de5c952f8105e36cf44d11115968d270cffa33eb8d08
    fe909b210e46184fd39b3107d7d5f96806df620cb89e66fdae2b1d6eff64a805
  signature =
    1969d0749398dfb186e8ef0010b74864068e65921f7d1344bd097eb46c21b9ec
    d2497282fd3ef006a782497c572cea00d7d0e70e53c457088734fbe5d84e690b

Сообщение 1 (32 B):
  4c2817a9d668ed844d2f95b93b69ecb8485095783a015a424164b0d09702894f

Сообщение 2 (355 B):
  19d80204bf85f3e1118e1b23410c88f0d0eeced5156f4c5bdf347b14ed7ec63f
  bf1b974fbfb11a390cf8408d222bda1509868676c5c8d7c9acd64a30e655ea38
  15a4d11d6f60565ed32272829d9b3fbf1b966bbf8310ee07276c26f0283e541f
  c784171c0003a0f252c001311feb212dc41c6ee052909b33675bc2891bf474c8
  a24e00d57f0ababdbef598c5a17661c9351d7abf946c450156033fdb260db8df
  ce50d75b1714acc027b1f63c08727a491324342e27fe182133b8aca3f933c91c
  3c8c2d9fc7af46313877b2dd75dc024cc01ea999456cbbd4c3ccfc368ae67e20
  d68b8f826af9db7511629ab62b8dd0dade169c974954fe8c1305d7e295922777
  5a3980d2010e4052faa69a19748e0e07d2713431e3cd7d5785bfb44aecc360ac
  d689df55cd382d3accc4954323969a7d1e7487f7ba9c1ff448e4710f1667866a
  d2233c970465a11e67098d38de75e767e3af3a9ce72d096872e7b7eac7686adb
  ad37cb

Сообщение 3 (323 B):
  2893432b7d165662faf6d195e586dbc2a54fbe250d1b5bcb734d9db7514f87ac
  bb0190894f09c2727f70a1da02cafd7cf654c1f906d8938c7f4f2944b0be97bf
  41d62df098c931c6a5cf11d9e36692ac89e7dd99cef0d3d04d41b8be8e362869
  dbab7bf4788c0065f28324ba4e44c1bb72e213db71cad6b7c181c291baf91b36
  3ea768119195e5860df520f9a2da5985ef9fc80c483d6cc5d0ce69e023e731ad
  aa155d4496311883c054beb0516e74b65e65dbda2dba46fc306d00672b3e9b66
  a150a1d0ea9eddd48c970990f508dee07b2cac984c4b098f31673e734c345c4d
  e3c1fbc51b511bb95ab151789ea7fafd628493aaedd41e42bc41c38656c3e38d
  c573801928dbeb1e9fc5556c67dc9517477c1a5cb6dbb0139fc998df0b9e2283
  7357a66adf9d0dd1f34ccb3b2586842a789baff14556e359ddb89258e03f1534
  dddd0b

handshake hash:
  51043e67b84606ad56abb15572d684ed95f95379fd6b08af6852474fe2d163c3

Первые записи после рукопожатия, вместе с длиной (u16 BE):
PING из §9.2, инициатор → отвечающий:
  0029cd52129be12e041d8378325f8c05a9ba1d36572041c55cbd471afa1d9bc8
  d074e2912cb50e84936fe4
PONG (01021000 00000001 00000001 00000008 0000000000000001), обратно:
  0028738256525a13c2c2bf204b2caf96ceeb51aa051fa11b5f548c941072cc39
  2702502bf21964ec0759
```

### 9.16. Test Vector 15 — запрос страницы и чанков

```text
Файл из трёх чанков: 0x61 * 262144 || 0x62 * 262144 || "ccc", 524 291 B
  leaf_0   = b7180fe2fa17754a3bb52595de77695a10cac5fb9ff7921ce52801dbc1669ea0
  leaf_1   = e539b78e9f4e97bf949ce44ac940beacdd0fb59ba2518b680ed4e09b93d2e690
  leaf_2   = d9ea69a92ad476957cbf133b32be87660f89948265f7d25176ffa12cb7e0c03b
  node_01  = 746c1fd0c0ae2684e626c03776273e88b3d4646a891c8733dff14347410eedb1
  merkle_root = node(node_01, leaf_2)
           = b747d12a6bf4811c7dd928c690856ad7d68e3b8debcae00584b8246ab93ffd42

PAYLOAD GET_RESOURCE, mode=0x00, identity A, path "blog/post-1" (65 B):
  00bc7cbcb5636375fa1d82434d466724d92377f53b980695dd49d26d0ce12205
  a57c41baed77c860e9982c929449493c6aae605438c50a094b77d8f465f7c549
  4f

PAYLOAD GET_RESOURCE, mode=0x01, merkle_root (33 B):
  01b747d12a6bf4811c7dd928c690856ad7d68e3b8debcae00584b8246ab93ffd
  42

PAYLOAD IMMUTABLE_MANIFEST, mime_hint=0x04, list_present=1 (149 B):
  01b747d12a6bf4811c7dd928c690856ad7d68e3b8debcae00584b8246ab93ffd
  420000000000080003000400000000000304010003b7180fe2fa17754a3bb525
  95de77695a10cac5fb9ff7921ce52801dbc1669ea0e539b78e9f4e97bf949ce4
  4ac940beacdd0fb59ba2518b680ed4e09b93d2e690d9ea69a92ad476957cbf13
  3b32be87660f89948265f7d25176ffa12cb7e0c03b

PAYLOAD CHUNK_REQ, chunk_index=2, wants_proof=1 (37 B):
  b747d12a6bf4811c7dd928c690856ad7d68e3b8debcae00584b8246ab93ffd42
  0000000201

PAYLOAD CHUNK_DATA, chunk_index=2, siblings = [node_01] (76 B):
  b747d12a6bf4811c7dd928c690856ad7d68e3b8debcae00584b8246ab93ffd42
  000000020000000363636301746c1fd0c0ae2684e626c03776273e88b3d4646a
  891c8733dff14347410eedb1

PAYLOAD CHUNK_DATA, chunk_index=0, siblings = [leaf_1, leaf_2] (262 249 B),
первые 40 B:
  b747d12a6bf4811c7dd928c690856ad7d68e3b8debcae00584b8246ab93ffd42
  0000000000040000
и последние 65 B, после 262 144 байт 0x61:
  02e539b78e9f4e97bf949ce44ac940beacdd0fb59ba2518b680ed4e09b93d2e6
  90d9ea69a92ad476957cbf133b32be87660f89948265f7d25176ffa12cb7e0c0
  3b
```

Файл TEXT (§9.5) состоит из одного чанка, поэтому на `GET_RESOURCE` с его `merkle_root` приходит `DATA_RESPONSE` с PAYLOAD из §9.3.

### 9.17. Test Vector 16 — поиск через mDNS

```text
identity A = DgmxzQX61DxkAMkAubrgHVJb637fYYTdh7ouVqZGnJrp (Base58)
label      = 0123456789abcdef
port       = 7777, адрес узла 192.0.2.10

Запрос PTR, бит QU (34 B):
  000000000001000000000000055f7a65726f045f756470056c6f63616c00000c
  8001

Объявление: PTR, SRV, TXT, A, TTL 120 (285 B):
  000084000000000400000000055f7a65726f045f756470056c6f63616c00000c
  00010000007800231030313233343536373839616263646566055f7a65726f04
  5f756470056c6f63616c001030313233343536373839616263646566055f7a65
  726f045f756470056c6f63616c000021800100000078001e000000001e611030
  313233343536373839616263646566056c6f63616c0010303132333435363738
  39616263646566055f7a65726f045f756470056c6f63616c0000108001000000
  78003403763d312f69643d44676d787a5158363144786b414d6b417562726748
  564a62363337665959546468376f7556715a476e4a7270103031323334353637
  3839616263646566056c6f63616c0000018001000000780004c000020a

Ответ на этот запрос с порта, отличного от 5353 (307 B). Номер и вопрос
повторены, TTL 10, бита cache-flush нет:
  000084000001000100000003055f7a65726f045f756470056c6f63616c00000c
  0001055f7a65726f045f756470056c6f63616c00000c00010000000a00231030
  313233343536373839616263646566055f7a65726f045f756470056c6f63616c
  001030313233343536373839616263646566055f7a65726f045f756470056c6f
  63616c00002100010000000a001e000000001e61103031323334353637383961
  6263646566056c6f63616c001030313233343536373839616263646566055f7a
  65726f045f756470056c6f63616c00001000010000000a003403763d312f6964
  3d44676d787a5158363144786b414d6b417562726748564a6236333766595954
  6468376f7556715a476e4a72701030313233343536373839616263646566056c
  6f63616c00000100010000000a0004c000020a
```

### 9.18. Test Vector 18 — HELLO

HELLO инициатора, `REQ_ID=1`, `SEQ=1`, текущий узел (minor 1..1, features = `PARALLEL_STREAMS`):

```text
0103000000000001000000010000000a01010000000000000001
```

`01` VERSION, `03` TYPE=HELLO, `00` FLAGS, `00` TTL, `00000001` REQ_ID,
`00000001` SEQ, `0000000a` LENGTH=10, `01` min_version, `01` max_version,
`0000000000000001` features (бит 0).


### 9.19. Test Vector 19 — SUBSCRIBE

SUBSCRIBE на корень владельца A, `REQ_ID=1`, `SEQ=1`, `mode=0x00`:

```text
0126000000000001000000010000004100bc7cbcb5636375fa1d82434d466724d92377f53b980695
dd49d26d0ce12205a538515b1a329d905e005d703a32622869a0898d23a8462d86269fc2dfe5d586fd
```

`01` VERSION, `26` TYPE=SUBSCRIBE, `00` FLAGS, `00` TTL, `00000001` REQ_ID,
`00000001` SEQ, `00000041` LENGTH=65 (0x41), `00` mode, identity A,
`path_hash("/")`.


---

## 10. References

- RFC 2119 — Key words for use in RFCs
- RFC 7748 — Elliptic Curves for Security (X25519)
- RFC 8032 — EdDSA (Ed25519)
- RFC 5869 — HKDF
- RFC 8439 — ChaCha20-Poly1305
- draft-irtf-cfrg-xchacha — XChaCha20-Poly1305
- BLAKE3 specification
- Noise Protocol Framework (revision 34) — Noise_XX
- RFC 9000 — QUIC
- RFC 9001 — Using TLS to Secure QUIC
- RFC 6762 — Multicast DNS
- RFC 6763 — DNS-Based Service Discovery
- Kademlia DHT (Maymounkov & Mazières, 2002)
- Zstandard (RFC 8878)

---

## 11. Future Work

### 11.1. v1.1 (in progress)

- Классификация NAT (full-cone / restricted / symmetric)
- `SIGN_INNER` (Ed25519 подпись внутри AEAD, opt-in, non-repudiation)
- Явные anchor IDs `{#id}` в ZeroText
- Таблицы, LaTeX, сноски в ZeroText
- Явный TTL-policy override в конфиге
- Compression: dictionary-based Zstd training
- Double Ratchet / One-Time Prekeys для `MSG_PRIVATE` и mailbox (forward secrecy на уровне приложения)
- Gossip хэшей манифестов (`sequence` + хэш, 40 B на запись): поиск пропущенных версий и форков внутри разрыва
- `REKEY` команда для ротации session keys (Noise rekey уже есть)

### 11.2. v2.0+ architectural direction

See `ROADMAP-v2.md` (living document, non-normative).

**Note:** ни один слой из ROADMAP-v2.md не входит в v1.0/v1.1 и **MUST NOT**
реализовываться под флагом «zero:// v1.0-compatible». Для v1.0 wire-совместимости
единственным источником истины остаётся настоящий SPEC.md.

---

## Appendix A — Quick Reference

### A.1. Header (16 B)

```text
+--------+--------+--------+--------+--------+--------+--------+--------+
| VERSION|  TYPE  | FLAGS  |  TTL   |         REQ_ID (BE)          |
+--------+--------+--------+--------+--------+--------+--------+--------+
|  SEQ (BE)                 |      LENGTH (BE)                       |
+---------------------------+----------------------------------------+
```

### A.2. FLAGS

```text
bit 0  0x01  COMPRESSED
bit 1  0x02  ENCRYPTED
bit 2  0x04  MESH_TRANSIT
bit 3  0x08  HAS_SIGNATURE
bit 4  0x10  RESPONSE
bit 5  0x20  MORE_FRAGMENTS
bit 6  0x40  FRAGMENTED
bit 7  0x80  RESERVED (must be 0)
```

### A.3. TYPE

```text
Control:   0x01 PING, 0x02 PONG, 0x03 HELLO, 0xFF ERROR
DHT:       0x10 FIND_NODE, 0x11 NODES, 0x12 DHT_PUT, 0x13 DHT_GET,
           0x14 DHT_VALUE, 0x15 DHT_ACK
Resources: 0x20 GET_RESOURCE, 0x21 RESOURCE_MANIFEST, 0x22 IMMUTABLE_MANIFEST,
           0x26 SUBSCRIBE, 0x27 UNSUBSCRIBE, 0x28 SUBSCRIBE_ACK,
           0x23 DATA_RESPONSE, 0x24 CHUNK_REQ, 0x25 CHUNK_DATA
Messaging: 0x30 MSG_PRIVATE, 0x31 MSG_FEED, 0x32 MSG_ACK
Mailbox:   0x40 STORE_MAILBOX, 0x41 GET_MAILBOX, 0x42 MAILBOX_RESPONSE
```

### A.4. Domain separators

```text
"zero-v1-aead\0"      — HKDF info для app-level AEAD
"zero-v1-chunk\0"     — chunk DHT keys
"zero-v1-content\0"   — content_hash (BLAKE3 всего файла)
"zero-v1-device\0"    — device cert signatures
"zero-v1-dht\0"       — DHT record signatures
"zero-v1-frag\0"      — fragment hashes
"zero-v1-frame\0"     — frame signatures
"zero-v1-idman\0"     — IDENTITY_MANIFEST signatures
"zero-v1-leaf\0"      — Merkle leaf hashes
"zero-v1-mailbox\0"   — mailbox AEAD AAD
"zero-v1-manifest\0"  — RESOURCE_MANIFEST signatures
"zero-v1-node\0"      — Merkle internal node hashes
"zero-v1-noise\0"     — prologue рукопожатия Noise_XX
"zero-v1-path\0"      — path hashes
"zero-v1-peer\0"      — peer addr DHT keys
"zero-v1-prev\0"      — previous_manifest_hash (оба вида манифестов)
"zero-v1-provider\0"  — provider list DHT keys
"zero-v1-relay\0"     — relay info DHT keys
"zero-v1-sender\0"    — sender_hint в fragment_meta
```

**Правило:** этот список — исчерпывающий для v1.0. Любая новая криптографическая операция в v1.1+ обязана получить свой префикс; повторное использование чужого — MUST NOT.

### A.5. Constants

```text
HEADER_SIZE  = 16
HELLO_MIN_VERSION = 1
HELLO_MAX_VERSION = 1
FEATURE_PARALLEL_STREAMS = bit 0 (0x01)
FEATURE_PUSH_SUBSCRIBE = bit 1 (0x02)
MAX_STREAMS_PER_CONNECTION = 8
SIGNATURE_SIZE = 64
MAX_PAYLOAD_LENGTH = 16 777 216
CHUNK_SIZE   = 262 144
MAX_PATH_LENGTH = 1024
MAX_DEVICES_PER_IDENTITY = 16
MAX_REVOKED_PER_IDENTITY = 32
MAX_DEVICE_CERT_LIFETIME = 15 552 000
MAX_PROOF_SIBLINGS = 22
MAX_CONTENT_SIZE = 1 099 511 627 776
MAX_TAGS     = 16
MAX_TAG_SIZE = 64
SEQ_WINDOW   = 1024
TTL_MAX_MESH = 15
MAX_MESH_WIFI_FRAME = 1400
MAX_MESH_BLE_FRAME  = 512
NOISE_NONCE_SIZE    = 8
NOISE_TAG_SIZE      = 16
FRAGMENT_META_SIZE  = 36
MAX_MESH_WIFI_FRAG_DATA = 1324
MAX_MESH_BLE_FRAG_DATA  = 436
DEDUP_CACHE_SIZE = 8192
DEDUP_TTL    = 120
MAX_NOISE_MESSAGE = 65 535
HANDSHAKE_TIMEOUT = 10
FRAME_TIMEOUT = 30
KEEPALIVE_INTERVAL = 30
SESSION_TIMEOUT = 90
QUIC_HEAD_START = 500 ms
MAX_ZEROTEXT_INLINE = 1 048 576
MAX_DECOMPRESSED_SIZE = 16 777 216
COMPRESSION_MIN_SIZE = 128
```

---

Конец v1.0.14.
