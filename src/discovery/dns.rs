// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 rydin647

//! Ровно столько DNS (RFC 1035, 6762, 6763), сколько нужно для поиска узлов.
//!
//! Пакеты приходят от кого угодно в сети, поэтому разбор не доверяет ничему:
//! непонятный пакет — `None`, лишние записи пропускаются.

use std::net::{Ipv4Addr, SocketAddr};

use crate::crypto::IdentityPublicKey;
use crate::wire::{take_slice, take_u16, take_u32, take_u8};

/// Больше mDNS-пакет быть не может (RFC 6762, §17).
pub(super) const MAX_PACKET: usize = 9000;

const A: u16 = 1;
const PTR: u16 = 12;
const TXT: u16 = 16;
const SRV: u16 = 33;
const ANY: u16 = 255;
const CLASS_IN: u16 = 1;
/// В вопросе: «ответь лично мне». В ответе: «забудь прежние записи».
const TOP_BIT: u16 = 0x8000;
const RESPONSE: u16 = 0x8000;
const AUTHORITATIVE: u16 = 0x0400;
const OPCODE: u16 = 0x7800;

const TTL: u32 = 120;
/// Для ответа обычному DNS-клиенту (RFC 6762, §6.7).
const LEGACY_TTL: u32 = 10;

/// Имя в том виде, в каком оно идёт по сети, без сжатия и строчными буквами.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Name(Vec<u8>);

impl Name {
    /// `text` — имя из латинских букв с точками.
    pub fn new(text: &str) -> Self {
        let mut out = Vec::with_capacity(text.len() + 2);
        for label in text.split('.') {
            out.push(label.len() as u8);
            out.extend(label.to_ascii_lowercase().as_bytes());
        }
        out.push(0);
        Self(out)
    }

    /// Имя `label.parent`.
    fn is_child_of(&self, parent: &Self) -> bool {
        let label = usize::from(self.0[0]);
        label > 0 && self.0.get(1 + label..) == Some(&parent.0)
    }

    /// Читает имя с позиции `at` и возвращает позицию после него.
    fn read(packet: &[u8], mut at: usize) -> Option<(Self, usize)> {
        let mut name = Vec::new();
        let mut end = None;
        // Ссылка ведёт только назад, поэтому цикл конечен.
        let mut limit = at;
        loop {
            let len = *packet.get(at)?;
            match len {
                0 => {
                    name.push(0);
                    return Some((Self(name), end.unwrap_or(at + 1)));
                }
                1..=63 => {
                    let label = packet.get(at..at + 1 + usize::from(len))?;
                    name.extend(label.to_ascii_lowercase());
                    if name.len() > 254 {
                        return None;
                    }
                    at += label.len();
                }
                0xC0.. => {
                    let low = *packet.get(at + 1)?;
                    end = end.or(Some(at + 2));
                    at = usize::from(u16::from_be_bytes([len & 0x3F, low]));
                    if at >= limit {
                        return None;
                    }
                    limit = at;
                }
                _ => return None,
            }
        }
    }
}

struct Question {
    name: Name,
    typ: u16,
    /// Просят ответить лично, а не всей сети.
    unicast: bool,
}

struct Record<'a> {
    name: Name,
    typ: u16,
    ttl: u32,
    data: &'a [u8],
    /// Где `data` в пакете: имя внутри может ссылаться назад.
    at: usize,
}

struct Packet<'a> {
    bytes: &'a [u8],
    id: u16,
    flags: u16,
    questions: Vec<Question>,
    records: Vec<Record<'a>>,
}

impl<'a> Packet<'a> {
    fn parse(bytes: &'a [u8]) -> Option<Self> {
        let mut input = bytes;
        let id = take_u16(&mut input).ok()?;
        let flags = take_u16(&mut input).ok()?;
        let mut counts = [0; 4];
        for count in &mut counts {
            *count = take_u16(&mut input).ok()?;
        }
        if flags & OPCODE != 0 {
            return None;
        }
        let at = |input: &[u8]| bytes.len() - input.len();
        let mut questions = Vec::new();
        for _ in 0..counts[0] {
            let (name, end) = Name::read(bytes, at(input))?;
            input = &bytes[end..];
            let typ = take_u16(&mut input).ok()?;
            let class = take_u16(&mut input).ok()?;
            if matches!(class & !TOP_BIT, CLASS_IN | ANY) {
                questions.push(Question {
                    name,
                    typ,
                    unicast: class & TOP_BIT != 0,
                });
            }
        }
        let mut records = Vec::new();
        for _ in 0..counts[1..].iter().map(|&n| u32::from(n)).sum() {
            let (name, end) = Name::read(bytes, at(input))?;
            input = &bytes[end..];
            let typ = take_u16(&mut input).ok()?;
            let class = take_u16(&mut input).ok()?;
            let ttl = take_u32(&mut input).ok()?;
            let len = take_u16(&mut input).ok()?;
            let at = at(input);
            let data = take_slice(&mut input, len.into()).ok()?;
            if class & !TOP_BIT == CLASS_IN {
                records.push(Record {
                    name,
                    typ,
                    ttl,
                    data,
                    at,
                });
            }
        }
        Some(Self {
            bytes,
            id,
            flags,
            questions,
            records,
        })
    }
}

// --------------------------------------------------------------- запрос

/// Вопрос «кто здесь?» к службе `service`. Кого именно ищут, в нём не сказано.
pub(super) fn query(service: &Name) -> Vec<u8> {
    let mut out = header(0, 0, [1, 0, 0]);
    question(&mut out, service, PTR, CLASS_IN | TOP_BIT);
    out
}

fn header(id: u16, flags: u16, [questions, answers, additional]: [u16; 3]) -> Vec<u8> {
    [id, flags, questions, answers, 0, additional]
        .iter()
        .flat_map(|field| field.to_be_bytes())
        .collect()
}

fn question(out: &mut Vec<u8>, name: &Name, typ: u16, class: u16) {
    out.extend(&name.0);
    out.extend(typ.to_be_bytes());
    out.extend(class.to_be_bytes());
}

// ------------------------------------------------------------ объявление

/// Что узел сообщает о себе.
pub(super) struct Service {
    service: Name,
    instance: Name,
    host: Name,
    port: u16,
    identity: String,
}

/// Кому отвечать.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Reply {
    /// Только спросившему.
    Unicast(Vec<u8>),
    /// Всей сети.
    Multicast(Vec<u8>),
}

impl Service {
    /// `label` — случайное имя: по нему не должны узнавать ни узел, ни
    /// устройство.
    pub fn new(service: &str, label: &str, port: u16, identity: &IdentityPublicKey) -> Self {
        Self {
            service: Name::new(service),
            instance: Name::new(&format!("{label}.{service}")),
            host: Name::new(&format!("{label}.local")),
            port,
            identity: bs58::encode(identity.as_bytes()).into_string(),
        }
    }

    /// Ответ на пакет от `from`, если в нём спрашивают о нас. `addr` — наш
    /// адрес в сети спросившего.
    pub fn answer(&self, packet: &[u8], from: SocketAddr, addr: Ipv4Addr) -> Option<Reply> {
        let packet = Packet::parse(packet)?;
        if packet.flags & RESPONSE != 0 {
            return None;
        }
        let ours: Vec<_> = packet
            .questions
            .iter()
            .filter(|q| {
                self.records(addr)
                    .iter()
                    .any(|(name, typ, _)| **name == q.name && [*typ, ANY].contains(&q.typ))
            })
            .collect();
        // Спросивший уже знает нас и просит не повторять.
        let known = packet.records.iter().any(|record| {
            record.name == self.service
                && record.typ == PTR
                && record.ttl >= TTL / 2
                && Name::read(packet.bytes, record.at).is_some_and(|(n, _)| n == self.instance)
        });
        if ours.is_empty() || known && ours.iter().all(|q| q.name == self.service) {
            return None;
        }
        // Порт не 5353 — обычный DNS-клиент: ему повторяют номер и вопрос.
        if from.port() != super::PORT {
            let mut echo = Vec::new();
            for question in &ours {
                self::question(&mut echo, &question.name, question.typ, CLASS_IN);
            }
            let reply = self.response(packet.id, &echo, &ours, addr, LEGACY_TTL);
            return Some(Reply::Unicast(reply));
        }
        let reply = self.response(0, &[], &ours, addr, TTL);
        Some(if ours.iter().all(|q| q.unicast) {
            Reply::Unicast(reply)
        } else {
            Reply::Multicast(reply)
        })
    }

    /// Объявление для всей сети. `alive = false` — «меня больше нет».
    pub fn announcement(&self, addr: Ipv4Addr, alive: bool) -> Vec<u8> {
        let ttl = if alive { TTL } else { 0 };
        let mut out = header(0, RESPONSE | AUTHORITATIVE, [0, 4, 0]);
        for record in self.records(addr) {
            self.write(&mut out, &record, ttl, true);
        }
        out
    }

    fn records(&self, addr: Ipv4Addr) -> [(&Name, u16, Vec<u8>); 4] {
        // Приоритет и вес: выбирать не из чего.
        let mut srv = vec![0; 4];
        srv.extend(self.port.to_be_bytes());
        srv.extend(&self.host.0);
        let mut txt = Vec::new();
        for text in ["v=1".to_owned(), format!("id={}", self.identity)] {
            txt.push(text.len() as u8);
            txt.extend(text.as_bytes());
        }
        [
            (&self.service, PTR, self.instance.0.clone()),
            (&self.instance, SRV, srv),
            (&self.instance, TXT, txt),
            (&self.host, A, addr.octets().to_vec()),
        ]
    }

    /// Спрошенные записи — в разделе ответов, остальные — в дополнительном,
    /// чтобы не пришлось спрашивать ещё раз.
    fn response(
        &self,
        id: u16,
        echo: &[u8],
        questions: &[&Question],
        addr: Ipv4Addr,
        ttl: u32,
    ) -> Vec<u8> {
        let (answers, additional): (Vec<_>, Vec<_>) =
            self.records(addr).into_iter().partition(|(name, typ, _)| {
                let asked = |q: &&Question| q.name == **name && [*typ, ANY].contains(&q.typ);
                questions.iter().any(asked)
            });
        let legacy = !echo.is_empty();
        let echoed = if legacy { questions.len() as u16 } else { 0 };
        let counts = [echoed, answers.len() as u16, additional.len() as u16];
        let mut out = header(id, RESPONSE | AUTHORITATIVE, counts);
        out.extend(echo);
        for record in answers.iter().chain(&additional) {
            self.write(&mut out, record, ttl, !legacy);
        }
        out
    }

    fn write(
        &self,
        out: &mut Vec<u8>,
        (name, typ, data): &(&Name, u16, Vec<u8>),
        ttl: u32,
        flush: bool,
    ) {
        // PTR у службы общий для всех узлов, чужие записи стирать нельзя.
        let flush = if flush && *typ != PTR { TOP_BIT } else { 0 };
        question(out, name, *typ, CLASS_IN | flush);
        out.extend(ttl.to_be_bytes());
        out.extend((data.len() as u16).to_be_bytes());
        out.extend(data);
    }
}

// ----------------------------------------------------------------- поиск

/// Узлы, объявленные в пакете: identity и порт. Адрес берут не отсюда, а у
/// самого пакета (§6.4.1).
pub(super) fn announced(packet: &[u8], service: &Name) -> Vec<(IdentityPublicKey, u16)> {
    let Some(packet) = Packet::parse(packet) else {
        return Vec::new();
    };
    if packet.flags & RESPONSE == 0 {
        return Vec::new();
    }
    let alive = |typ: u16| {
        let records = packet.records.iter();
        records.filter(move |r| r.typ == typ && r.ttl > 0 && r.name.is_child_of(service))
    };
    alive(SRV)
        .filter_map(|srv| {
            let txt = alive(TXT).find(|txt| txt.name == srv.name)?;
            let port = srv.data.get(4..6)?;
            let port = u16::from_be_bytes([port[0], port[1]]);
            (port != 0).then_some((identity(txt.data)?, port))
        })
        .collect()
}

/// `id` из TXT, если версия наша.
fn identity(mut txt: &[u8]) -> Option<IdentityPublicKey> {
    let (mut version, mut identity) = (None, None);
    while !txt.is_empty() {
        let len = take_u8(&mut txt).ok()?;
        let entry = take_slice(&mut txt, len.into()).ok()?;
        let Some(at) = entry.iter().position(|&b| b == b'=') else {
            continue;
        };
        let (key, value) = (&entry[..at], &entry[at + 1..]);
        // Ключи без учёта регистра, из одинаковых действует первый.
        match key.to_ascii_lowercase().as_slice() {
            b"v" => version = version.or(Some(value)),
            b"id" => identity = identity.or(Some(value)),
            _ => {}
        }
    }
    let mut key = [0; 32];
    let len = bs58::decode(identity.filter(|_| version == Some(b"1"))?).onto(&mut key);
    if len != Ok(32) {
        return None;
    }
    IdentityPublicKey::from_bytes(&key).ok()
}

#[cfg(test)]
mod tests;
