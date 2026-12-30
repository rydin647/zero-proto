// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 rydin647

//! Поиск узлов в локальной сети через mDNS (SPEC.md v1.0.14, §6.4.1).
//!
//! [`announce`] объявляет свой узел, [`Search`] находит чужие, [`connect`] ищет
//! один и сразу соединяется с ним. Найденному адресу верить нельзя: объявить
//! чужой identity может кто угодно. Настоящий ли узел, покажет рукопожатие.
//!
//! Телефон с Android часто не слышит multicast, а программе в Termux не дают
//! права это исправить. Поэтому запрос уходит со случайного порта: на такой
//! отвечают лично, а личные пакеты телефон принимает всегда. А чтобы найти сам
//! такой телефон, [`Search`] через 3 с спрашивает каждый адрес сети отдельно.

mod dns;

use std::collections::HashSet;
use std::future::{pending, Future};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

use if_addrs::{get_if_addrs, IfAddr, Ifv4Addr};
use socket2::{Domain, Protocol, SockRef, Socket, Type};
use tokio::net::UdpSocket;
use tokio::task::JoinSet;
use tokio::time::{sleep, sleep_until, Instant};

use crate::crypto::{random, IdentityPublicKey};
use crate::transport::{Carrier, Node, Quic, QuicLink, Session, TransportError};
use dns::{Name, Reply, Service, MAX_PACKET};

const GROUP: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
const PORT: u16 = 5353;
const SERVICE: &str = "_zero._udp.local";
/// Паузы между объявлениями: RFC 6762 разрешает не больше восьми, и каждая
/// следующая пауза должна быть вдвое длиннее.
const ANNOUNCE_PAUSES: [u64; 7] = [1, 2, 4, 8, 16, 32, 64];
/// Паузы между запросами. Дальше запросы не повторяются.
const QUERY_PAUSES: [u64; 5] = [1, 2, 4, 8, 16];
/// После стольких запросов ко всей сети спросить каждого лично.
const SWEEP_AFTER: usize = 3;
/// Сети крупнее так не обходят.
const SWEEP_PREFIX: u8 = 24;
/// Как часто проверять, не сменилась ли сеть.
const REFRESH: Duration = Duration::from_secs(10);
/// Столько разных объявлений запоминает один поиск. Настоящих узлов в домашней
/// сети единицы.
const MAX_FOUND: usize = 256;
/// Сколько адресов одного identity пробовать.
const MAX_CANDIDATES: usize = 8;

/// Сети, в которых стоит искать: включённые, с IPv4 и broadcast. Мобильный
/// интернет и VPN сюда не попадают: соседей там нет.
fn networks() -> io::Result<Vec<Ifv4Addr>> {
    let interfaces = get_if_addrs()?.into_iter().filter(|i| i.is_oper_up());
    let mut found: Vec<_> = interfaces
        .filter_map(|interface| match interface.addr {
            IfAddr::V4(v4) if !v4.ip.is_loopback() && v4.broadcast.is_some() => Some(v4),
            _ => None,
        })
        .collect();
    found.sort_by_key(|network| network.ip);
    Ok(found)
}

/// Остальные адреса небольшой сети.
fn neighbours(network: &Ifv4Addr) -> impl Iterator<Item = Ipv4Addr> {
    let (ip, mask) = (u32::from(network.ip), u32::from(network.netmask));
    let (first, last) = (ip & mask, ip | !mask);
    let hosts = if network.prefixlen >= SWEEP_PREFIX {
        first.saturating_add(1)..last
    } else {
        0..0
    };
    hosts.filter(move |&host| host != ip).map(Ipv4Addr::from)
}

/// Наш адрес в той же сети, что и `ip`. Из других сетей пакеты не принимаются.
fn local_ip(networks: &[Ifv4Addr], ip: IpAddr) -> Option<Ipv4Addr> {
    let IpAddr::V4(ip) = ip else { return None };
    let same = |network: &&Ifv4Addr| ip & network.netmask == network.ip & network.netmask;
    networks.iter().find(same).map(|network| network.ip)
}

/// Сокет на порту 5353, который может быть занят и другими программами.
fn shared_socket() -> io::Result<UdpSocket> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_reuse_address(true)?;
    #[cfg(unix)]
    let _ = socket.set_reuse_port(true);
    socket.set_nonblocking(true)?;
    socket.bind(&SocketAddr::from((Ipv4Addr::UNSPECIFIED, PORT)).into())?;
    // Дальше соседней сети mDNS не ходит, но TTL по стандарту 255.
    socket.set_multicast_ttl_v4(255)?;
    UdpSocket::from_std(socket.into())
}

/// Подписка на группу. Повторная — не ошибка: после переподключения Wi-Fi прежняя
/// могла пропасть.
fn join(socket: &UdpSocket, networks: &[Ifv4Addr]) {
    for network in networks {
        let _ = socket.join_multicast_v4(GROUP, network.ip);
    }
}

async fn multicast(socket: &UdpSocket, from: Ipv4Addr, packet: &[u8]) -> io::Result<()> {
    SockRef::from(socket).set_multicast_if_v4(&from)?;
    socket.send_to(packet, (GROUP, PORT)).await.map(drop)
}

// ------------------------------------------------------------ объявление

/// Объявляет узел в локальной сети, пока не завершится `stop`. Соединения по
/// QUIC и TCP узел должен принимать на `port`.
///
/// Объявление раскрывает identity всем в этой сети (§8.5).
pub async fn announce(
    identity: &IdentityPublicKey,
    port: u16,
    stop: impl Future<Output = ()>,
) -> io::Result<()> {
    // Имя случайное, поэтому проверять, не занято ли оно, не нужно.
    let label = random::<8>().map_err(|_| io::Error::other("no random numbers"))?;
    let label: String = label.iter().map(|byte| format!("{byte:02x}")).collect();
    let service = Service::new(SERVICE, &label, port, identity);
    let socket = shared_socket()?;
    let mut stop = pin!(stop);
    let mut networks = Vec::new();
    let mut refresh = Instant::now();
    // Сколько раз объявились и когда объявляться снова.
    let (mut announced, mut next) = (0, None);
    let mut last_multicast = None;
    let mut buffer = vec![0; MAX_PACKET];
    loop {
        let announce_at = async {
            match next {
                Some(at) => sleep_until(at).await,
                None => pending().await,
            }
        };
        tokio::select! {
            biased;
            () = &mut stop => break,
            () = sleep_until(refresh) => {
                let current = self::networks().unwrap_or_default();
                join(&socket, &current);
                if current != networks {
                    networks = current;
                    (announced, next) = (0, Some(Instant::now()));
                }
                refresh = Instant::now() + REFRESH;
            }
            () = announce_at => {
                for network in &networks {
                    // Сеть могла только что пропасть.
                    let packet = service.announcement(network.ip, true);
                    let _ = multicast(&socket, network.ip, &packet).await;
                }
                let pause = ANNOUNCE_PAUSES.get(announced);
                next = pause.map(|&pause| Instant::now() + Duration::from_secs(pause));
                announced += 1;
            }
            received = socket.recv_from(&mut buffer) => {
                let Ok((len, from)) = received else {
                    // Windows так сообщает, что прошлый ответ не дошёл.
                    sleep(Duration::from_millis(100)).await;
                    continue;
                };
                let Some(ip) = local_ip(&networks, from.ip()) else { continue };
                match service.answer(&buffer[..len], from, ip) {
                    Some(Reply::Unicast(packet)) => {
                        let _ = socket.send_to(&packet, from).await;
                    }
                    Some(Reply::Multicast(packet)) => {
                        // Одну запись всей сети не повторяют чаще раза в секунду.
                        let recent = |at: Instant| at.elapsed() < Duration::from_secs(1);
                        if last_multicast.is_some_and(recent) {
                            continue;
                        }
                        // На общий вопрос отвечают многие, и не все сразу.
                        let delay = random::<1>().map_or(50, |byte| 20 + u64::from(byte[0]) * 100 / 255);
                        sleep(Duration::from_millis(delay)).await;
                        let _ = multicast(&socket, ip, &packet).await;
                        last_multicast = Some(Instant::now());
                    }
                    None => {}
                }
            }
        }
    }
    for network in &networks {
        let packet = service.announcement(network.ip, false);
        let _ = multicast(&socket, network.ip, &packet).await;
    }
    Ok(())
}

// ----------------------------------------------------------------- поиск

/// Кто-то в сети говорит, что по этому адресу отвечает этот identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Found {
    pub identity: IdentityPublicKey,
    pub addr: SocketAddr,
}

/// Идущий поиск.
pub struct Search {
    service: Name,
    /// Отсюда уходят запросы, сюда приходят личные ответы.
    own: UdpSocket,
    /// Здесь слышны объявления для всей сети. Порт может оказаться недоступен.
    shared: Option<UdpSocket>,
    networks: Vec<Ifv4Addr>,
    seen: HashSet<([u8; 32], SocketAddr)>,
    ready: Vec<Found>,
    sent: usize,
    next: Option<Instant>,
}

impl Search {
    /// Ошибка [`io::ErrorKind::NetworkUnreachable`]: локальной сети нет.
    pub async fn start() -> io::Result<Self> {
        let networks = networks()?;
        if networks.is_empty() {
            return Err(io::ErrorKind::NetworkUnreachable.into());
        }
        let shared = shared_socket().ok();
        if let Some(shared) = &shared {
            join(shared, &networks);
        }
        let own = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await?;
        own.set_multicast_ttl_v4(255)?;
        Ok(Self {
            service: Name::new(SERVICE),
            own,
            shared,
            networks,
            seen: HashSet::new(),
            ready: Vec::new(),
            sent: 0,
            next: Some(Instant::now()),
        })
    }

    /// Следующий узел, которого ещё не было. Ждёт, сколько потребуется: время
    /// ограничивает вызывающий. Если бросить этот future, ничего не потеряется.
    pub async fn next(&mut self) -> Found {
        let mut own = vec![0; MAX_PACKET];
        let mut shared = vec![0; MAX_PACKET];
        loop {
            if let Some(found) = self.ready.pop() {
                return found;
            }
            let query_at = async {
                match self.next {
                    Some(at) => sleep_until(at).await,
                    None => pending().await,
                }
            };
            let from_shared = async {
                match &self.shared {
                    Some(socket) => socket.recv_from(&mut shared).await,
                    None => pending().await,
                }
            };
            let (received, is_own) = tokio::select! {
                () = query_at => {
                    let packet = dns::query(&self.service);
                    for network in &self.networks {
                        let _ = multicast(&self.own, network.ip, &packet).await;
                    }
                    if self.sent + 1 == SWEEP_AFTER {
                        for ip in self.networks.iter().flat_map(neighbours) {
                            let _ = self.own.send_to(&packet, (ip, PORT)).await;
                        }
                    }
                    let pause = QUERY_PAUSES.get(self.sent);
                    self.next = pause.map(|&pause| Instant::now() + Duration::from_secs(pause));
                    self.sent += 1;
                    continue;
                }
                received = self.own.recv_from(&mut own) => (received, true),
                received = from_shared => (received, false),
            };
            match received {
                Ok((len, from)) => {
                    let buffer = if is_own { &own } else { &shared };
                    self.add(&buffer[..len], from);
                }
                Err(_) => sleep(Duration::from_millis(100)).await,
            }
        }
    }

    fn add(&mut self, packet: &[u8], from: SocketAddr) {
        // Настоящий ответ приходит с порта 5353 и из нашей же сети.
        if from.port() != PORT || local_ip(&self.networks, from.ip()).is_none() {
            return;
        }
        for (identity, port) in dns::announced(packet, &self.service) {
            // Адрес из записи A мог бы направить нас куда угодно, а адрес
            // отправителя показывает только на него самого.
            let addr = SocketAddr::new(from.ip(), port);
            if self.seen.len() < MAX_FOUND && self.seen.insert((*identity.as_bytes(), addr)) {
                self.ready.push(Found { identity, addr });
            }
        }
    }
}

/// Находит `identity` в локальной сети и соединяется с ним. `None`, если за
/// `limit` не нашлось никого. Самозванцы отсеиваются рукопожатием: адреса
/// пробуются одновременно, и первый настоящий выигрывает.
pub async fn connect(
    node: &Arc<Node>,
    quic: &Quic,
    identity: &IdentityPublicKey,
    limit: Duration,
) -> Result<Option<(Session, Carrier)>, TransportError> {
    let connected = connect_link(node, quic, identity, limit).await?;
    Ok(connected.map(|(session, carrier, _link)| (session, carrier)))
}

/// То же, что [`connect`], но при QUIC отдаёт соединение для параллельных
/// streams.
pub async fn connect_link(
    node: &Arc<Node>,
    quic: &Quic,
    identity: &IdentityPublicKey,
    limit: Duration,
) -> Result<Option<(Session, Carrier, Option<QuicLink>)>, TransportError> {
    let mut search = Search::start().await?;
    let mut attempts = JoinSet::new();
    let mut last_error = None;
    let mut tried = 0;
    let deadline = Instant::now() + limit;
    loop {
        tokio::select! {
            found = search.next(), if tried < MAX_CANDIDATES && Instant::now() < deadline => {
                if found.identity == *identity {
                    let (node, quic) = (node.clone(), quic.clone());
                    attempts.spawn(async move {
                        node.dial_link(&quic, found.addr, Some(&found.identity))
                            .await
                    });
                    tried += 1;
                }
            }
            Some(finished) = attempts.join_next() => match finished {
                Ok(Ok(connected)) => return Ok(Some(connected)),
                Ok(Err(error)) => last_error = Some(error),
                Err(_) => {}
            },
            // Начатые попытки доводятся до конца: у них свой таймаут.
            () = sleep_until(deadline), if attempts.is_empty() => {
                return last_error.map_or(Ok(None), Err);
            }
        }
    }
}

#[cfg(test)]
mod tests;
