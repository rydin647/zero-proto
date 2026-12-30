// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 rydin647

//! Явные разрешения приложений (ROADMAP-v2.md §5, слой Capability API):
//! по умолчанию приложение глухое и немое, любое действие во внешнем мире —
//! только через capability, проверяемую на каждом вызове (runtime check).
//! Подписанные токены и delegation — v2.1, здесь их нет.
//!
//! Две формы consent (§5.2): install-time живёт в [`Permissions`] и
//! переживает перезапуск (сохраняется [`Permissions::to_bytes`]),
//! per-session действует до закрытия сессии ([`Permissions::close_session`]).
//! Отзыв мгновенный ([`Permissions::revoke`]).

use thiserror::Error;

use crate::wire::{expect_end, take, take_slice, take_u16, take_u32, take_u64, take_u8, Malformed};

/// Больше ключей в allowlist сети (§5.3).
pub const MAX_NET_ALLOWLIST: usize = 16;
/// Квота хранилища по умолчанию, байт (§5.2).
pub const DEFAULT_STORAGE_QUOTA: u64 = 50 * 1024 * 1024;
/// Бюджет токенов `ai.infer` по умолчанию на сессию (§8.3).
pub const DEFAULT_AI_TOKEN_BUDGET: u64 = 100_000;
/// Потолок размеров canvas (§5.2): больше экран всё равно не покажет.
pub const MAX_CANVAS_DIMENSION: u32 = 16_384;

const KIND_NET: u8 = 1;
const KIND_STORAGE: u8 = 2;
const KIND_CAMERA: u8 = 3;
const KIND_MIC: u8 = 4;
const KIND_GEO: u8 = 5;
const KIND_AI_INFER: u8 = 6;
const KIND_UI_CANVAS: u8 = 7;
/// Нет префикса пути в `Net`: длина 0xFFFF вместо строки.
const NO_PREFIX: u16 = u16::MAX;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CapabilityError {
    #[error("net allowlist over 16 identities")]
    TooManyPeers,
    #[error("invalid capability: {0}")]
    Invalid(&'static str),
    #[error("stored permissions are malformed: {0}")]
    Malformed(&'static str),
}

impl From<Malformed> for CapabilityError {
    fn from(Malformed(reason): Malformed) -> Self {
        Self::Malformed(reason)
    }
}

type Result<T> = std::result::Result<T, CapabilityError>;

/// Какая способность имеется в виду одной проверки.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CapabilityKind {
    Net,
    Storage,
    Camera,
    Mic,
    Geo,
    AiInfer,
    UiCanvas,
}

/// Форма согласия (§5.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Consent {
    /// Один раз при установке, переживает перезапуск.
    InstallTime,
    /// При первом обращении в сессии, действует до её закрытия.
    PerSession,
}

/// Точность геолокации (§5.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GeoPrecision {
    Coarse,
    Fine,
}

/// Одно разрешение. Параметры — из таблицы §5.2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Capability {
    /// Не «интернет», а allowlist конкретных ключей и, необязательно,
    /// префикса пути (§5.3). Не больше [`MAX_NET_ALLOWLIST`] ключей.
    Net {
        allowlist: Vec<[u8; 32]>,
        path_prefix: Option<String>,
    },
    /// Квота байт приложения (§5.2).
    Storage {
        quota: u64,
    },
    Camera,
    Mic,
    Geo {
        precision: GeoPrecision,
    },
    /// Локальный inference (§8.3): бюджет токенов на сессию.
    AiInfer {
        token_budget: u64,
    },
    /// Imperative-рендер (§4.2): наибольший допустимый размер буфера.
    UiCanvas {
        max_width: u32,
        max_height: u32,
    },
}

impl Capability {
    pub fn kind(&self) -> CapabilityKind {
        match self {
            Self::Net { .. } => CapabilityKind::Net,
            Self::Storage { .. } => CapabilityKind::Storage,
            Self::Camera => CapabilityKind::Camera,
            Self::Mic => CapabilityKind::Mic,
            Self::Geo { .. } => CapabilityKind::Geo,
            Self::AiInfer { .. } => CapabilityKind::AiInfer,
            Self::UiCanvas { .. } => CapabilityKind::UiCanvas,
        }
    }

    /// Какое согласие нужно этому виду (§5.2).
    pub fn consent(&self) -> Consent {
        match self {
            // `ui.canvas` согласовывают один раз при установке, но действует
            // он только в открытой сессии (§5.2, колонка «Отзыв»).
            Self::Net { .. }
            | Self::Storage { .. }
            | Self::AiInfer { .. }
            | Self::UiCanvas { .. } => Consent::InstallTime,
            Self::Camera | Self::Mic | Self::Geo { .. } => Consent::PerSession,
        }
    }

    /// Проверяет параметры и возвращает себя же для цепочки.
    pub fn validated(self) -> Result<Self> {
        match &self {
            Self::Net { allowlist, .. } if allowlist.len() > MAX_NET_ALLOWLIST => {
                Err(CapabilityError::TooManyPeers)
            }
            Self::UiCanvas {
                max_width,
                max_height,
            } if *max_width == 0
                || *max_height == 0
                || *max_width > MAX_CANVAS_DIMENSION
                || *max_height > MAX_CANVAS_DIMENSION =>
            {
                Err(CapabilityError::Invalid(
                    "canvas dimensions are not 1..=16384",
                ))
            }
            _ => Ok(self),
        }
    }

    fn serialize(&self, out: &mut Vec<u8>) {
        match self {
            Self::Net {
                allowlist,
                path_prefix,
            } => {
                out.push(KIND_NET);
                out.push(allowlist.len() as u8);
                for identity in allowlist {
                    out.extend_from_slice(identity);
                }
                match path_prefix {
                    Some(prefix) => {
                        out.extend_from_slice(&(prefix.len() as u16).to_be_bytes());
                        out.extend_from_slice(prefix.as_bytes());
                    }
                    None => out.extend_from_slice(&NO_PREFIX.to_be_bytes()),
                }
            }
            Self::Storage { quota } => {
                out.push(KIND_STORAGE);
                out.extend_from_slice(&quota.to_be_bytes());
            }
            Self::Camera => out.push(KIND_CAMERA),
            Self::Mic => out.push(KIND_MIC),
            Self::Geo { precision } => {
                out.push(KIND_GEO);
                out.push(match precision {
                    GeoPrecision::Coarse => 0,
                    GeoPrecision::Fine => 1,
                });
            }
            Self::AiInfer { token_budget } => {
                out.push(KIND_AI_INFER);
                out.extend_from_slice(&token_budget.to_be_bytes());
            }
            Self::UiCanvas {
                max_width,
                max_height,
            } => {
                out.push(KIND_UI_CANVAS);
                out.extend_from_slice(&max_width.to_be_bytes());
                out.extend_from_slice(&max_height.to_be_bytes());
            }
        }
    }

    fn parse(input: &mut &[u8]) -> Result<Self> {
        let capability = match take_u8(input)? {
            KIND_NET => {
                let count = usize::from(take_u8(input)?);
                let mut allowlist = Vec::with_capacity(count);
                for _ in 0..count {
                    allowlist.push(take(input)?);
                }
                let len = take_u16(input)?;
                let path_prefix = if len == NO_PREFIX {
                    None
                } else {
                    let raw = take_slice(input, len.into())?;
                    Some(
                        std::str::from_utf8(raw)
                            .map_err(|_| CapabilityError::Malformed("path prefix is not UTF-8"))?
                            .to_owned(),
                    )
                };
                Self::Net {
                    allowlist,
                    path_prefix,
                }
            }
            KIND_STORAGE => Self::Storage {
                quota: take_u64(input)?,
            },
            KIND_CAMERA => Self::Camera,
            KIND_MIC => Self::Mic,
            KIND_GEO => Self::Geo {
                precision: match take_u8(input)? {
                    0 => GeoPrecision::Coarse,
                    1 => GeoPrecision::Fine,
                    _ => return Err(CapabilityError::Malformed("unknown geo precision")),
                },
            },
            KIND_AI_INFER => Self::AiInfer {
                token_budget: take_u64(input)?,
            },
            KIND_UI_CANVAS => Self::UiCanvas {
                max_width: take_u32(input)?,
                max_height: take_u32(input)?,
            },
            _ => return Err(CapabilityError::Malformed("unknown capability kind")),
        };
        capability.validated()
    }
}

/// Разрешения одного приложения: установленные и сессионные.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Permissions {
    app: String,
    install: Vec<Capability>,
    session: Vec<Capability>,
    session_open: bool,
}

impl Permissions {
    /// Пустые разрешения: всё запрещено, пока не выдадут явно.
    pub fn new(app: impl Into<String>) -> Self {
        Self {
            app: app.into(),
            install: Vec::new(),
            session: Vec::new(),
            session_open: false,
        }
    }

    pub fn app(&self) -> &str {
        &self.app
    }

    /// Выдаёт разрешение. Повторная выдача того же вида заменяет прежнюю.
    pub fn grant(&mut self, capability: Capability) -> Result<()> {
        let capability = capability.validated()?;
        let list = match capability.consent() {
            Consent::InstallTime => &mut self.install,
            Consent::PerSession => &mut self.session,
        };
        let kind = capability.kind();
        list.retain(|held| held.kind() != kind);
        list.push(capability);
        Ok(())
    }

    /// Отзывает разрешение немедленно, в обеих формах. `false`, если такого
    /// вида не было.
    pub fn revoke(&mut self, kind: CapabilityKind) -> bool {
        let before = (self.install.len(), self.session.len());
        self.install.retain(|held| held.kind() != kind);
        self.session.retain(|held| held.kind() != kind);
        before != (self.install.len(), self.session.len())
    }

    /// Открывает сессию: `ui.canvas` становится доступен (§5.2).
    pub fn open_session(&mut self) {
        self.session_open = true;
    }

    /// Закрывает сессию: сессионные разрешения гаснут (§5.4).
    pub fn close_session(&mut self) {
        self.session.clear();
        self.session_open = false;
    }

    /// Есть ли разрешение вида сейчас. Единственная проверка, какой должен
    /// делать каждый вызов приложения к внешнему миру (§5.1).
    pub fn check(&self, kind: CapabilityKind) -> bool {
        if kind == CapabilityKind::UiCanvas && !self.session_open {
            return false;
        }
        self.install
            .iter()
            .chain(&self.session)
            .any(|held| held.kind() == kind)
    }

    /// Действует ли сетевое разрешение для этого ключа и пути (§5.3):
    /// ключ в allowlist и путь под префиксом, если он задан.
    pub fn check_net(&self, identity: &[u8; 32], path: &str) -> bool {
        let Some(Capability::Net {
            allowlist,
            path_prefix,
        }) = self
            .install
            .iter()
            .find(|held| held.kind() == CapabilityKind::Net)
        else {
            return false;
        };
        allowlist.contains(identity)
            && path_prefix
                .as_ref()
                .is_none_or(|prefix| path.starts_with(prefix.as_str()))
    }

    /// Квота хранилища, если выдано разрешение `storage`.
    pub fn storage_quota(&self) -> Option<u64> {
        self.find(|held| matches!(held, Capability::Storage { .. }))
            .map(|held| match held {
                Capability::Storage { quota } => *quota,
                _ => unreachable!("matched Storage"),
            })
    }

    /// Бюджет токенов, если выдано разрешение `ai.infer`.
    pub fn ai_token_budget(&self) -> Option<u64> {
        self.find(|held| matches!(held, Capability::AiInfer { .. }))
            .map(|held| match held {
                Capability::AiInfer { token_budget } => *token_budget,
                _ => unreachable!("matched AiInfer"),
            })
    }

    /// Предельный размер canvas, если выдано разрешение `ui.canvas`.
    pub fn canvas_limit(&self) -> Option<(u32, u32)> {
        self.find(|held| matches!(held, Capability::UiCanvas { .. }))
            .map(|held| match held {
                Capability::UiCanvas {
                    max_width,
                    max_height,
                } => (*max_width, *max_height),
                _ => unreachable!("matched UiCanvas"),
            })
    }

    /// Точность геолокации, если выдано разрешение `geo`.
    pub fn geo_precision(&self) -> Option<GeoPrecision> {
        self.find(|held| matches!(held, Capability::Geo { .. }))
            .map(|held| match held {
                Capability::Geo { precision } => *precision,
                _ => unreachable!("matched Geo"),
            })
    }

    fn find(&self, matches: impl Fn(&Capability) -> bool) -> Option<&Capability> {
        // Установленные старше сессионных, но вида в обоих списках сразу нет:
        // `grant` кладёт каждый вид ровно в один список.
        self.install
            .iter()
            .chain(&self.session)
            .find(|held| matches(held))
    }

    /// Сохраняемые (install-time) разрешения в байты; сессионные не пишутся.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for capability in &self.install {
            capability.serialize(&mut out);
        }
        out
    }

    /// Восстанавливает из [`to_bytes`](Self::to_bytes). Сессия ещё не открыта.
    pub fn from_bytes(app: impl Into<String>, bytes: &[u8]) -> Result<Self> {
        let mut input = bytes;
        let mut permissions = Self::new(app);
        while !input.is_empty() {
            let capability = Capability::parse(&mut input)?;
            // Только install-time пишется на диск; встречный per-session
            // вид — повреждение, а не повод тихо его выдать.
            if capability.consent() != Consent::InstallTime {
                return Err(CapabilityError::Malformed(
                    "session capability in stored permissions",
                ));
            }
            permissions.install.push(capability);
        }
        expect_end(input)?;
        Ok(permissions)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(identities: &[[u8; 32]], prefix: Option<&str>) -> Capability {
        Capability::Net {
            allowlist: identities.to_vec(),
            path_prefix: prefix.map(str::to_owned),
        }
    }

    #[test]
    fn everything_is_denied_by_default() {
        let permissions = Permissions::new("app");
        for kind in [
            CapabilityKind::Net,
            CapabilityKind::Storage,
            CapabilityKind::Camera,
            CapabilityKind::Mic,
            CapabilityKind::Geo,
            CapabilityKind::AiInfer,
            CapabilityKind::UiCanvas,
        ] {
            assert!(!permissions.check(kind), "{kind:?}");
        }
        assert_eq!(permissions.storage_quota(), None);
        assert_eq!(permissions.ai_token_budget(), None);
        assert_eq!(permissions.canvas_limit(), None);
        assert_eq!(permissions.geo_precision(), None);
        assert!(!permissions.check_net(&[1; 32], "/"));
    }

    #[test]
    fn net_allowlist_and_prefix() {
        let mut permissions = Permissions::new("app");
        permissions
            .grant(net(&[[1; 32], [2; 32]], Some("/docs/")))
            .unwrap();
        assert!(permissions.check_net(&[1; 32], "/docs/page"));
        assert!(permissions.check_net(&[2; 32], "/docs/"));
        assert!(!permissions.check_net(&[1; 32], "/other"));
        assert!(!permissions.check_net(&[3; 32], "/docs/page"));

        let mut open = Permissions::new("app");
        open.grant(net(&[[1; 32]], None)).unwrap();
        assert!(open.check_net(&[1; 32], "/anything/at/all"));
    }

    #[test]
    fn net_allowlist_over_sixteen_is_rejected() {
        let mut permissions = Permissions::new("app");
        let sixteen: Vec<[u8; 32]> = (0..16u8).map(|n| [n; 32]).collect();
        permissions
            .grant(Capability::Net {
                allowlist: sixteen.clone(),
                path_prefix: None,
            })
            .unwrap();
        let mut seventeen = sixteen;
        seventeen.push([99; 32]);
        let error = permissions
            .grant(Capability::Net {
                allowlist: seventeen,
                path_prefix: None,
            })
            .unwrap_err();
        assert_eq!(error, CapabilityError::TooManyPeers);
        // Прежнее разрешение не пострадало.
        assert!(permissions.check(CapabilityKind::Net));
    }

    #[test]
    fn revoke_is_instant() {
        let mut permissions = Permissions::new("app");
        permissions.grant(Capability::Mic).unwrap();
        assert!(permissions.check(CapabilityKind::Mic));
        assert!(permissions.revoke(CapabilityKind::Mic));
        assert!(!permissions.check(CapabilityKind::Mic));
        assert!(!permissions.revoke(CapabilityKind::Mic));
    }

    #[test]
    fn session_grants_die_with_the_session() {
        let mut permissions = Permissions::new("app");
        permissions.open_session();
        permissions.grant(Capability::Camera).unwrap();
        permissions
            .grant(Capability::Geo {
                precision: GeoPrecision::Fine,
            })
            .unwrap();
        assert!(permissions.check(CapabilityKind::Camera));
        assert_eq!(permissions.geo_precision(), Some(GeoPrecision::Fine));
        permissions.close_session();
        assert!(!permissions.check(CapabilityKind::Camera));
        assert_eq!(permissions.geo_precision(), None);
    }

    #[test]
    fn canvas_needs_an_open_session_but_survives_it() {
        let mut permissions = Permissions::new("app");
        permissions
            .grant(Capability::UiCanvas {
                max_width: 800,
                max_height: 600,
            })
            .unwrap();
        assert!(!permissions.check(CapabilityKind::UiCanvas));
        permissions.open_session();
        assert!(permissions.check(CapabilityKind::UiCanvas));
        assert_eq!(permissions.canvas_limit(), Some((800, 600)));
        permissions.close_session();
        assert!(!permissions.check(CapabilityKind::UiCanvas));
        // Установленное разрешение не сгорело вместе с сессией.
        permissions.open_session();
        assert!(permissions.check(CapabilityKind::UiCanvas));
    }

    #[test]
    fn regrant_replaces_the_previous_parameters() {
        let mut permissions = Permissions::new("app");
        permissions
            .grant(Capability::Storage { quota: 10 })
            .unwrap();
        permissions
            .grant(Capability::Storage {
                quota: DEFAULT_STORAGE_QUOTA,
            })
            .unwrap();
        assert_eq!(permissions.storage_quota(), Some(DEFAULT_STORAGE_QUOTA));
    }

    #[test]
    fn install_grants_roundtrip_and_session_ones_do_not() {
        let mut permissions = Permissions::new("app");
        permissions.grant(net(&[[7; 32]], Some("/feed/"))).unwrap();
        permissions
            .grant(Capability::Storage { quota: 1234 })
            .unwrap();
        permissions
            .grant(Capability::AiInfer { token_budget: 555 })
            .unwrap();
        permissions
            .grant(Capability::UiCanvas {
                max_width: 640,
                max_height: 480,
            })
            .unwrap();
        permissions.open_session();
        permissions.grant(Capability::Mic).unwrap();

        let restored = Permissions::from_bytes("app", &permissions.to_bytes()).unwrap();
        assert_eq!(restored.install, permissions.install);
        assert!(restored.session.is_empty());
        assert!(restored.check_net(&[7; 32], "/feed/1"));
        assert_eq!(restored.storage_quota(), Some(1234));
        assert_eq!(restored.ai_token_budget(), Some(555));
        assert_eq!(restored.canvas_limit(), Some((640, 480)));
        assert!(!restored.check(CapabilityKind::Mic));
        assert!(!restored.check(CapabilityKind::UiCanvas));
    }

    #[test]
    fn damaged_storage_is_rejected() {
        let mut permissions = Permissions::new("app");
        permissions.grant(Capability::Storage { quota: 1 }).unwrap();
        let good = permissions.to_bytes();
        // Обрезанное, с хвостом, с чужим видом и с сессионным видом внутри.
        assert!(Permissions::from_bytes("app", &good[..5]).is_err());
        let mut trailing = good.clone();
        trailing.push(0);
        assert!(Permissions::from_bytes("app", &trailing).is_err());
        assert!(Permissions::from_bytes("app", &[99]).is_err());
        assert!(Permissions::from_bytes("app", &[KIND_CAMERA]).is_err());
    }

    #[test]
    fn canvas_dimensions_are_bounded() {
        let mut permissions = Permissions::new("app");
        for (width, height) in [(0, 10), (10, 0), (MAX_CANVAS_DIMENSION + 1, 10)] {
            assert!(permissions
                .grant(Capability::UiCanvas {
                    max_width: width,
                    max_height: height,
                })
                .is_err());
        }
    }
}
