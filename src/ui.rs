// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 rydin647

//! ZeroUI (ROADMAP-v2.md §4, v2.0 wave-3): декларативное дерево виджетов,
//! которое рендерит хост, а не приложение.
//!
//! Прототипный срез §4: модель дерева, собственная минимальная раскладка
//! (открытый вопрос §4.5 — «Taffy или свой?»: для терминального рендера
//! достаточно колонок и строк), сериализация дерева в байты, события и
//! рендер в ANSI-терминал. GPU-рендер (`wgpu`) прототипу не нужен: дерево
//! и семантика те же, поверхность меняется одним рендерером.
//!
//! Два permission-класса §4.2 не пересекаются: виджеты — [`WidgetKind`],
//! canvas — [`Canvas`] с пределом из capability `ui.canvas`
//! ([`crate::capability`]).
//!
//! Accessibility (§4.4) здесь не реализован: дерево хранит роли и имена
//! явно (вид = роль, `id` + подпись = имя), экспорт в OS-API — следующий
//! шаг за спецификацией v2-ui.

use std::collections::{HashMap, HashSet};

use thiserror::Error;

use crate::wire::{expect_end, take, take_slice, take_u16, take_u32, take_u8, Malformed};

#[derive(Debug, Error, PartialEq, Eq)]
pub enum UiError {
    #[error("duplicate widget id: {0}")]
    DuplicateId(String),
    #[error("canvas dimension over the granted limit")]
    CanvasTooLarge,
    #[error("ui.canvas capability was not granted")]
    Denied,
    #[error("pixel outside the canvas")]
    OutOfBounds,
    #[error("invalid widget tree: {0}")]
    Invalid(&'static str),
    #[error("stored UI is malformed: {0}")]
    Malformed(&'static str),
}

impl From<Malformed> for UiError {
    fn from(Malformed(reason): Malformed) -> Self {
        Self::Malformed(reason)
    }
}

type Result<T> = std::result::Result<T, UiError>;

/// Прямоугольник виджета после раскладки, в клетках терминала.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rect {
    pub x: i32,
    pub y: i32,
    pub w: u32,
    pub h: u32,
}

impl Rect {
    pub fn contains(&self, x: i32, y: i32) -> bool {
        x >= self.x
            && y >= self.y
            && ((x - self.x) as u32) < self.w
            && ((y - self.y) as u32) < self.h
    }

    fn area(&self) -> i64 {
        i64::from(self.w) * i64::from(self.h)
    }
}

/// Один виджет: стабильный `id` внутри дерева (для фокуса, событий и
/// hit-теста) и вид с содержимым.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Widget {
    pub id: String,
    pub kind: WidgetKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WidgetKind {
    Text {
        text: String,
    },
    Button {
        label: String,
        enabled: bool,
    },
    Input {
        value: String,
        placeholder: String,
    },
    Checkbox {
        label: String,
        checked: bool,
    },
    Slider {
        label: String,
        min: i32,
        max: i32,
        value: i32,
    },
    List {
        items: Vec<String>,
        selected: usize,
    },
    Image {
        alt: String,
        width: u16,
        height: u16,
    },
    Tabs {
        labels: Vec<String>,
        active: usize,
        children: Vec<Widget>,
    },
    Dialog {
        title: String,
        body: String,
    },
    Menu {
        items: Vec<String>,
        selected: usize,
    },
    Progress {
        label: String,
        value: u32,
        max: u32,
    },
    Link {
        label: String,
        url: String,
    },
    Separator,
    Row {
        children: Vec<Widget>,
    },
    Column {
        children: Vec<Widget>,
    },
    Scroll {
        offset: u32,
        children: Vec<Widget>,
    },
    Canvas {
        buffer: Canvas,
    },
}

/// Imperative-поверхность §4.2: пиксели RGB с явным пределом размера
/// из capability `ui.canvas`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Canvas {
    pub width: u32,
    pub height: u32,
    pixels: Vec<[u8; 3]>,
}

impl Canvas {
    /// Создаёт пустой (чёрный) буфер. `limit` — из capability;
    /// без разрешения (`None`) canvas не создаётся вовсе.
    pub fn new(width: u32, height: u32, limit: Option<(u32, u32)>) -> Result<Self> {
        let Some((max_width, max_height)) = limit else {
            return Err(UiError::Denied);
        };
        if width == 0 || height == 0 {
            return Err(UiError::Invalid("canvas dimensions must be positive"));
        }
        if width > max_width || height > max_height {
            return Err(UiError::CanvasTooLarge);
        }
        Ok(Self {
            width,
            height,
            pixels: vec![[0, 0, 0]; (width * height) as usize],
        })
    }

    pub fn set_pixel(&mut self, x: u32, y: u32, rgb: [u8; 3]) -> Result<()> {
        if x >= self.width || y >= self.height {
            return Err(UiError::OutOfBounds);
        }
        self.pixels[(y * self.width + x) as usize] = rgb;
        Ok(())
    }

    pub fn pixel(&self, x: u32, y: u32) -> Option<[u8; 3]> {
        if x >= self.width || y >= self.height {
            return None;
        }
        self.pixels.get((y * self.width + x) as usize).copied()
    }

    pub fn fill(&mut self, rgb: [u8; 3]) {
        self.pixels.fill(rgb);
    }
}

impl Widget {
    fn new(id: &str, kind: WidgetKind) -> Self {
        Self {
            id: id.to_owned(),
            kind,
        }
    }

    pub fn text(id: &str, text: &str) -> Self {
        Self::new(
            id,
            WidgetKind::Text {
                text: text.to_owned(),
            },
        )
    }

    pub fn button(id: &str, label: &str, enabled: bool) -> Self {
        Self::new(
            id,
            WidgetKind::Button {
                label: label.to_owned(),
                enabled,
            },
        )
    }

    pub fn input(id: &str, placeholder: &str) -> Self {
        Self::new(
            id,
            WidgetKind::Input {
                value: String::new(),
                placeholder: placeholder.to_owned(),
            },
        )
    }

    pub fn checkbox(id: &str, label: &str, checked: bool) -> Self {
        Self::new(
            id,
            WidgetKind::Checkbox {
                label: label.to_owned(),
                checked,
            },
        )
    }

    pub fn slider(id: &str, label: &str, min: i32, max: i32, value: i32) -> Self {
        Self::new(
            id,
            WidgetKind::Slider {
                label: label.to_owned(),
                min,
                max,
                value: value.clamp(min, max.max(min)),
            },
        )
    }

    pub fn list(id: &str, items: &[&str]) -> Self {
        Self::new(
            id,
            WidgetKind::List {
                items: items.iter().map(|item| item.to_string()).collect(),
                selected: 0,
            },
        )
    }

    pub fn image(id: &str, alt: &str, width: u16, height: u16) -> Self {
        Self::new(
            id,
            WidgetKind::Image {
                alt: alt.to_owned(),
                width,
                height,
            },
        )
    }

    pub fn tabs(id: &str, labels: &[&str], children: Vec<Widget>) -> Self {
        Self::new(
            id,
            WidgetKind::Tabs {
                labels: labels.iter().map(|label| label.to_string()).collect(),
                active: 0,
                children,
            },
        )
    }

    pub fn dialog(id: &str, title: &str, body: &str) -> Self {
        Self::new(
            id,
            WidgetKind::Dialog {
                title: title.to_owned(),
                body: body.to_owned(),
            },
        )
    }

    pub fn menu(id: &str, items: &[&str]) -> Self {
        Self::new(
            id,
            WidgetKind::Menu {
                items: items.iter().map(|item| item.to_string()).collect(),
                selected: 0,
            },
        )
    }

    pub fn progress(id: &str, label: &str, value: u32, max: u32) -> Self {
        Self::new(
            id,
            WidgetKind::Progress {
                label: label.to_owned(),
                value,
                max,
            },
        )
    }

    pub fn link(id: &str, label: &str, url: &str) -> Self {
        Self::new(
            id,
            WidgetKind::Link {
                label: label.to_owned(),
                url: url.to_owned(),
            },
        )
    }

    pub fn separator(id: &str) -> Self {
        Self::new(id, WidgetKind::Separator)
    }

    pub fn row(id: &str, children: Vec<Widget>) -> Self {
        Self::new(id, WidgetKind::Row { children })
    }

    pub fn column(id: &str, children: Vec<Widget>) -> Self {
        Self::new(id, WidgetKind::Column { children })
    }

    pub fn scroll(id: &str, offset: u32, children: Vec<Widget>) -> Self {
        Self::new(id, WidgetKind::Scroll { offset, children })
    }

    pub fn canvas(id: &str, buffer: Canvas) -> Self {
        Self::new(id, WidgetKind::Canvas { buffer })
    }

    /// Дети, участвующие в раскладке как дерево (у Tabs — все вкладки,
    /// хотя рисуется только активная).
    pub fn children(&self) -> &[Widget] {
        match &self.kind {
            WidgetKind::Tabs { children, .. }
            | WidgetKind::Row { children }
            | WidgetKind::Column { children }
            | WidgetKind::Scroll { children, .. } => children,
            _ => &[],
        }
    }

    /// Проверяет дерево: уникальность `id`, границы выбора и слайдера.
    pub fn validate(&self) -> Result<()> {
        let mut ids = HashSet::new();
        self.validate_into(&mut ids)
    }

    fn validate_into<'a>(&'a self, ids: &mut HashSet<&'a str>) -> Result<()> {
        if self.id.len() > u16::MAX as usize {
            return Err(UiError::Invalid("widget id too long"));
        }
        if !ids.insert(self.id.as_str()) {
            return Err(UiError::DuplicateId(self.id.clone()));
        }
        match &self.kind {
            WidgetKind::Slider {
                min, max, value, ..
            } => {
                if min > max || value < min || value > max {
                    return Err(UiError::Invalid("slider value outside its range"));
                }
            }
            WidgetKind::List { items, selected } | WidgetKind::Menu { items, selected } => {
                if !items.is_empty() && *selected >= items.len() {
                    return Err(UiError::Invalid("selection out of range"));
                }
            }
            WidgetKind::Tabs { labels, active, .. }
                if !labels.is_empty() && *active >= labels.len() =>
            {
                return Err(UiError::Invalid("active tab out of range"));
            }
            _ => {}
        }
        for child in self.children() {
            child.validate_into(ids)?;
        }
        Ok(())
    }

    /// Ищет виджет по `id`.
    pub fn find_mut<'a>(root: &'a mut Widget, id: &str) -> Option<&'a mut Widget> {
        if root.id == id {
            return Some(root);
        }
        for child in root.children_mut() {
            if let Some(found) = Self::find_mut(child, id) {
                return Some(found);
            }
        }
        None
    }

    fn children_mut(&mut self) -> &mut [Widget] {
        match &mut self.kind {
            WidgetKind::Tabs { children, .. }
            | WidgetKind::Row { children }
            | WidgetKind::Column { children }
            | WidgetKind::Scroll { children, .. } => children,
            _ => &mut [],
        }
    }

    /// Фокусируемые виджеты в порядке дерева — порядок Tab.
    pub fn focus_order(&self, out: &mut Vec<String>) {
        if self.focusable() {
            out.push(self.id.clone());
        }
        for child in self.children() {
            child.focus_order(out);
        }
    }

    pub fn focusable(&self) -> bool {
        match &self.kind {
            WidgetKind::Button { enabled, .. } => *enabled,
            WidgetKind::Input { .. }
            | WidgetKind::Checkbox { .. }
            | WidgetKind::Slider { .. }
            | WidgetKind::List { .. }
            | WidgetKind::Menu { .. }
            | WidgetKind::Tabs { .. }
            | WidgetKind::Link { .. } => true,
            _ => false,
        }
    }

    /// Дерево в байты: `[id][kind][payload]` рекурсивно, строки — `u32 len`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.serialize(&mut out);
        out
    }

    /// Обратно из [`to_bytes`](Self::to_bytes); дерево проверяется
    /// [`validate`](Self::validate), хвост запрещён.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mut input = bytes;
        let widget = Self::parse(&mut input, 0)?;
        expect_end(input)?;
        widget.validate()?;
        Ok(widget)
    }

    fn serialize(&self, out: &mut Vec<u8>) {
        push_str16(out, &self.id);
        match &self.kind {
            WidgetKind::Text { text } => {
                out.push(KIND_TEXT);
                push_str(out, text);
            }
            WidgetKind::Button { label, enabled } => {
                out.push(KIND_BUTTON);
                push_str(out, label);
                out.push(u8::from(*enabled));
            }
            WidgetKind::Input { value, placeholder } => {
                out.push(KIND_INPUT);
                push_str(out, value);
                push_str(out, placeholder);
            }
            WidgetKind::Checkbox { label, checked } => {
                out.push(KIND_CHECKBOX);
                push_str(out, label);
                out.push(u8::from(*checked));
            }
            WidgetKind::Slider {
                label,
                min,
                max,
                value,
            } => {
                out.push(KIND_SLIDER);
                push_str(out, label);
                out.extend_from_slice(&min.to_be_bytes());
                out.extend_from_slice(&max.to_be_bytes());
                out.extend_from_slice(&value.to_be_bytes());
            }
            WidgetKind::List { items, selected } | WidgetKind::Menu { items, selected } => {
                out.push(if matches!(self.kind, WidgetKind::List { .. }) {
                    KIND_LIST
                } else {
                    KIND_MENU
                });
                push_str_list(out, items);
                out.extend_from_slice(&(*selected as u32).to_be_bytes());
            }
            WidgetKind::Image { alt, width, height } => {
                out.push(KIND_IMAGE);
                push_str(out, alt);
                out.extend_from_slice(&width.to_be_bytes());
                out.extend_from_slice(&height.to_be_bytes());
            }
            WidgetKind::Tabs {
                labels,
                active,
                children,
            } => {
                out.push(KIND_TABS);
                push_str_list(out, labels);
                out.extend_from_slice(&(*active as u32).to_be_bytes());
                push_children(out, children);
            }
            WidgetKind::Dialog { title, body } => {
                out.push(KIND_DIALOG);
                push_str(out, title);
                push_str(out, body);
            }
            WidgetKind::Progress { label, value, max } => {
                out.push(KIND_PROGRESS);
                push_str(out, label);
                out.extend_from_slice(&value.to_be_bytes());
                out.extend_from_slice(&max.to_be_bytes());
            }
            WidgetKind::Link { label, url } => {
                out.push(KIND_LINK);
                push_str(out, label);
                push_str(out, url);
            }
            WidgetKind::Separator => out.push(KIND_SEPARATOR),
            WidgetKind::Row { children } => {
                out.push(KIND_ROW);
                push_children(out, children);
            }
            WidgetKind::Column { children } => {
                out.push(KIND_COLUMN);
                push_children(out, children);
            }
            WidgetKind::Scroll { offset, children } => {
                out.push(KIND_SCROLL);
                out.extend_from_slice(&offset.to_be_bytes());
                push_children(out, children);
            }
            WidgetKind::Canvas { buffer } => {
                out.push(KIND_CANVAS);
                out.extend_from_slice(&buffer.width.to_be_bytes());
                out.extend_from_slice(&buffer.height.to_be_bytes());
                for pixel in &buffer.pixels {
                    out.extend_from_slice(pixel);
                }
            }
        }
    }

    fn parse(input: &mut &[u8], depth: usize) -> Result<Self> {
        if depth > MAX_DEPTH {
            return Err(UiError::Malformed("widget tree too deep"));
        }
        let id = take_str16(input)?;
        let kind = match take_u8(input)? {
            KIND_TEXT => WidgetKind::Text {
                text: take_str(input)?,
            },
            KIND_BUTTON => WidgetKind::Button {
                label: take_str(input)?,
                enabled: take_bool(input)?,
            },
            KIND_INPUT => WidgetKind::Input {
                value: take_str(input)?,
                placeholder: take_str(input)?,
            },
            KIND_CHECKBOX => WidgetKind::Checkbox {
                label: take_str(input)?,
                checked: take_bool(input)?,
            },
            KIND_SLIDER => WidgetKind::Slider {
                label: take_str(input)?,
                min: take_i32(input)?,
                max: take_i32(input)?,
                value: take_i32(input)?,
            },
            KIND_LIST => WidgetKind::List {
                items: take_str_list(input)?,
                selected: take_u32(input)? as usize,
            },
            KIND_IMAGE => WidgetKind::Image {
                alt: take_str(input)?,
                width: take_u16(input)?,
                height: take_u16(input)?,
            },
            KIND_TABS => {
                let labels = take_str_list(input)?;
                let active = take_u32(input)? as usize;
                let children = take_children(input, depth)?;
                WidgetKind::Tabs {
                    labels,
                    active,
                    children,
                }
            }
            KIND_DIALOG => WidgetKind::Dialog {
                title: take_str(input)?,
                body: take_str(input)?,
            },
            KIND_MENU => WidgetKind::Menu {
                items: take_str_list(input)?,
                selected: take_u32(input)? as usize,
            },
            KIND_PROGRESS => WidgetKind::Progress {
                label: take_str(input)?,
                value: take_u32(input)?,
                max: take_u32(input)?,
            },
            KIND_LINK => WidgetKind::Link {
                label: take_str(input)?,
                url: take_str(input)?,
            },
            KIND_SEPARATOR => WidgetKind::Separator,
            KIND_ROW => WidgetKind::Row {
                children: take_children(input, depth)?,
            },
            KIND_COLUMN => WidgetKind::Column {
                children: take_children(input, depth)?,
            },
            KIND_SCROLL => {
                let offset = take_u32(input)?;
                WidgetKind::Scroll {
                    offset,
                    children: take_children(input, depth)?,
                }
            }
            KIND_CANVAS => {
                let width = take_u32(input)?;
                let height = take_u32(input)?;
                if width == 0
                    || height == 0
                    || width > MAX_CANVAS_DIMENSION
                    || height > MAX_CANVAS_DIMENSION
                {
                    return Err(UiError::Malformed("canvas dimensions out of range"));
                }
                let count = (width * height) as usize;
                let raw = take_slice(input, count * 3)?;
                let pixels = raw.as_chunks::<3>().0.to_vec();
                WidgetKind::Canvas {
                    buffer: Canvas {
                        width,
                        height,
                        pixels,
                    },
                }
            }
            _ => return Err(UiError::Malformed("unknown widget kind")),
        };
        Ok(Self { id, kind })
    }
}

const KIND_TEXT: u8 = 0;
const KIND_BUTTON: u8 = 1;
const KIND_INPUT: u8 = 2;
const KIND_CHECKBOX: u8 = 3;
const KIND_SLIDER: u8 = 4;
const KIND_LIST: u8 = 5;
const KIND_IMAGE: u8 = 6;
const KIND_TABS: u8 = 7;
const KIND_DIALOG: u8 = 8;
const KIND_MENU: u8 = 9;
const KIND_PROGRESS: u8 = 10;
const KIND_LINK: u8 = 11;
const KIND_SEPARATOR: u8 = 12;
const KIND_ROW: u8 = 13;
const KIND_COLUMN: u8 = 14;
const KIND_SCROLL: u8 = 15;
const KIND_CANVAS: u8 = 16;
const MAX_DEPTH: usize = 64;
const MAX_CANVAS_DIMENSION: u32 = 16_384;

fn push_str(out: &mut Vec<u8>, text: &str) {
    out.extend_from_slice(&(text.len() as u32).to_be_bytes());
    out.extend_from_slice(text.as_bytes());
}

fn push_str16(out: &mut Vec<u8>, text: &str) {
    out.extend_from_slice(&(text.len() as u16).to_be_bytes());
    out.extend_from_slice(text.as_bytes());
}

fn push_str_list(out: &mut Vec<u8>, items: &[String]) {
    out.extend_from_slice(&(items.len() as u32).to_be_bytes());
    for item in items {
        push_str(out, item);
    }
}

fn push_children(out: &mut Vec<u8>, children: &[Widget]) {
    out.extend_from_slice(&(children.len() as u32).to_be_bytes());
    for child in children {
        child.serialize(out);
    }
}

fn take_str(input: &mut &[u8]) -> Result<String> {
    let len = take_u32(input)? as usize;
    let raw = take_slice(input, len)?;
    String::from_utf8(raw.to_vec()).map_err(|_| UiError::Malformed("string is not UTF-8"))
}

fn take_str16(input: &mut &[u8]) -> Result<String> {
    let len = take_u16(input)? as usize;
    let raw = take_slice(input, len)?;
    String::from_utf8(raw.to_vec()).map_err(|_| UiError::Malformed("id is not UTF-8"))
}

fn take_str_list(input: &mut &[u8]) -> Result<Vec<String>> {
    let count = take_u32(input)? as usize;
    let mut items = Vec::with_capacity(count.min(1024));
    for _ in 0..count {
        items.push(take_str(input)?);
    }
    Ok(items)
}

fn take_children(input: &mut &[u8], depth: usize) -> Result<Vec<Widget>> {
    let count = take_u32(input)? as usize;
    let mut children = Vec::with_capacity(count.min(1024));
    for _ in 0..count {
        children.push(Widget::parse(input, depth + 1)?);
    }
    Ok(children)
}

fn take_bool(input: &mut &[u8]) -> Result<bool> {
    match take_u8(input)? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(UiError::Malformed("boolean is not 0 or 1")),
    }
}

fn take_i32(input: &mut &[u8]) -> Result<i32> {
    Ok(i32::from_be_bytes(take(input)?))
}

// -------------------------------------------------------------- раскладка

/// Раскладывает дерево по ширине: `id` → прямоугольник. Высота у виджетов
/// естественная ([`height_of`]); что не влезло по вертикали, обрежет рендер.
pub fn layout(root: &Widget, width: u32) -> HashMap<String, Rect> {
    let mut rects = HashMap::new();
    place(root, 0, 0, width, &mut rects);
    rects
}

fn row_widths(width: u32, count: usize) -> Vec<u32> {
    if count == 0 {
        return Vec::new();
    }
    let base = width / count as u32;
    let mut widths = vec![base; count];
    *widths.last_mut().expect("count > 0") += width % count as u32;
    widths
}

fn height_of(widget: &Widget, width: u32) -> u32 {
    match &widget.kind {
        WidgetKind::Text { .. }
        | WidgetKind::Button { .. }
        | WidgetKind::Input { .. }
        | WidgetKind::Checkbox { .. }
        | WidgetKind::Slider { .. }
        | WidgetKind::Progress { .. }
        | WidgetKind::Link { .. }
        | WidgetKind::Separator => 1,
        WidgetKind::List { items, .. } | WidgetKind::Menu { items, .. } => {
            (items.len().max(1)) as u32
        }
        WidgetKind::Image { height, .. } => u32::from((*height).max(1)),
        WidgetKind::Dialog { body, .. } => (body.lines().count().max(1) as u32) + 2,
        WidgetKind::Tabs {
            children, active, ..
        } => {
            1 + children
                .get(*active)
                .map_or(0, |child| height_of(child, width))
        }
        WidgetKind::Canvas { buffer } => buffer.height,
        WidgetKind::Row { children } => row_widths(width, children.len())
            .iter()
            .zip(children)
            .map(|(child_width, child)| height_of(child, *child_width))
            .max()
            .unwrap_or(0),
        WidgetKind::Column { children } | WidgetKind::Scroll { children, .. } => {
            children.iter().map(|child| height_of(child, width)).sum()
        }
    }
}

fn place(widget: &Widget, x: i32, y: i32, width: u32, rects: &mut HashMap<String, Rect>) {
    let height = height_of(widget, width);
    rects.insert(
        widget.id.clone(),
        Rect {
            x,
            y,
            w: width,
            h: height,
        },
    );
    match &widget.kind {
        WidgetKind::Column { children } => {
            let mut cy = y;
            for child in children {
                place(child, x, cy, width, rects);
                cy += height_of(child, width) as i32;
            }
        }
        WidgetKind::Row { children } => {
            let mut cx = x;
            for (child, child_width) in children.iter().zip(row_widths(width, children.len())) {
                place(child, cx, y, child_width, rects);
                cx += child_width as i32;
            }
        }
        // Высота Scroll в прототипе — по содержимому: прокручивается то,
        // что не влезло в экран, а не в окно заданной высоты.
        WidgetKind::Scroll { offset, children } => {
            let mut cy = y - i32::try_from(*offset).unwrap_or(i32::MAX);
            for child in children {
                place(child, x, cy, width, rects);
                cy += height_of(child, width) as i32;
            }
        }
        WidgetKind::Tabs {
            children, active, ..
        } => {
            if let Some(child) = children.get(*active) {
                place(child, x, y + 1, width, rects);
            }
        }
        _ => {}
    }
}

/// Виджет под точкой: самый маленький прямоугольник, который её содержит
/// (контейнеры содержат детей, поэтому выигрывает лист).
pub fn hit_test(rects: &HashMap<String, Rect>, x: i32, y: i32) -> Option<String> {
    rects
        .iter()
        .filter(|(_, rect)| rect.contains(x, y))
        .min_by_key(|(_, rect)| rect.area())
        .map(|(id, _)| id.clone())
}

// -------------------------------------------------------------- экран

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Style {
    fg: Option<(u8, u8, u8)>,
    bg: Option<(u8, u8, u8)>,
    bold: bool,
    underline: bool,
    dim: bool,
}

impl Style {
    const PLAIN: Self = Self {
        fg: None,
        bg: None,
        bold: false,
        underline: false,
        dim: false,
    };

    fn fg(rgb: (u8, u8, u8)) -> Self {
        Self {
            fg: Some(rgb),
            ..Self::PLAIN
        }
    }

    /// Подсветка фокуса: тем же стилем, но на сером фоне.
    fn focused(self) -> Self {
        Self {
            bg: self.bg.or(Some((70, 70, 70))),
            ..self
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Cell {
    ch: char,
    style: Style,
}

/// Клеточный экран: рендер сначала сюда, потом в ANSI одним проходом.
pub struct Screen {
    width: usize,
    height: usize,
    cells: Vec<Cell>,
}

impl Screen {
    pub fn new(width: u32, height: u32) -> Self {
        let width = width as usize;
        let height = height as usize;
        Self {
            width,
            height,
            cells: vec![
                Cell {
                    ch: ' ',
                    style: Style::PLAIN
                };
                width * height
            ],
        }
    }

    fn set(&mut self, x: i32, y: i32, ch: char, style: Style) {
        if x < 0 || y < 0 {
            return;
        }
        let (x, y) = (x as usize, y as usize);
        if x >= self.width || y >= self.height {
            return;
        }
        self.cells[y * self.width + x] = Cell { ch, style };
    }

    /// Пишет текст с обрезанием по `max_width` клеткам. Широкие символы
    /// (CJK) считаются одной клеткой — прототипная граница.
    fn text(&mut self, mut x: i32, y: i32, text: &str, style: Style, max_width: u32) {
        for (placed, c) in text.chars().enumerate() {
            if placed as u32 >= max_width || c == '\n' {
                break;
            }
            self.set(x, y, c, style);
            x += 1;
        }
    }

    fn fill(&mut self, x: i32, y: i32, w: u32, h: u32, ch: char, style: Style) {
        for dy in 0..h as i32 {
            for dx in 0..w as i32 {
                self.set(x + dx, y + dy, ch, style);
            }
        }
    }

    /// Кадр одной строкой ANSI: строки через `\r\n`, без хвостового перевода.
    pub fn to_frame(&self) -> String {
        let mut out = String::new();
        for row in 0..self.height {
            if row > 0 {
                out.push_str("\r\n");
            }
            let mut current = Style::PLAIN;
            let mut started = false;
            for cell in &self.cells[row * self.width..(row + 1) * self.width] {
                if !started || cell.style != current {
                    out.push_str("\x1b[0m");
                    if cell.style.bold {
                        out.push_str("\x1b[1m");
                    }
                    if cell.style.dim {
                        out.push_str("\x1b[2m");
                    }
                    if cell.style.underline {
                        out.push_str("\x1b[4m");
                    }
                    if let Some((r, g, b)) = cell.style.fg {
                        out.push_str(&format!("\x1b[38;2;{r};{g};{b}m"));
                    }
                    if let Some((r, g, b)) = cell.style.bg {
                        out.push_str(&format!("\x1b[48;2;{r};{g};{b}m"));
                    }
                    current = cell.style;
                    started = true;
                }
                out.push(cell.ch);
            }
            out.push_str("\x1b[0m");
        }
        out
    }

    /// Тот же кадр без стилей — для тестов и простых терминалов.
    pub fn to_plain(&self) -> String {
        let mut rows = Vec::with_capacity(self.height);
        for row in 0..self.height {
            let line: String = self.cells[row * self.width..(row + 1) * self.width]
                .iter()
                .map(|cell| cell.ch)
                .collect();
            rows.push(line.trim_end().to_owned());
        }
        rows.join("\n")
    }
}

// -------------------------------------------------------------- рендер

/// Рисует дерево в кадр `width`×`height`: раскладка хоста (§4.1), фокус —
/// `focus` id или `None`.
pub fn render(root: &Widget, width: u32, height: u32, focus: Option<&str>) -> String {
    let mut screen = Screen::new(width, height);
    let rects = layout(root, width);
    draw(&mut screen, root, &rects, focus);
    screen.to_frame()
}

fn draw(screen: &mut Screen, widget: &Widget, rects: &HashMap<String, Rect>, focus: Option<&str>) {
    let Some(rect) = rects.get(&widget.id).copied() else {
        return;
    };
    let focused = focus == Some(widget.id.as_str());
    let style = |base: Style| if focused { base.focused() } else { base };
    match &widget.kind {
        WidgetKind::Text { text } => {
            screen.text(rect.x, rect.y, text, Style::PLAIN, rect.w);
        }
        WidgetKind::Button { label, enabled } => {
            let base = if *enabled {
                Style {
                    bold: true,
                    ..Style::PLAIN
                }
            } else {
                Style {
                    dim: true,
                    ..Style::PLAIN
                }
            };
            let shown = format!("[ {label} ]");
            screen.text(rect.x, rect.y, &shown, style(base), rect.w);
        }
        WidgetKind::Input { value, placeholder } => {
            if value.is_empty() {
                let base = Style {
                    dim: true,
                    ..Style::PLAIN
                };
                screen.text(rect.x, rect.y, placeholder, style(base), rect.w);
            } else {
                screen.text(rect.x, rect.y, value, style(Style::PLAIN), rect.w);
                if focused {
                    let at = rect.x + value.chars().count() as i32;
                    screen.set(at, rect.y, '█', Style::fg((200, 200, 200)));
                }
            }
        }
        WidgetKind::Checkbox { label, checked } => {
            let shown = format!("[{}] {label}", if *checked { 'x' } else { ' ' });
            let base = Style {
                bold: *checked,
                ..Style::PLAIN
            };
            screen.text(rect.x, rect.y, &shown, style(base), rect.w);
        }
        WidgetKind::Slider {
            label,
            min,
            max,
            value,
        } => {
            draw_bar(
                screen,
                &rect,
                label,
                i64::from(*value),
                i64::from(*min),
                i64::from(*max),
                focused,
            );
        }
        WidgetKind::Progress { label, value, max } => {
            draw_bar(
                screen,
                &rect,
                label,
                i64::from(*value),
                0,
                i64::from(*max),
                focused,
            );
        }
        WidgetKind::List { items, selected } => {
            for (at, item) in items.iter().enumerate().take(rect.h as usize) {
                let marker = if at == *selected { "▸ " } else { "  " };
                let base = Style {
                    bold: at == *selected,
                    ..Style::PLAIN
                };
                screen.text(
                    rect.x,
                    rect.y + at as i32,
                    &format!("{marker}{item}"),
                    style(base),
                    rect.w,
                );
            }
        }
        WidgetKind::Menu { items, selected } => {
            for (at, item) in items.iter().enumerate().take(rect.h as usize) {
                let marker = if at == *selected { "> " } else { "  " };
                let base = Style {
                    bold: at == *selected,
                    ..Style::PLAIN
                };
                screen.text(
                    rect.x,
                    rect.y + at as i32,
                    &format!("{marker}{item}"),
                    style(base),
                    rect.w,
                );
            }
        }
        WidgetKind::Image { alt, .. } => {
            draw_box(screen, &rect, None, Style::PLAIN);
            if rect.h >= 3 && rect.w >= 2 {
                let mid = rect.y + (rect.h as i32) / 2;
                let text_w = rect.w.saturating_sub(2);
                let shown: String = alt.chars().take(text_w as usize).collect();
                let start =
                    rect.x + 1 + ((text_w.saturating_sub(shown.chars().count() as u32)) / 2) as i32;
                screen.text(start, mid, &shown, Style::PLAIN, text_w);
            }
        }
        WidgetKind::Dialog { title, body } => {
            draw_box(screen, &rect, Some(title), style(Style::PLAIN));
            for (at, line) in body.lines().enumerate() {
                let y = rect.y + 1 + at as i32;
                if (y - rect.y) as u32 >= rect.h.saturating_sub(1) {
                    break;
                }
                screen.text(rect.x + 1, y, line, Style::PLAIN, rect.w.saturating_sub(2));
            }
        }
        WidgetKind::Tabs {
            labels,
            active,
            children,
        } => {
            let mut cx = rect.x;
            for (at, label) in labels.iter().enumerate() {
                let base = Style {
                    bold: at == *active,
                    underline: at == *active,
                    ..Style::PLAIN
                };
                screen.text(cx, rect.y, label, style(base), rect.w);
                cx += label.chars().count() as i32 + 3;
                if cx >= rect.x + rect.w as i32 {
                    break;
                }
            }
            if let Some(child) = children.get(*active) {
                draw(screen, child, rects, focus);
            }
        }
        WidgetKind::Link { label, url } => {
            let base = Style {
                underline: true,
                ..Style::PLAIN
            };
            screen.text(rect.x, rect.y, label, style(base), rect.w);
            let after = rect.x + label.chars().count() as i32 + 1;
            if after < rect.x + rect.w as i32 {
                let dim = Style {
                    dim: true,
                    ..Style::PLAIN
                };
                screen.text(
                    after,
                    rect.y,
                    url,
                    dim,
                    rect.w.saturating_sub((after - rect.x) as u32),
                );
            }
        }
        WidgetKind::Separator => {
            screen.fill(rect.x, rect.y, rect.w, 1, '─', Style::PLAIN);
        }
        WidgetKind::Canvas { buffer } => {
            for py in 0..buffer.height.min(rect.h) {
                for px in 0..buffer.width.min(rect.w) {
                    if let Some(rgb) = buffer.pixel(px, py) {
                        screen.set(
                            rect.x + px as i32,
                            rect.y + py as i32,
                            '█',
                            Style::fg((rgb[0], rgb[1], rgb[2])),
                        );
                    }
                }
            }
        }
        WidgetKind::Row { children } | WidgetKind::Column { children } => {
            for child in children {
                draw(screen, child, rects, focus);
            }
        }
        WidgetKind::Scroll { children, .. } => {
            for child in children {
                draw(screen, child, rects, focus);
            }
        }
    }
}

fn draw_bar(
    screen: &mut Screen,
    rect: &Rect,
    label: &str,
    value: i64,
    min: i64,
    max: i64,
    focused: bool,
) {
    let base = if focused {
        Style::PLAIN.focused()
    } else {
        Style::PLAIN
    };
    screen.text(rect.x, rect.y, label, base, rect.w);
    let after_label = rect.x + label.chars().count() as i32 + 1;
    let span = (max - min).max(1);
    let frac = ((value - min).clamp(0, span)) as f64 / span as f64;
    let tail = format!(" {}", value.clamp(min, max));
    let bar_w = rect
        .w
        .saturating_sub((after_label - rect.x) as u32)
        .saturating_sub(tail.chars().count() as u32);
    let filled = (frac * f64::from(bar_w)).round() as u32;
    let bar: String = std::iter::repeat_n('█', filled as usize)
        .chain(std::iter::repeat_n('░', (bar_w - filled) as usize))
        .collect();
    screen.text(after_label, rect.y, &bar, base, bar_w);
    screen.text(after_label + bar_w as i32, rect.y, &tail, base, rect.w);
}

fn draw_box(screen: &mut Screen, rect: &Rect, title: Option<&str>, style: Style) {
    if rect.w == 0 || rect.h == 0 {
        return;
    }
    let right = rect.x + rect.w as i32 - 1;
    let bottom = rect.y + rect.h as i32 - 1;
    screen.set(rect.x, rect.y, '┌', style);
    screen.set(right, rect.y, '┐', style);
    screen.set(rect.x, bottom, '└', style);
    screen.set(right, bottom, '┘', style);
    for x in rect.x + 1..right {
        screen.set(x, rect.y, '─', style);
        screen.set(x, bottom, '─', style);
    }
    for y in rect.y + 1..bottom {
        screen.set(rect.x, y, '│', style);
        screen.set(right, y, '│', style);
    }
    if let Some(title) = title {
        screen.text(
            rect.x + 2,
            rect.y,
            &format!(" {title} "),
            style,
            rect.w.saturating_sub(2),
        );
    }
}

// -------------------------------------------------------------- события

/// Что приложение может получить от хоста. Печать в фокусе идёт
/// `Key`/`Backspace`, мышь превращается в `Select`/`Click` хостом
/// (клик сначала переводит фокус на виджет — это дело цикла приложения).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UiEvent {
    Click,
    Key(char),
    Backspace,
    Enter,
    ArrowUp,
    ArrowDown,
    ArrowLeft,
    ArrowRight,
    /// Выбор пункта списка/меню/вкладки по индексу.
    Select(usize),
}

/// Что хост сообщает приложению после события.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UiAction {
    /// Активация кнопки, ссылки, пункта или чекбокса.
    Activated(String),
    /// Ввод в поле завершён клавишей Enter: id и значение.
    Submitted(String, String),
}

/// Применяет событие к виджету `id`: меняет его состояние и, где уместно,
/// возвращает действие приложению.
pub fn dispatch(root: &mut Widget, id: &str, event: &UiEvent) -> Option<UiAction> {
    let widget = Widget::find_mut(root, id)?;
    match (&mut widget.kind, event) {
        (WidgetKind::Button { enabled, .. }, UiEvent::Click | UiEvent::Enter) if *enabled => {
            Some(UiAction::Activated(id.to_owned()))
        }
        (WidgetKind::Link { .. }, UiEvent::Click | UiEvent::Enter) => {
            Some(UiAction::Activated(id.to_owned()))
        }
        (WidgetKind::Checkbox { checked, .. }, UiEvent::Click | UiEvent::Enter) => {
            *checked = !*checked;
            Some(UiAction::Activated(id.to_owned()))
        }
        (WidgetKind::Input { value, .. }, UiEvent::Key(c)) if !c.is_control() => {
            value.push(*c);
            None
        }
        (WidgetKind::Input { value, .. }, UiEvent::Backspace) => {
            value.pop();
            None
        }
        (WidgetKind::Input { value, .. }, UiEvent::Enter) => {
            Some(UiAction::Submitted(id.to_owned(), value.clone()))
        }
        (
            WidgetKind::Slider {
                value, min, max, ..
            },
            UiEvent::ArrowLeft,
        ) => {
            *value = (*value - 1).clamp(*min, *max);
            None
        }
        (
            WidgetKind::Slider {
                value, min, max, ..
            },
            UiEvent::ArrowRight,
        ) => {
            *value = (*value + 1).clamp(*min, *max);
            None
        }
        (
            WidgetKind::List { items, selected } | WidgetKind::Menu { items, selected },
            UiEvent::ArrowDown,
        ) => {
            if !items.is_empty() {
                *selected = (*selected + 1).min(items.len() - 1);
            }
            None
        }
        (
            WidgetKind::List { items, selected } | WidgetKind::Menu { items, selected },
            UiEvent::ArrowUp,
        ) => {
            let _ = items;
            *selected = selected.saturating_sub(1);
            None
        }
        (
            WidgetKind::List { items, selected } | WidgetKind::Menu { items, selected },
            UiEvent::Select(at),
        ) => {
            if *at < items.len() {
                *selected = *at;
            }
            None
        }
        (WidgetKind::List { .. } | WidgetKind::Menu { .. }, UiEvent::Enter) => {
            Some(UiAction::Activated(id.to_owned()))
        }
        (WidgetKind::Tabs { labels, active, .. }, UiEvent::ArrowRight) => {
            if !labels.is_empty() {
                *active = (*active + 1) % labels.len();
            }
            None
        }
        (WidgetKind::Tabs { labels, active, .. }, UiEvent::ArrowLeft) => {
            if !labels.is_empty() {
                *active = if *active == 0 {
                    labels.len() - 1
                } else {
                    *active - 1
                };
            }
            None
        }
        (WidgetKind::Tabs { labels, active, .. }, UiEvent::Select(at)) => {
            if *at < labels.len() {
                *active = *at;
            }
            None
        }
        _ => None,
    }
}

/// Демо-дерево для `zero-node ui`: каждое виджетное семейство одним взглядом.
pub fn demo() -> Widget {
    let mut art = Canvas::new(16, 4, Some((64, 64))).expect("demo limit");
    for y in 0..4u32 {
        for x in 0..16u32 {
            let on = (x + y) % 4 == 0;
            let _ = art.set_pixel(x, y, if on { [220, 160, 40] } else { [30, 30, 60] });
        }
    }
    Widget::column(
        "root",
        vec![
            Widget::text("title", "zero-ui: дерево виджетов"),
            Widget::text("counter-text", "Счёт: 0"),
            Widget::row(
                "row1",
                vec![
                    Widget::button("counter", "Кнопка +1", true),
                    Widget::checkbox("agree", "Согласен", false),
                    Widget::button("disabled", "Недоступна", false),
                ],
            ),
            Widget::input("name", "Ваше имя"),
            Widget::slider("level", "Уровень", 0, 10, 3),
            Widget::list("pages", &["/главная", "/статьи", "/протокол"]),
            Widget::row(
                "row2",
                vec![
                    Widget::progress("load", "Загрузка", 30, 100),
                    Widget::link("site", "SPEC", "zero://spec"),
                ],
            ),
            Widget::canvas("art", art),
            Widget::separator("sep"),
            Widget::text("hint", "Tab — фокус · Enter — действие · Ctrl+C — выход"),
        ],
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn everything_tree() -> Widget {
        let mut canvas = Canvas::new(2, 2, Some((10, 10))).unwrap();
        canvas.fill([9, 8, 7]);
        Widget::column(
            "root",
            vec![
                Widget::text("t", "текст"),
                Widget::button("b", "Ок", true),
                Widget::input("i", "подсказка"),
                Widget::checkbox("c", "флажок", true),
                Widget::slider("s", "громкость", 0, 11, 5),
                Widget::list("l", &["один", "два"]),
                Widget::image("img", "альт", 12, 3),
                Widget::tabs(
                    "tabs",
                    &["А", "Б"],
                    vec![Widget::text("ta", "первая"), Widget::text("tb", "вторая")],
                ),
                Widget::dialog("d", "Диалог", "тело\nвторая строка"),
                Widget::menu("m", &["файл", "правка"]),
                Widget::progress("p", "дело", 1, 4),
                Widget::link("k", "ссылка", "zero://x"),
                Widget::separator("sep"),
                Widget::canvas("cv", canvas),
                Widget::row(
                    "row",
                    vec![Widget::text("r1", "x"), Widget::text("r2", "y")],
                ),
                Widget::scroll("sc", 1, vec![Widget::text("s1", "прокрутка")]),
            ],
        )
    }

    #[test]
    fn tree_roundtrips_through_bytes() {
        let tree = everything_tree();
        let restored = Widget::from_bytes(&tree.to_bytes()).unwrap();
        assert_eq!(restored, tree);
    }

    #[test]
    fn duplicate_ids_are_rejected() {
        let tree = Widget::column("root", vec![Widget::text("x", "1"), Widget::text("x", "2")]);
        assert_eq!(
            tree.validate().unwrap_err(),
            UiError::DuplicateId("x".into())
        );
        assert!(Widget::from_bytes(&tree.to_bytes()).is_err());
    }

    #[test]
    fn damaged_bytes_are_rejected() {
        let mut bytes = everything_tree().to_bytes();
        assert!(Widget::from_bytes(&bytes[..bytes.len() / 2]).is_err());
        bytes.push(0);
        assert!(Widget::from_bytes(&bytes).is_err());
        assert!(Widget::from_bytes(&[2, 0, b'x', 99]).is_err());
    }

    #[test]
    fn column_layout_stacks_children() {
        let tree = Widget::column(
            "root",
            vec![
                Widget::text("a", "1"),
                Widget::text("b", "2"),
                Widget::list("l", &["x", "y", "z"]),
            ],
        );
        let rects = layout(&tree, 40);
        assert_eq!(
            rects["a"],
            Rect {
                x: 0,
                y: 0,
                w: 40,
                h: 1
            }
        );
        assert_eq!(rects["b"].y, 1);
        assert_eq!(
            rects["l"],
            Rect {
                x: 0,
                y: 2,
                w: 40,
                h: 3
            }
        );
    }

    #[test]
    fn row_layout_shares_width() {
        let tree = Widget::row("root", vec![Widget::text("a", "1"), Widget::text("b", "2")]);
        let rects = layout(&tree, 41);
        assert_eq!(rects["a"].w, 20);
        assert_eq!(rects["b"].x, 20);
        assert_eq!(rects["b"].w, 21);
    }

    #[test]
    fn hit_test_picks_the_smallest_rect() {
        let tree = Widget::column(
            "root",
            vec![Widget::text("a", "1"), Widget::button("b", "Ок", true)],
        );
        let rects = layout(&tree, 20);
        assert_eq!(hit_test(&rects, 3, 1), Some("b".into()));
        assert_eq!(hit_test(&rects, 3, 0), Some("a".into()));
        assert_eq!(hit_test(&rects, 3, 5), None);
    }

    #[test]
    fn input_editing_and_submit() {
        let mut tree = Widget::input("name", "имя");
        assert_eq!(dispatch(&mut tree, "name", &UiEvent::Key('а')), None);
        assert_eq!(dispatch(&mut tree, "name", &UiEvent::Key('б')), None);
        assert_eq!(dispatch(&mut tree, "name", &UiEvent::Backspace), None);
        assert_eq!(
            dispatch(&mut tree, "name", &UiEvent::Enter),
            Some(UiAction::Submitted("name".into(), "а".into()))
        );
    }

    #[test]
    fn button_and_checkbox_dispatch() {
        let mut tree = Widget::column(
            "root",
            vec![
                Widget::button("on", "Ок", true),
                Widget::button("off", "Нет", false),
                Widget::checkbox("c", "флажок", false),
            ],
        );
        assert_eq!(
            dispatch(&mut tree, "on", &UiEvent::Click),
            Some(UiAction::Activated("on".into()))
        );
        assert_eq!(dispatch(&mut tree, "off", &UiEvent::Click), None);
        assert_eq!(
            dispatch(&mut tree, "c", &UiEvent::Enter),
            Some(UiAction::Activated("c".into()))
        );
        let WidgetKind::Checkbox { checked, .. } = &Widget::find_mut(&mut tree, "c").unwrap().kind
        else {
            panic!("kind changed");
        };
        assert!(*checked);
    }

    #[test]
    fn slider_and_list_navigation() {
        let mut tree = Widget::column(
            "root",
            vec![
                Widget::slider("s", "громкость", 0, 2, 2),
                Widget::list("l", &["a", "b", "c"]),
            ],
        );
        dispatch(&mut tree, "s", &UiEvent::ArrowRight);
        let WidgetKind::Slider { value, .. } = &Widget::find_mut(&mut tree, "s").unwrap().kind
        else {
            panic!("kind changed");
        };
        assert_eq!(*value, 2);
        dispatch(&mut tree, "s", &UiEvent::ArrowLeft);
        dispatch(&mut tree, "l", &UiEvent::ArrowDown);
        dispatch(&mut tree, "l", &UiEvent::ArrowDown);
        dispatch(&mut tree, "l", &UiEvent::Select(0));
        let WidgetKind::List { selected, .. } = &Widget::find_mut(&mut tree, "l").unwrap().kind
        else {
            panic!("kind changed");
        };
        assert_eq!(*selected, 0);
    }

    #[test]
    fn canvas_respects_the_capability_limit() {
        assert_eq!(Canvas::new(4, 4, None).unwrap_err(), UiError::Denied);
        assert!(matches!(
            Canvas::new(100, 4, Some((50, 50))).unwrap_err(),
            UiError::CanvasTooLarge
        ));
        let mut canvas = Canvas::new(2, 1, Some((50, 50))).unwrap();
        canvas.set_pixel(1, 0, [1, 2, 3]).unwrap();
        assert_eq!(canvas.pixel(1, 0), Some([1, 2, 3]));
        assert_eq!(
            canvas.set_pixel(2, 0, [0, 0, 0]).unwrap_err(),
            UiError::OutOfBounds
        );
    }

    #[test]
    fn render_shows_widgets_and_reacts_to_state() {
        let mut tree = demo();
        let mut screen = Screen::new(48, 16);
        let rects = layout(&tree, 48);
        draw(&mut screen, &tree, &rects, Some("counter"));
        let plain = screen.to_plain();
        assert!(plain.contains("Кнопка +1"), "{plain}");
        assert!(plain.contains("[ ] Согласен"), "{plain}");
        assert!(plain.contains("/главная"), "{plain}");
        assert!(plain.contains("Ваше имя"), "{plain}");

        dispatch(&mut tree, "agree", &UiEvent::Click);
        let frame = render(&tree, 48, 16, Some("counter"));
        assert!(frame.contains("[x] Согласен"), "{frame:?}");
        assert!(frame.contains("\x1b["), "frame must carry ANSI styles");
    }

    #[test]
    fn focus_order_skips_the_disabled() {
        let tree = demo();
        let mut order = Vec::new();
        tree.focus_order(&mut order);
        assert!(order.contains(&"counter".to_owned()));
        assert!(!order.contains(&"disabled".to_owned()));
        assert!(!order.contains(&"title".to_owned()));
    }
}
