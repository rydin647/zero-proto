// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 rydin647

//! `zero-node ui`: интерактивный просмотр демо-дерева ZeroUI в терминале.
//!
//! Цикл хоста §4.1: рендер дерева → события → `dispatch` → снова рендер.
//! Tab — фокус, Enter/Space — действие, стрелки — навигация, печать
//! печатается в сфокусированный Input, клик мыши сначала переводит фокус.
//! Ctrl+C или Esc — выход.

use std::error::Error;
use std::io::{self, Write};

use crossterm::{
    cursor,
    event::{self, Event, KeyCode, KeyEventKind, KeyModifiers, MouseButton, MouseEventKind},
    execute,
    terminal::{self, EnterAlternateScreen, LeaveAlternateScreen},
};
use zero_proto::ui::{self, UiAction, UiEvent, Widget};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

pub fn run() -> Result<()> {
    let mut stdout = io::stdout();
    terminal::enable_raw_mode()?;
    execute!(
        stdout,
        EnterAlternateScreen,
        crossterm::event::EnableMouseCapture,
        cursor::Hide
    )?;
    let outcome = run_loop(&mut stdout);
    execute!(
        stdout,
        crossterm::event::DisableMouseCapture,
        LeaveAlternateScreen,
        cursor::Show
    )?;
    terminal::disable_raw_mode()?;
    outcome
}

fn run_loop(stdout: &mut io::Stdout) -> Result<()> {
    let mut tree = ui::demo();
    let mut order = Vec::new();
    tree.focus_order(&mut order);
    let mut focus_pos = 0usize;
    let mut counter: u32 = 0;

    loop {
        let (cols, rows) = terminal::size()?;
        let (cols, rows) = (cols.max(1), rows.max(1));
        let focus = order.get(focus_pos).cloned().unwrap_or_default();
        let frame = ui::render(&tree, u32::from(cols), u32::from(rows), Some(&focus));
        write!(stdout, "\x1b[H{frame}")?;
        stdout.flush()?;

        let action = match event::read()? {
            Event::Key(key) if key.kind == KeyEventKind::Press => {
                if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
                    break;
                }
                match key.code {
                    KeyCode::Esc => break,
                    KeyCode::Tab => {
                        if !order.is_empty() {
                            focus_pos = (focus_pos + 1) % order.len();
                        }
                        None
                    }
                    KeyCode::BackTab => {
                        if !order.is_empty() {
                            focus_pos = (focus_pos + order.len() - 1) % order.len();
                        }
                        None
                    }
                    KeyCode::Enter => ui::dispatch(&mut tree, &focus, &UiEvent::Enter),
                    KeyCode::Backspace => ui::dispatch(&mut tree, &focus, &UiEvent::Backspace),
                    KeyCode::Up => ui::dispatch(&mut tree, &focus, &UiEvent::ArrowUp),
                    KeyCode::Down => ui::dispatch(&mut tree, &focus, &UiEvent::ArrowDown),
                    KeyCode::Left => ui::dispatch(&mut tree, &focus, &UiEvent::ArrowLeft),
                    KeyCode::Right => ui::dispatch(&mut tree, &focus, &UiEvent::ArrowRight),
                    KeyCode::Char(' ') => ui::dispatch(&mut tree, &focus, &UiEvent::Enter)
                        .or_else(|| ui::dispatch(&mut tree, &focus, &UiEvent::Key(' '))),
                    KeyCode::Char(c) if !c.is_control() => {
                        ui::dispatch(&mut tree, &focus, &UiEvent::Key(c))
                    }
                    _ => None,
                }
            }
            Event::Mouse(mouse) if mouse.kind == MouseEventKind::Down(MouseButton::Left) => {
                let rects = ui::layout(&tree, u32::from(cols));
                match ui::hit_test(&rects, i32::from(mouse.column), i32::from(mouse.row)) {
                    Some(id) => {
                        if let Some(at) = order.iter().position(|known| *known == id) {
                            focus_pos = at;
                        }
                        ui::dispatch(&mut tree, &id, &UiEvent::Click)
                    }
                    None => None,
                }
            }
            _ => None,
        };

        match action {
            Some(UiAction::Activated(id)) if id == "counter" => {
                counter += 1;
                set_text(&mut tree, "counter-text", &format!("Счёт: {counter}"));
            }
            Some(UiAction::Activated(id)) => {
                set_text(&mut tree, "hint", &format!("Активировано: {id}"));
            }
            Some(UiAction::Submitted(id, value)) => {
                set_text(&mut tree, "hint", &format!("{id}: {value}"));
            }
            None => {}
        }
    }
    Ok(())
}

fn set_text(tree: &mut Widget, id: &str, text: &str) {
    if let Some(widget) = Widget::find_mut(tree, id) {
        if let ui::WidgetKind::Text { text: slot } = &mut widget.kind {
            *slot = text.to_owned();
        }
    }
}
