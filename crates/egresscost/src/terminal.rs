//! Terminal setup and the interactive loop.
//!
//! The terminal is put into raw mode and an alternate screen, which must be
//! undone on every exit path including a panic. A tool that leaves a shell
//! unusable after a crash is not a tool anyone runs on a production host
//! twice.

use std::io::Stdout;
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result};
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use egresscost_collect::Collector;
use egresscost_core::Aggregator;
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;

use crate::app;
use crate::cli::Common;
use crate::report;
use crate::setup::{self, Setup};
use crate::tui::{Action, Key, UiState};

/// Restores the terminal when it goes out of scope, whatever the reason.
struct Guard;

impl Guard {
    fn enter() -> Result<Self> {
        enable_raw_mode().context("putting the terminal into raw mode")?;
        crossterm::execute!(std::io::stdout(), EnterAlternateScreen)
            .context("switching to the alternate screen")?;

        // A panic inside the draw loop would otherwise leave the shell in raw
        // mode with no echo, and the backtrace invisible.
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            Self::restore();
            previous(info);
        }));

        Ok(Self)
    }

    fn restore() {
        let _ = disable_raw_mode();
        let _ = crossterm::execute!(std::io::stdout(), LeaveAlternateScreen);
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        Self::restore();
    }
}

/// Translates a terminal key event into the view's own key type.
///
/// Returns `None` for anything the view does not act on, including key
/// *releases*: on Windows and in some terminals every press arrives twice, and
/// acting on both would move the selection two rows per keystroke.
#[must_use]
pub fn translate(event: KeyEvent) -> Option<Key> {
    if event.kind != KeyEventKind::Press {
        return None;
    }
    // Ctrl-C must quit even though 'c' is not otherwise a key we use.
    if event.modifiers.contains(KeyModifiers::CONTROL) {
        return match event.code {
            KeyCode::Char('c' | 'd') => Some(Key::Char('q')),
            _ => None,
        };
    }
    Some(match event.code {
        KeyCode::Char(c) => Key::Char(c),
        KeyCode::Up => Key::Up,
        KeyCode::Down => Key::Down,
        KeyCode::Left => Key::Left,
        KeyCode::Right => Key::Right,
        KeyCode::Enter => Key::Enter,
        KeyCode::Esc => Key::Esc,
        KeyCode::Backspace => Key::Backspace,
        KeyCode::Home => Key::Home,
        KeyCode::End => Key::End,
        KeyCode::PageUp => Key::PageUp,
        KeyCode::PageDown => Key::PageDown,
        _ => return None,
    })
}

/// Runs the interactive view until the user quits.
pub fn watch(mut collector: Box<dyn Collector>, setup: &Setup, common: &Common) -> Result<()> {
    let interval = setup::poll_interval(common.interval);
    let info = collector.info();
    let context = app::report_context(&info, setup);

    let _guard = Guard::enter()?;
    let mut terminal: Terminal<CrosstermBackend<Stdout>> =
        Terminal::new(CrosstermBackend::new(std::io::stdout()))
            .context("taking over the terminal")?;
    terminal.clear()?;

    let mut aggregator = Aggregator::new();
    let mut ui = UiState::new();
    let mut started = Instant::now();
    // Poll immediately on the first pass rather than waiting an interval for
    // the screen to show anything.
    let mut last_poll = Instant::now()
        .checked_sub(interval)
        .unwrap_or_else(Instant::now);
    let mut snapshot = None;
    // Whether a poll arrived since the last snapshot, or the grouping changed.
    let mut stale = true;
    let mut pivot_changed = false;

    loop {
        if last_poll.elapsed() >= interval {
            let poll = collector.poll().context("reading from the collector")?;
            app::absorb_poll(&mut aggregator, poll);
            last_poll = Instant::now();
            stale = true;
        }

        // Pricing every flow is the costly step, so it runs when something
        // changed, not on every wake-up. Freezing keeps the numbers still while
        // collection continues, so a row can be read without it moving
        // underneath the cursor; switching pivot still rebuilds the view.
        if (stale && !ui.is_frozen()) || pivot_changed {
            snapshot = None;
            pivot_changed = false;
        }
        let shown: &_ = snapshot.get_or_insert_with(|| {
            stale = false;
            // A replay reports the capture's own elapsed time; a live backend
            // has none of its own, and wall-clock since the last reset is right.
            let elapsed = collector
                .observed_duration()
                .unwrap_or_else(|| started.elapsed());
            app::take_snapshot(&aggregator, setup, &ui.pivot(), elapsed)
        });

        ui.prune(shown);
        terminal
            .draw(|frame| crate::tui::render(frame, shown, &setup.model, &context, &ui))
            .context("drawing the view")?;

        // Waking on the shorter of the two keeps key presses responsive without
        // polling the kernel faster than asked.
        let wait = interval
            .saturating_sub(last_poll.elapsed())
            .min(Duration::from_millis(100))
            .max(Duration::from_millis(10));

        if event::poll(wait).context("waiting for input")? {
            if let Event::Key(key) = event::read().context("reading input")? {
                if let Some(key) = translate(key) {
                    let grouping = ui.pivot_name();
                    match ui.on_key(key, shown) {
                        Action::Quit => break,
                        Action::Reset => {
                            aggregator.reset();
                            ui.reset();
                            started = Instant::now();
                            snapshot = None;
                            ui.status = Some("counters reset".into());
                        }
                        Action::Export => {
                            ui.status = Some(match export(shown, setup, &context) {
                                Ok(path) => format!("wrote {path}"),
                                Err(e) => format!("export failed: {e}"),
                            });
                        }
                        Action::None => {}
                    }
                    pivot_changed |= ui.pivot_name() != grouping;
                }
            }
        }
    }
    Ok(())
}

/// Writes a JSON snapshot next to the working directory.
///
/// Named by the capture length rather than the clock, so the file name says
/// what is in it and two exports from one session do not collide.
fn export(
    snapshot: &egresscost_core::Snapshot,
    setup: &Setup,
    context: &report::Context,
) -> Result<String> {
    let name = format!(
        "egresscost-{}-{}.json",
        crate::format::duration(snapshot.elapsed),
        snapshot.totals.bytes
    );
    let mut file = std::io::BufWriter::new(
        crate::app::create_private(std::path::Path::new(&name))
            .with_context(|| format!("creating {name}"))?,
    );
    report::write(
        &mut file,
        snapshot,
        &setup.model,
        context,
        crate::cli::ReportFormat::Json,
    )?;
    std::io::Write::flush(&mut file)?;
    Ok(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn press(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    #[test]
    fn ordinary_keys_translate() {
        assert_eq!(translate(press(KeyCode::Char('q'))), Some(Key::Char('q')));
        assert_eq!(translate(press(KeyCode::Down)), Some(Key::Down));
        assert_eq!(translate(press(KeyCode::Enter)), Some(Key::Enter));
        assert_eq!(translate(press(KeyCode::PageUp)), Some(Key::PageUp));
    }

    #[test]
    fn a_key_release_is_ignored() {
        // Some terminals report press and release for every keystroke. Acting
        // on both moves the selection two rows per press.
        let mut event = press(KeyCode::Down);
        event.kind = KeyEventKind::Release;
        assert_eq!(translate(event), None);

        let mut repeat = press(KeyCode::Down);
        repeat.kind = KeyEventKind::Repeat;
        assert_eq!(translate(repeat), None, "auto-repeat is the terminal's job");
    }

    #[test]
    fn ctrl_c_quits() {
        let event = KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL);
        assert_eq!(translate(event), Some(Key::Char('q')));
        let event = KeyEvent::new(KeyCode::Char('d'), KeyModifiers::CONTROL);
        assert_eq!(translate(event), Some(Key::Char('q')));
    }

    #[test]
    fn a_control_combination_we_do_not_use_is_ignored_not_taken_as_text() {
        // Ctrl-L must not be read as a bare 'l' and expand a row.
        let event = KeyEvent::new(KeyCode::Char('l'), KeyModifiers::CONTROL);
        assert_eq!(translate(event), None);
    }

    #[test]
    fn keys_the_view_does_not_use_are_ignored() {
        assert_eq!(translate(press(KeyCode::F(5))), None);
        assert_eq!(translate(press(KeyCode::Insert)), None);
        assert_eq!(translate(press(KeyCode::Tab)), None);
    }
}
