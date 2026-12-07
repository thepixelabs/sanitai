use ratatui::layout::{Constraint, Direction, Layout, Rect};

use crate::banner::BANNER_HEIGHT;

/// Split the terminal into three vertical zones for the main Menu screen:
///
/// ```text
/// ┌──────────────────────────┐
/// │   Nix + SanitAI banner   │  banner_area  (BANNER_HEIGHT rows)
/// ├──────────────────────────┤
/// │   Menu body              │  body_area    (remaining height)
/// ├──────────────────────────┤
/// │ keys │ last-scan         │  footer_area  (1 row)
/// └──────────────────────────┘
/// ```
pub fn main_layout(area: Rect) -> (Rect, Rect, Rect) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(BANNER_HEIGHT),
            Constraint::Min(1),
            Constraint::Length(1),
        ])
        .split(area);

    (chunks[0], chunks[1], chunks[2])
}

/// Split the terminal into two vertical zones for sub-screens (Results,
/// Settings, Redact, Scanning), each of which draws its own dedicated bottom
/// bar without a conflicting Menu footer beneath it.
pub fn subscreen_layout(area: Rect) -> (Rect, Rect) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(BANNER_HEIGHT), Constraint::Min(1)])
        .split(area);

    (chunks[0], chunks[1])
}
