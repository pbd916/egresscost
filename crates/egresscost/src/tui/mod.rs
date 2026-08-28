//! The interactive view.

pub mod state;
pub mod view;

pub use state::{Action, Key, UiState};
pub use view::render;
