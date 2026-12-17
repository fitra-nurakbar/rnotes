use std::fs;
use std::path::Path;
use std::process::Command;

use serde::{Deserialize, Serialize};

use crate::error::AppResult;
use crate::storage::paths::resolve_config_path;

pub const MIN_FONT_SIZE: i32 = 12;
pub const MAX_FONT_SIZE: i32 = 22;
pub const DEFAULT_FONT_SIZE: i32 = 14;
pub const MIN_SIDEBAR_WIDTH: i32 = 105;
pub const MAX_SIDEBAR_WIDTH: i32 = 2400;
pub const MIN_NOTE_LIST_WIDTH: i32 = 120;
pub const MAX_NOTE_LIST_WIDTH: i32 = 2400;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct AppConfig {
    pub dark_mode: bool,
    /// `"dark-charcoal"` | `"clean-light"` | `"midnight"` | `"solarized-dark"` | `"titanium"` | `"system"`
    pub theme_preset: String,
    pub font_size: i32,
    pub editor_mode: String,
    pub sort_mode: String,
    pub sort_ascending: bool,
    pub compact_list: bool,
    pub focus_mode: bool,
    pub sidebar_collapsed: bool,
    pub sidebar_width: i32,
    pub note_list_width: i32,
    pub include_subtags: bool,
    /// Auto-lock timeout in minutes (`0` = disabled, `1`, `5`, `15`, `30`).
    pub auto_lock_minutes: u32,
    /// `"off"` | `"daily"` | `"weekly"`
    pub auto_backup_schedule: String,
    pub last_auto_backup_ms: i64,
    pub max_backup_snapshots: usize,
    // NoteList View, Filter & New Note Defaults (Preferences Popover)
    pub show_note_preview: bool,
    pub show_note_date: bool,
    pub show_note_tags: bool,
    pub show_note_icon: bool,
    pub show_pinned: bool,
    pub show_protected: bool,
    pub show_archived: bool,
    pub show_trashed: bool,
    pub default_note_kind: String,
    pub default_title_format: String,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            dark_mode: false,
            theme_preset: "clean-light".to_string(),
            font_size: DEFAULT_FONT_SIZE,
            editor_mode: "edit".to_string(),
            sort_mode: "updated".to_string(),
            sort_ascending: false,
            compact_list: false,
            focus_mode: false,
            sidebar_collapsed: false,
            sidebar_width: 216,
            note_list_width: 310,
            include_subtags: true,
            auto_lock_minutes: 5,
            auto_backup_schedule: "daily".to_string(),
            last_auto_backup_ms: 0,
            max_backup_snapshots: 10,
            show_note_preview: true,
            show_note_date: true,
            show_note_tags: true,
            show_note_icon: true,
            show_pinned: true,
            show_protected: true,
            show_archived: false,
            show_trashed: false,
            default_note_kind: "markdown".to_string(),
            default_title_format: "datetime".to_string(),
        }
    }
}

impl AppConfig {
    pub fn clamped(mut self) -> Self {
        self.font_size = self.font_size.clamp(MIN_FONT_SIZE, MAX_FONT_SIZE);
        self.sidebar_width = self
            .sidebar_width
            .clamp(MIN_SIDEBAR_WIDTH, MAX_SIDEBAR_WIDTH);
        self.note_list_width = self
            .note_list_width
            .clamp(MIN_NOTE_LIST_WIDTH, MAX_NOTE_LIST_WIDTH);
        if self.max_backup_snapshots == 0 {
            self.max_backup_snapshots = 10;
        }
        if self.theme_preset.is_empty() {
            self.theme_preset = if self.dark_mode {
                "dark-charcoal".to_string()
            } else {
                "clean-light".to_string()
            };
        }
        self
    }

    /// Resolves the effective theme palette ID (`0..=4`) accounting for `"system"` Linux detection.
    pub fn effective_palette_index(&self) -> i32 {
        match self.theme_preset.as_str() {
            "clean-light" => 1,
            "midnight" => 2,
            "solarized-dark" => 3,
            "titanium" => 4,
            "system" => {
                if detect_linux_prefers_dark() {
                    0
                } else {
                    1
                }
            }
            _ => 0, // dark-charcoal
        }
    }

    pub fn load_or_default() -> Self {
        let Ok(path) = resolve_config_path() else {
            return Self::default();
        };
        Self::load_from_path(&path).unwrap_or_default()
    }

    pub fn load_from_path(path: &Path) -> AppResult<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(path)?;
        let parsed: Self = toml::from_str(&raw)?;
        Ok(parsed.clamped())
    }

    pub fn save(&self) -> AppResult<()> {
        let path = resolve_config_path()?;
        self.save_to_path(&path)
    }

    pub fn save_to_path(&self, path: &Path) -> AppResult<()> {
        let content = toml::to_string_pretty(&self.clone().clamped())?;
        fs::write(path, content)?;
        Ok(())
    }
}

/// Queries GNOME / XDG color-scheme preference on Linux with a fast fallback.
pub fn detect_linux_prefers_dark() -> bool {
    if let Ok(output) = Command::new("gsettings")
        .args(["get", "org.gnome.desktop.interface", "color-scheme"])
        .output()
        && output.status.success()
    {
        let stdout = String::from_utf8_lossy(&output.stdout).to_lowercase();
        if stdout.contains("prefer-light") {
            return false;
        }
        if stdout.contains("prefer-dark") {
            return true;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serializes_and_clamps_toml_config() {
        let raw = r#"
            dark_mode = false
            theme_preset = "midnight"
            font_size = 42
            sidebar_width = 5000
            editor_mode = "preview"
        "#;
        let parsed: AppConfig = toml::from_str(raw).unwrap();
        let clamped = parsed.clamped();
        assert!(!clamped.dark_mode);
        assert_eq!(clamped.theme_preset, "midnight");
        assert_eq!(clamped.effective_palette_index(), 2);
        assert_eq!(clamped.font_size, MAX_FONT_SIZE);
        assert_eq!(clamped.sidebar_width, MAX_SIDEBAR_WIDTH);
        assert_eq!(clamped.editor_mode, "preview");
        assert_eq!(clamped.sort_mode, "updated");
        assert!(clamped.show_note_preview);
        assert!(clamped.show_note_date);
        assert!(clamped.show_note_tags);
        assert!(clamped.show_note_icon);
        assert!(clamped.show_pinned);
        assert!(clamped.show_protected);
        assert!(!clamped.show_archived);
        assert!(!clamped.show_trashed);
        assert_eq!(clamped.default_note_kind, "markdown");
        assert_eq!(clamped.default_title_format, "datetime");
    }
}
