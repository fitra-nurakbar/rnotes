use chrono::{Local, TimeZone};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::domain::editors::{SheetDoc, SuperDoc, TaskDoc, TotpDoc};
use crate::domain::tag::parse_tag_inputs;
use crate::services::markdown::count_task_items;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortField {
    Updated,
    Created,
    Title,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NoteSortOrder {
    pub field: SortField,
    pub ascending: bool,
}

#[cfg(test)]
impl NoteSortOrder {
    pub const TITLE_ASC: Self = Self {
        field: SortField::Title,
        ascending: true,
    };
}

pub fn sort_note_refs(notes: &mut [&Note], order: NoteSortOrder) {
    notes.sort_by(|a, b| {
        b.pinned.cmp(&a.pinned).then_with(|| {
            let cmp = match order.field {
                SortField::Updated => a.updated_at.cmp(&b.updated_at),
                SortField::Created => a.created_at.cmp(&b.created_at),
                SortField::Title => a
                    .display_title()
                    .to_lowercase()
                    .cmp(&b.display_title().to_lowercase()),
            };
            if order.ascending { cmp } else { cmp.reverse() }
        })
    });
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NoteType {
    Plain,
    Markdown,
    Code,
    Tasks,
    Super,
    Authenticator,
    Spreadsheet,
}

impl NoteType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Plain => "plain",
            Self::Markdown => "markdown",
            Self::Code => "code",
            Self::Tasks => "tasks",
            Self::Super => "super",
            Self::Authenticator => "authenticator",
            Self::Spreadsheet => "spreadsheet",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Plain => "Plain Text",
            Self::Markdown => "Markdown",
            Self::Code => "Code",
            Self::Tasks => "Tasks",
            Self::Super => "Super",
            Self::Authenticator => "Authenticator",
            Self::Spreadsheet => "Spreadsheet",
        }
    }

    pub fn from_db(value: &str) -> Self {
        match value.trim().to_lowercase().as_str() {
            "plain" => Self::Plain,
            "code" => Self::Code,
            "tasks" => Self::Tasks,
            "super" => Self::Super,
            "authenticator" | "totp" | "tokenvault" => Self::Authenticator,
            "spreadsheet" | "sheet" => Self::Spreadsheet,
            _ => Self::Markdown,
        }
    }

    pub fn sn_editor_identifier(self) -> &'static str {
        match self {
            Self::Plain => "org.standardnotes.plain-text",
            Self::Markdown => "org.standardnotes.simple-markdown-editor",
            Self::Code => "org.standardnotes.code-editor",
            Self::Tasks => "org.standardnotes.simple-task-editor",
            Self::Super => "com.standardnotes.super-editor",
            Self::Authenticator => "org.standardnotes.token-vault",
            Self::Spreadsheet => "org.standardnotes.standard-sheets",
        }
    }

    pub fn from_sn_identifier(ident: &str) -> Self {
        let lower = ident.to_lowercase();
        if lower.contains("plain") {
            Self::Plain
        } else if lower.contains("code") {
            Self::Code
        } else if lower.contains("task") || lower.contains("todo") {
            Self::Tasks
        } else if lower.contains("super") {
            Self::Super
        } else if lower.contains("token") || lower.contains("auth") {
            Self::Authenticator
        } else if lower.contains("sheet") {
            Self::Spreadsheet
        } else {
            Self::Markdown
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NoteRevision {
    pub id: String,
    pub note_id: String,
    pub title: String,
    pub content: String,
    pub note_type: NoteType,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttachmentMeta {
    pub id: String,
    pub note_id: String,
    pub filename: String,
    pub mime_type: String,
    pub byte_size: u64,
    pub storage_key: String,
    pub sha256: String,
    pub created_at: i64,
}

#[derive(Debug, Clone)]
pub struct Note {
    pub id: String,
    pub title: String,
    pub content: String,
    pub note_type: NoteType,
    pub code_lang: String,
    pub pinned: bool,
    pub starred: bool,
    pub archived: bool,
    pub trashed: bool,
    pub locked: bool,
    pub protected: bool,
    pub dirty_sync: bool,
    pub created_at: i64,
    pub updated_at: i64,
    pub tags: Vec<String>,
}

impl Note {
    pub fn new(note_type: NoteType, pinned: bool, tags: Vec<String>, now_ms: i64) -> Self {
        let initial_content = match note_type {
            NoteType::Tasks => TaskDoc::default().to_json(),
            NoteType::Super => SuperDoc::parse_or_migrate("").to_json(),
            NoteType::Authenticator => TotpDoc::default().to_json(),
            NoteType::Spreadsheet => SheetDoc::default().to_json(),
            _ => String::new(),
        };
        Self {
            id: Uuid::new_v4().to_string(),
            title: String::new(),
            content: initial_content,
            note_type,
            code_lang: "rust".to_string(),
            pinned,
            starred: false,
            archived: false,
            trashed: false,
            locked: false,
            protected: false,
            dirty_sync: true,
            created_at: now_ms,
            updated_at: now_ms,
            tags,
        }
    }

    pub fn duplicate(&self, now_ms: i64) -> Self {
        let mut copy = self.clone();
        copy.id = Uuid::new_v4().to_string();
        copy.title = format!("{} (Copy)", self.display_title());
        copy.created_at = now_ms;
        copy.updated_at = now_ms;
        copy.dirty_sync = true;
        copy
    }

    #[allow(dead_code)]
    pub fn make_conflicted_copy(&self, now_ms: i64) -> Self {
        let mut copy = self.clone();
        copy.id = Uuid::new_v4().to_string();
        let ts = Local
            .timestamp_millis_opt(now_ms)
            .single()
            .map(|dt| dt.format("%Y-%m-%d %H:%M").to_string())
            .unwrap_or_else(|| "Conflict".into());
        copy.title = format!("{} [Conflicted Copy - {ts}]", self.display_title());
        copy.dirty_sync = true;
        copy
    }

    /// Returns a display title, falling back to the first non-empty content line if untitled.
    pub fn display_title(&self) -> String {
        let trimmed_title = self.title.trim();
        if !trimmed_title.is_empty() {
            return trimmed_title.to_string();
        }
        if matches!(
            self.note_type,
            NoteType::Tasks | NoteType::Super | NoteType::Authenticator | NoteType::Spreadsheet
        ) {
            return format!("Untitled {}", self.note_type.label());
        }
        for line in self.content.lines() {
            let clean = line
                .trim()
                .trim_start_matches('#')
                .trim_start_matches("- [ ]")
                .trim_start_matches("- [x]")
                .trim_start_matches("- [X]")
                .trim_start_matches("- ")
                .trim();
            if !clean.is_empty() {
                return clean.chars().take(60).collect();
            }
        }
        "Untitled".to_string()
    }

    /// Returns the snippet for list cards, masking protected notes like Standard Notes.
    pub fn preview_snippet(&self, session_unlocked_protected: bool) -> String {
        if self.protected && !session_unlocked_protected {
            return "🔒 Protected note — authenticate to view".to_string();
        }

        match self.note_type {
            NoteType::Tasks => {
                let doc = TaskDoc::parse_or_migrate(&self.content);
                if let Some(open) = doc.tasks.iter().find(|t| !t.completed) {
                    return format!("☐ {}", open.text);
                }
                if doc.tasks.is_empty() {
                    return "No tasks yet".to_string();
                }
                return "All tasks completed ✓".to_string();
            }
            NoteType::Authenticator => {
                let doc = TotpDoc::parse_or_default(&self.content);
                return format!("{} 2FA token(s) configured", doc.accounts.len());
            }
            NoteType::Spreadsheet => {
                let sheet = SheetDoc::parse_or_default(&self.content);
                return format!("Grid {}×{}", sheet.rows, sheet.cols);
            }
            NoteType::Super => {
                let doc = SuperDoc::parse_or_migrate(&self.content);
                for b in &doc.blocks {
                    if !b.text.trim().is_empty() {
                        return b.text.trim().chars().take(90).collect();
                    }
                }
                return "Empty Super note".to_string();
            }
            NoteType::Code => {
                for line in self.content.lines() {
                    let t = line.trim();
                    if !t.is_empty() {
                        return format!(
                            "[{}] {}",
                            self.code_lang,
                            t.chars().take(75).collect::<String>()
                        );
                    }
                }
                return format!("[{}] Empty buffer", self.code_lang);
            }
            NoteType::Plain | NoteType::Markdown => {}
        }

        let used_fallback_title = self.title.trim().is_empty();
        let mut skipped_first = false;

        for line in self.content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed == "---" || trimmed.starts_with("```") {
                continue;
            }
            let clean = trimmed
                .trim_start_matches('#')
                .trim_start_matches("- [ ]")
                .trim_start_matches("- [x]")
                .trim_start_matches("- [X]")
                .trim_start_matches("- ")
                .trim_start_matches("> ")
                .trim();
            if clean.is_empty() {
                continue;
            }
            if used_fallback_title && !skipped_first {
                skipped_first = true;
                continue;
            }
            return clean.chars().take(90).collect();
        }
        String::new()
    }

    pub fn tag_summary(&self) -> String {
        self.tags
            .iter()
            .map(|t| format!("#{t}"))
            .collect::<Vec<_>>()
            .join(" ")
    }

    pub fn checklist_counts(&self) -> (usize, usize) {
        match self.note_type {
            NoteType::Markdown => count_task_items(&self.content),
            NoteType::Tasks => TaskDoc::parse_or_migrate(&self.content).counts(),
            NoteType::Super => {
                let doc = SuperDoc::parse_or_migrate(&self.content);
                let total = doc
                    .blocks
                    .iter()
                    .filter(|b| b.block_type == crate::domain::editors::SuperBlockType::Checklist)
                    .count();
                let done = doc
                    .blocks
                    .iter()
                    .filter(|b| {
                        b.block_type == crate::domain::editors::SuperBlockType::Checklist
                            && b.checked
                    })
                    .count();
                (done, total)
            }
            _ => (0, 0),
        }
    }

    pub fn checklist_summary(&self) -> String {
        let (done, total) = self.checklist_counts();
        if total == 0 {
            String::new()
        } else {
            format!("☑ {done}/{total}")
        }
    }

    pub fn stats_label(&self) -> String {
        let text_source = match self.note_type {
            NoteType::Super => SuperDoc::parse_or_migrate(&self.content).to_markdown(),
            NoteType::Tasks => TaskDoc::parse_or_migrate(&self.content).to_markdown(),
            _ => self.content.clone(),
        };
        let words = text_source
            .split_whitespace()
            .filter(|tok| *tok != "[x]" && *tok != "[X]" && tok.chars().any(char::is_alphanumeric))
            .count();
        let chars = text_source.chars().count();
        let type_badge = self.note_type.label();
        if words == 0 {
            format!("{type_badge} · {words} words, {chars} chars")
        } else {
            let mins = words.div_ceil(200);
            format!("{type_badge} · {words} words, {chars} chars — ~{mins} min read")
        }
    }

    pub fn relative_updated_label(&self, now_ms: i64) -> String {
        format_relative_time(self.updated_at, now_ms)
    }

    pub fn add_tags_from_input(&mut self, raw_input: &str) -> bool {
        let mut changed = false;
        for tag in parse_tag_inputs(raw_input) {
            if !self
                .tags
                .iter()
                .any(|existing| existing.eq_ignore_ascii_case(&tag))
            {
                self.tags.push(tag);
                changed = true;
            }
        }
        if changed {
            self.tags.sort();
            self.dirty_sync = true;
        }
        changed
    }

    pub fn remove_tag(&mut self, tag_name: &str) -> bool {
        let before = self.tags.len();
        self.tags.retain(|t| !t.eq_ignore_ascii_case(tag_name));
        let changed = self.tags.len() != before;
        if changed {
            self.dirty_sync = true;
        }
        changed
    }
}

pub fn current_unix_ms() -> i64 {
    Local::now().timestamp_millis()
}

pub fn format_relative_time(timestamp_ms: i64, now_ms: i64) -> String {
    let diff_secs = ((now_ms - timestamp_ms) / 1000).max(0);
    if diff_secs < 45 {
        "Just now".to_string()
    } else if diff_secs < 3600 {
        format!("{}m ago", diff_secs / 60)
    } else if diff_secs < 86_400 {
        format!("{}h ago", diff_secs / 3600)
    } else if diff_secs < 172_800 {
        "Yesterday".to_string()
    } else if diff_secs < 604_800 {
        format!("{}d ago", diff_secs / 86_400)
    } else if let Some(dt) = Local.timestamp_millis_opt(timestamp_ms).single() {
        dt.format("%b %-d, %Y").to_string()
    } else {
        "Unknown".to_string()
    }
}

pub fn seed_welcome_notes(now_ms: i64) -> Vec<Note> {
    let mut welcome = Note::new(
        NoteType::Markdown,
        true,
        vec!["welcome".to_string(), "work/roadmap".to_string()],
        now_ms,
    );
    welcome.title = "Welcome to rnotes (Standard Notes Edition)".to_string();
    welcome.starred = true;
    welcome.content = "# Private, Fast & Local-First Notes\n\n`rnotes` combines **Standard Notes** privacy & organization with 100% native **Rust + Slint** performance.\n\n## Highlights\n- [x] Nested `#work/roadmap` tags, **Starred**, **Archived**, and **Smart Views**\n- [x] Rich Markdown (`StyledText`), `[[SQLite Storage Architecture]]` wiki-links & Backlinks\n- [x] Specialized Editors: **Tasks**, **Super**, **Code**, **Spreadsheet**, & **2FA Authenticator**\n- [x] Local Revision History, Attachments, Standard Notes `004` Import/Export & E2EE Vault Lock\n\n| Domain | Engine | Status |\n| --- | --- | --- |\n| Encryption | Argon2id + XChaCha20-Poly1305 | Ready |\n| Search | SQLite FTS5 (Disk / Ephemeral RAM) | Ready |".to_string();

    let mut arch = Note::new(
        NoteType::Markdown,
        false,
        vec!["rust".to_string(), "work/architecture".to_string()],
        now_ms - 600_000,
    );
    arch.title = "SQLite Storage Architecture".to_string();
    arch.content = "## Bidirectional Links & Repository Pattern\n\nThis note is linked from [[Welcome to rnotes (Standard Notes Edition)]]—check the **Backlinks** bar below!\n\n```rust\npub struct VaultSession {\n    root_key: Zeroizing<[u8; 32]>,\n}\n```".to_string();

    let mut tasks = Note::new(
        NoteType::Tasks,
        false,
        vec!["work/sprint".to_string()],
        now_ms - 1_200_000,
    );
    tasks.title = "Weekly Release Checklist".to_string();
    let mut tdoc = TaskDoc::default();
    tdoc.add_task("Test Standard Notes 004 JSON import/export");
    tdoc.add_task("Enable Argon2id Passcode Lock (Ctrl+L)");
    tasks.content = tdoc.to_json();

    vec![welcome, arch, tasks]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_checklist_and_protected_mask() {
        let mut note = Note::new(NoteType::Markdown, false, vec!["rust".into()], 1_000_000);
        note.title = "Tasks".into();
        note.content = "# Sprint\n- [x] Setup Cargo\n- [ ] Add SQLite\n- [X] Build UI".into();

        assert_eq!(note.checklist_summary(), "☑ 2/3");
        assert_eq!(note.preview_snippet(false), "Sprint");
        assert_eq!(note.tag_summary(), "#rust");
        assert!(note.stats_label().contains("7 words,"));

        note.protected = true;
        assert!(note.preview_snippet(false).contains("Protected note"));
        assert_eq!(note.preview_snippet(true), "Sprint");
    }

    #[test]
    fn sorts_notes_both_ascending_and_descending_keeping_pinned_first() {
        let mut a = Note::new(NoteType::Plain, false, vec![], 1_000);
        a.title = "Zeta".into();
        a.updated_at = 3_000;

        let mut b = Note::new(NoteType::Plain, true, vec![], 500);
        b.title = "Omega".into();
        b.updated_at = 1_000;

        let mut c = Note::new(NoteType::Plain, false, vec![], 2_000);
        c.title = "Alpha".into();
        c.updated_at = 2_000;

        let mut refs = vec![&a, &b, &c];
        sort_note_refs(&mut refs, NoteSortOrder::TITLE_ASC);
        assert_eq!(refs[0].title, "Omega");
        assert_eq!(refs[1].title, "Alpha");
        assert_eq!(refs[2].title, "Zeta");

        sort_note_refs(
            &mut refs,
            NoteSortOrder {
                field: SortField::Title,
                ascending: false,
            },
        );
        assert_eq!(refs[0].title, "Omega"); // Pinned still first
        assert_eq!(refs[1].title, "Zeta");
        assert_eq!(refs[2].title, "Alpha");
    }
}
