use std::collections::HashSet;

use crate::crypto::{KdfParams, VaultSession};
use crate::domain::note::{
    AttachmentMeta, Note, NoteRevision, NoteType, current_unix_ms, seed_welcome_notes,
};
use crate::domain::smart_view::SmartView;
use crate::domain::tag::TagSummary;
use crate::error::AppResult;
use crate::services::markdown::extract_wiki_links;
use crate::storage::NoteRepository;

pub const MAX_REVISIONS_PER_NOTE: usize = 50;

pub struct NoteService {
    repo: Box<dyn NoteRepository>,
}

impl NoteService {
    pub fn new(mut repo: Box<dyn NoteRepository>) -> AppResult<Self> {
        if !repo.is_vault_initialized()? {
            let now = current_unix_ms();
            for sample in seed_welcome_notes(now) {
                repo.upsert_note(&sample)?;
            }
            let starter_view = SmartView::from_dsl("Open Tasks", "is:unchecked", now);
            repo.upsert_smart_view(&starter_view)?;
            repo.mark_vault_initialized()?;
        }
        Ok(Self { repo })
    }

    // Encryption & Lock Controls
    pub fn is_encrypted(&self) -> AppResult<bool> {
        self.repo.is_encrypted()
    }

    pub fn is_unlocked(&self) -> bool {
        self.repo.is_unlocked()
    }

    pub fn active_crypto(&self) -> Option<&VaultSession> {
        self.repo.active_crypto()
    }

    pub fn enable_encryption(&mut self, passcode: &str) -> AppResult<()> {
        let kdf = KdfParams::new_random()?;
        self.repo.enable_encryption(passcode, kdf)
    }

    pub fn unlock_vault(&mut self, passcode: &str) -> AppResult<()> {
        self.repo.unlock_vault(passcode)
    }

    pub fn lock_vault(&mut self) {
        self.repo.lock_vault();
    }

    pub fn change_passcode(&mut self, new_passcode: &str) -> AppResult<()> {
        let kdf = KdfParams::new_random()?;
        self.repo.change_passcode(new_passcode, kdf)
    }

    pub fn disable_encryption(&mut self) -> AppResult<()> {
        self.repo.disable_encryption()
    }

    // Notes & Organization
    pub fn list_notes(&self) -> AppResult<Vec<Note>> {
        self.repo.list_notes()
    }

    pub fn create_note(
        &mut self,
        note_type: NoteType,
        pinned: bool,
        starred: bool,
        initial_tag: Option<String>,
    ) -> AppResult<Note> {
        let tags = initial_tag.into_iter().filter(|t| !t.is_empty()).collect();
        let mut note = Note::new(note_type, pinned, tags, current_unix_ms());
        note.starred = starred;
        self.repo.upsert_note(&note)?;
        Ok(note)
    }

    pub fn save_note(&mut self, note: &Note) -> AppResult<()> {
        self.repo.upsert_note(note)
    }

    pub fn record_revision(&mut self, note: &Note) -> AppResult<()> {
        self.repo
            .record_revision(note, current_unix_ms(), MAX_REVISIONS_PER_NOTE)
    }

    pub fn list_revisions(&self, note_id: &str) -> AppResult<Vec<NoteRevision>> {
        self.repo.list_revisions(note_id)
    }

    pub fn delete_permanently(&mut self, id: &str) -> AppResult<()> {
        self.repo.delete_permanently(id)
    }

    pub fn empty_trash(&mut self) -> AppResult<usize> {
        self.repo.empty_trash()
    }

    pub fn search_note_ids(&self, raw_query: &str) -> AppResult<HashSet<String>> {
        self.repo.search_note_ids(raw_query)
    }

    // Tags
    pub fn list_all_tags(&self) -> AppResult<Vec<TagSummary>> {
        self.repo.list_all_tags()
    }

    pub fn create_tag(&mut self, tag_name: &str) -> AppResult<()> {
        self.repo.create_tag(tag_name, current_unix_ms())
    }

    pub fn set_tag_expanded(&mut self, tag_name: &str, expanded: bool) -> AppResult<()> {
        self.repo.set_tag_expanded(tag_name, expanded)
    }

    pub fn set_tag_icon(&mut self, tag_name: &str, icon: &str) -> AppResult<()> {
        self.repo.set_tag_icon(tag_name, icon, current_unix_ms())
    }

    pub fn set_tag_favorite(&mut self, tag_name: &str, favorite: bool) -> AppResult<()> {
        self.repo
            .set_tag_favorite(tag_name, favorite, current_unix_ms())
    }

    pub fn delete_tag_globally(&mut self, tag_name: &str) -> AppResult<()> {
        self.repo.delete_tag_globally(tag_name)
    }

    pub fn rename_tag_globally(&mut self, old_name: &str, new_name: &str) -> AppResult<()> {
        self.repo
            .rename_tag_globally(old_name, new_name, current_unix_ms())
    }

    // Smart Views
    pub fn list_smart_views(&self) -> AppResult<Vec<SmartView>> {
        self.repo.list_smart_views()
    }

    pub fn upsert_smart_view(&mut self, view: &SmartView) -> AppResult<()> {
        self.repo.upsert_smart_view(view)
    }

    pub fn delete_smart_view(&mut self, id: &str) -> AppResult<()> {
        self.repo.delete_smart_view(id)
    }

    // Attachments
    pub fn insert_attachment(&mut self, meta: &AttachmentMeta) -> AppResult<()> {
        self.repo.insert_attachment(meta)
    }

    pub fn list_attachments(&self, note_id: &str) -> AppResult<Vec<AttachmentMeta>> {
        self.repo.list_attachments(note_id)
    }

    pub fn list_all_attachments(&self) -> AppResult<Vec<AttachmentMeta>> {
        self.repo.list_all_attachments()
    }

    pub fn delete_attachment(&mut self, id: &str) -> AppResult<Option<String>> {
        self.repo.delete_attachment(id)
    }

    /// Computes bidirectional Backlinks (`(note_id, display_title)`) pointing to `target_note`,
    /// utilizing the indexed SQLite `note_links` table when unencrypted and falling back to
    /// in-memory wiki-link extraction when vault encryption is active!
    pub fn find_backlinks<'a>(&self, all_notes: &'a [Note], target: &Note) -> Vec<&'a Note> {
        let display = target.display_title();
        let title_key = display.to_lowercase();
        if title_key.is_empty() || title_key == "untitled" {
            return Vec::new();
        }
        if !self.is_encrypted().unwrap_or(true)
            && let Ok(indexed_ids) = self.repo.list_backlink_note_ids(&display)
        {
            return all_notes
                .iter()
                .filter(|n| !n.trashed && n.id != target.id && indexed_ids.contains(&n.id))
                .collect();
        }
        all_notes
            .iter()
            .filter(|candidate| {
                !candidate.trashed
                    && candidate.id != target.id
                    && extract_wiki_links(&candidate.content)
                        .iter()
                        .any(|linked| linked.to_lowercase() == title_key)
            })
            .collect()
    }

    // Sync & Import
    pub fn import_notes(&mut self, notes: &[Note]) -> AppResult<usize> {
        for note in notes {
            self.repo.upsert_note(note)?;
        }
        Ok(notes.len())
    }

    #[allow(dead_code)]
    pub fn get_sync_token(&self) -> AppResult<Option<String>> {
        self.repo.get_sync_token()
    }

    #[allow(dead_code)]
    pub fn set_sync_token(&mut self, token: &str) -> AppResult<()> {
        self.repo.set_sync_token(token)
    }

    #[allow(dead_code)]
    pub fn mark_notes_synced(&mut self, ids: &[String]) -> AppResult<()> {
        self.repo.mark_notes_synced(ids)
    }

    #[allow(dead_code)]
    pub fn drain_sync_tombstones(&mut self) -> AppResult<Vec<String>> {
        self.repo.drain_sync_tombstones()
    }
}
