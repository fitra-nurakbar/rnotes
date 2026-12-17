pub mod paths;
pub mod sqlite;

use std::collections::HashSet;

use crate::crypto::{KdfParams, VaultKeyEnvelope, VaultSession};
use crate::domain::note::{AttachmentMeta, Note, NoteRevision};
use crate::domain::smart_view::SmartView;
use crate::domain::tag::TagSummary;
use crate::error::AppResult;

pub trait NoteRepository {
    fn is_vault_initialized(&self) -> AppResult<bool>;
    fn mark_vault_initialized(&mut self) -> AppResult<()>;

    // Encryption & Session Lifecycle
    fn get_vault_envelope(&self) -> AppResult<Option<VaultKeyEnvelope>>;
    fn is_encrypted(&self) -> AppResult<bool>;
    fn is_unlocked(&self) -> bool;
    fn active_crypto(&self) -> Option<&VaultSession>;
    fn enable_encryption(&mut self, passcode: &str, kdf: KdfParams) -> AppResult<()>;
    fn unlock_vault(&mut self, passcode: &str) -> AppResult<()>;
    fn lock_vault(&mut self);
    fn change_passcode(&mut self, new_passcode: &str, kdf: KdfParams) -> AppResult<()>;
    fn disable_encryption(&mut self) -> AppResult<()>;

    // Notes CRUD & Search
    fn list_notes(&self) -> AppResult<Vec<Note>>;
    fn upsert_note(&mut self, note: &Note) -> AppResult<()>;
    fn delete_permanently(&mut self, id: &str) -> AppResult<()>;
    fn empty_trash(&mut self) -> AppResult<usize>;
    fn search_note_ids(&self, raw_query: &str) -> AppResult<HashSet<String>>;

    // Hierarchical Tags & Empty Tag Persistence
    fn list_all_tags(&self) -> AppResult<Vec<TagSummary>>;
    fn create_tag(&mut self, tag_name: &str, now_ms: i64) -> AppResult<()>;
    fn set_tag_expanded(&mut self, tag_name: &str, expanded: bool) -> AppResult<()>;
    fn set_tag_icon(&mut self, tag_name: &str, icon: &str, now_ms: i64) -> AppResult<()>;
    fn set_tag_favorite(&mut self, tag_name: &str, favorite: bool, now_ms: i64) -> AppResult<()>;
    fn delete_tag_globally(&mut self, tag_name: &str) -> AppResult<()>;
    fn rename_tag_globally(&mut self, old_name: &str, new_name: &str, now_ms: i64)
    -> AppResult<()>;

    // Smart Views
    fn list_smart_views(&self) -> AppResult<Vec<SmartView>>;
    fn upsert_smart_view(&mut self, view: &SmartView) -> AppResult<()>;
    fn delete_smart_view(&mut self, id: &str) -> AppResult<()>;

    // Revision History
    fn record_revision(&mut self, note: &Note, now_ms: i64, max_per_note: usize) -> AppResult<()>;
    fn list_revisions(&self, note_id: &str) -> AppResult<Vec<NoteRevision>>;

    // Attachments
    fn insert_attachment(&mut self, meta: &AttachmentMeta) -> AppResult<()>;
    fn list_attachments(&self, note_id: &str) -> AppResult<Vec<AttachmentMeta>>;
    fn list_all_attachments(&self) -> AppResult<Vec<AttachmentMeta>>;
    fn delete_attachment(&mut self, id: &str) -> AppResult<Option<String>>;

    // Bidirectional Wiki-Links / Backlinks
    fn list_backlink_note_ids(&self, target_title: &str) -> AppResult<Vec<String>>;

    // Sync Engine State (kept for backwards-compatible vault schema)
    #[allow(dead_code)]
    fn get_sync_token(&self) -> AppResult<Option<String>>;
    #[allow(dead_code)]
    fn set_sync_token(&mut self, token: &str) -> AppResult<()>;
    #[allow(dead_code)]
    fn mark_notes_synced(&mut self, ids: &[String]) -> AppResult<()>;
    #[allow(dead_code)]
    fn drain_sync_tombstones(&mut self) -> AppResult<Vec<String>>;
}
