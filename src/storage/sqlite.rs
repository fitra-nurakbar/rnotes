use std::collections::{HashMap, HashSet};
use std::path::Path;

use rusqlite::{Connection, OptionalExtension, params};
use uuid::Uuid;

use crate::crypto::{KdfParams, VaultKeyEnvelope, VaultSession};
use crate::domain::note::{AttachmentMeta, Note, NoteRevision, NoteType, current_unix_ms};
use crate::domain::smart_view::{SmartFilterRules, SmartView};
use crate::domain::tag::{TagSummary, normalize_tag_name};
use crate::error::{AppError, AppResult};
use crate::services::markdown::extract_wiki_links;
use crate::storage::NoteRepository;

const MIGRATIONS_SQL: &str = include_str!("migrations.sql");

pub struct SqliteRepository {
    conn: Connection,
    /// Ephemeral RAM-only FTS5 database used whenever local encryption is active,
    /// guaranteeing zero plaintext search tokens ever touch the disk!
    mem_fts: Connection,
    crypto: Option<VaultSession>,
    encrypted_mode: bool,
}

impl SqliteRepository {
    pub fn open(path: &Path) -> AppResult<Self> {
        let conn = Connection::open(path)?;
        Self::init(conn)
    }

    #[cfg(test)]
    pub fn open_in_memory() -> AppResult<Self> {
        let conn = Connection::open_in_memory()?;
        Self::init(conn)
    }

    fn init(conn: Connection) -> AppResult<Self> {
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.execute_batch(MIGRATIONS_SQL)?;
        Self::upgrade_legacy_schema(&conn)?;

        let mem_fts = Connection::open_in_memory()?;
        mem_fts.execute_batch(
            "CREATE VIRTUAL TABLE IF NOT EXISTS mem_notes_fts USING fts5(
                note_id UNINDEXED,
                title,
                content
            );",
        )?;

        let has_envelope: Option<String> = conn
            .query_row(
                "SELECT value FROM app_meta WHERE key = 'vault_envelope'",
                [],
                |r| r.get(0),
            )
            .optional()?;

        let encrypted_mode = has_envelope.is_some();
        let repo = Self {
            conn,
            mem_fts,
            crypto: None,
            encrypted_mode,
        };

        if !encrypted_mode {
            repo.rebuild_disk_fts()?;
        }

        Ok(repo)
    }

    /// Seamlessly upgrades Phase 1-6 `notes.db` tables with Phase 7-12 columns and removes
    /// legacy triggers so encrypted vaults never leak into `notes_fts`.
    fn upgrade_legacy_schema(conn: &Connection) -> AppResult<()> {
        conn.execute_batch(
            "DROP TRIGGER IF EXISTS trg_notes_ai;
             DROP TRIGGER IF EXISTS trg_notes_au;
             DROP TRIGGER IF EXISTS trg_notes_ad;",
        )?;

        let existing_note_cols = table_columns(conn, "notes")?;
        let note_alters = [
            ("code_lang", "TEXT NOT NULL DEFAULT 'rust'"),
            ("is_starred", "INTEGER NOT NULL DEFAULT 0"),
            ("is_archived", "INTEGER NOT NULL DEFAULT 0"),
            ("is_locked", "INTEGER NOT NULL DEFAULT 0"),
            ("is_protected", "INTEGER NOT NULL DEFAULT 0"),
            ("dirty_sync", "INTEGER NOT NULL DEFAULT 1"),
        ];
        for (col, spec) in note_alters {
            if !existing_note_cols.contains(col) {
                conn.execute(&format!("ALTER TABLE notes ADD COLUMN {col} {spec}"), [])?;
            }
        }

        let existing_tag_cols = table_columns(conn, "tags")?;
        let tag_alters = [
            ("is_expanded", "INTEGER NOT NULL DEFAULT 1"),
            ("icon", "TEXT NOT NULL DEFAULT ''"),
            ("is_favorite", "INTEGER NOT NULL DEFAULT 0"),
            ("updated_at", "INTEGER NOT NULL DEFAULT 0"),
        ];
        for (col, spec) in tag_alters {
            if !existing_tag_cols.contains(col) {
                conn.execute(&format!("ALTER TABLE tags ADD COLUMN {col} {spec}"), [])?;
            }
        }

        conn.pragma_update(None, "user_version", 7)?;
        Ok(())
    }

    fn rebuild_disk_fts(&self) -> AppResult<()> {
        self.conn.execute("DELETE FROM notes_fts", [])?;
        self.conn.execute(
            "INSERT INTO notes_fts (note_id, title, content)
             SELECT id, title, content FROM notes",
            [],
        )?;
        Ok(())
    }

    fn rebuild_mem_fts(&self, decrypted_notes: &[Note]) -> AppResult<()> {
        self.mem_fts.execute("DELETE FROM mem_notes_fts", [])?;
        for n in decrypted_notes {
            self.mem_fts.execute(
                "INSERT INTO mem_notes_fts (note_id, title, content) VALUES (?1, ?2, ?3)",
                params![n.id, n.title, n.content],
            )?;
        }
        Ok(())
    }

    fn sync_single_fts(
        &self,
        note_id: &str,
        plain_title: &str,
        plain_content: &str,
    ) -> AppResult<()> {
        if self.encrypted_mode {
            self.mem_fts.execute(
                "DELETE FROM mem_notes_fts WHERE note_id = ?1",
                params![note_id],
            )?;
            self.mem_fts.execute(
                "INSERT INTO mem_notes_fts (note_id, title, content) VALUES (?1, ?2, ?3)",
                params![note_id, plain_title, plain_content],
            )?;
        } else {
            self.conn
                .execute("DELETE FROM notes_fts WHERE note_id = ?1", params![note_id])?;
            self.conn.execute(
                "INSERT INTO notes_fts (note_id, title, content) VALUES (?1, ?2, ?3)",
                params![note_id, plain_title, plain_content],
            )?;
        }
        Ok(())
    }

    fn delete_from_fts(&self, note_id: &str) -> AppResult<()> {
        let _ = self
            .conn
            .execute("DELETE FROM notes_fts WHERE note_id = ?1", params![note_id]);
        let _ = self.mem_fts.execute(
            "DELETE FROM mem_notes_fts WHERE note_id = ?1",
            params![note_id],
        );
        Ok(())
    }

    fn encrypt_field(&self, aad_id: &str, plain: &str) -> AppResult<String> {
        if self.encrypted_mode {
            let sess = self.crypto.as_ref().ok_or(AppError::VaultLocked)?;
            sess.encrypt_str(aad_id, plain)
        } else {
            Ok(plain.to_string())
        }
    }

    fn decrypt_field(&self, aad_id: &str, stored: &str) -> AppResult<String> {
        if self.encrypted_mode {
            let sess = self.crypto.as_ref().ok_or(AppError::VaultLocked)?;
            sess.decrypt_str(aad_id, stored)
        } else {
            Ok(stored.to_string())
        }
    }

    /// Looks up a tag's UUID by its plaintext normalized name across both encrypted and plaintext vaults.
    fn find_tag_id_on_conn(
        &self,
        conn: &Connection,
        clean_name: &str,
    ) -> AppResult<Option<String>> {
        if !self.encrypted_mode {
            return conn
                .query_row(
                    "SELECT id FROM tags WHERE name = ?1 COLLATE NOCASE",
                    params![clean_name],
                    |r| r.get(0),
                )
                .optional()
                .map_err(Into::into);
        }
        let mut stmt = conn.prepare("SELECT id, name FROM tags")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        for r in rows {
            let (id, raw_name) = r?;
            let dec = self.decrypt_field(&id, &raw_name)?;
            if dec.eq_ignore_ascii_case(clean_name) {
                return Ok(Some(id));
            }
        }
        Ok(None)
    }

    fn load_tags_by_note(&self) -> AppResult<HashMap<String, Vec<String>>> {
        let mut stmt = self.conn.prepare(
            "SELECT nt.note_id, t.id, t.name
             FROM note_tags nt
             JOIN tags t ON t.id = nt.tag_id",
        )?;

        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
            ))
        })?;

        let mut map: HashMap<String, Vec<String>> = HashMap::new();
        for row in rows {
            let (note_id, tag_id, raw_tag_name) = row?;
            let plain_tag = self.decrypt_field(&tag_id, &raw_tag_name)?;
            map.entry(note_id).or_default().push(plain_tag);
        }
        for vec in map.values_mut() {
            vec.sort_by_key(|a| a.to_lowercase());
        }
        Ok(map)
    }
}

fn table_columns(conn: &Connection, table: &str) -> AppResult<HashSet<String>> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
    let rows = stmt.query_map([], |row| row.get::<_, String>(1))?;
    let mut cols = HashSet::new();
    for c in rows {
        cols.insert(c?);
    }
    Ok(cols)
}

impl NoteRepository for SqliteRepository {
    fn is_vault_initialized(&self) -> AppResult<bool> {
        let val: Option<String> = self
            .conn
            .query_row(
                "SELECT value FROM app_meta WHERE key = 'initialized'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        Ok(val.as_deref() == Some("1"))
    }

    fn mark_vault_initialized(&mut self) -> AppResult<()> {
        self.conn.execute(
            "INSERT INTO app_meta (key, value) VALUES ('initialized', '1')
             ON CONFLICT(key) DO UPDATE SET value = '1'",
            [],
        )?;
        Ok(())
    }

    fn get_vault_envelope(&self) -> AppResult<Option<VaultKeyEnvelope>> {
        let raw: Option<String> = self
            .conn
            .query_row(
                "SELECT value FROM app_meta WHERE key = 'vault_envelope'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        match raw {
            Some(json) => Ok(Some(serde_json::from_str(&json)?)),
            None => Ok(None),
        }
    }

    fn is_encrypted(&self) -> AppResult<bool> {
        Ok(self.encrypted_mode)
    }

    fn is_unlocked(&self) -> bool {
        !self.encrypted_mode || self.crypto.is_some()
    }

    fn active_crypto(&self) -> Option<&VaultSession> {
        self.crypto.as_ref()
    }

    fn enable_encryption(&mut self, passcode: &str, kdf: KdfParams) -> AppResult<()> {
        if self.encrypted_mode && !self.is_unlocked() {
            return Err(AppError::VaultLocked);
        }
        let plain_notes = self.list_notes()?;
        let plain_tags = self.list_all_tags()?;
        let plain_views = self.list_smart_views()?;
        let plain_attachments = self.list_all_attachments()?;
        let old_crypto = self.crypto.clone();

        let (session, envelope) = VaultSession::create_new(passcode, kdf)?;
        let env_json = serde_json::to_string(&envelope)?;

        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT INTO app_meta (key, value) VALUES ('vault_envelope', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![env_json],
        )?;
        // Purge all plaintext from on-disk FTS5 and wiki-link tables!
        tx.execute("DELETE FROM notes_fts", [])?;
        tx.execute("DELETE FROM note_links", [])?;

        // 1. Encrypt Notes
        for n in &plain_notes {
            let enc_title = session.encrypt_str(&n.id, &n.title)?;
            let enc_content = session.encrypt_str(&n.id, &n.content)?;
            tx.execute(
                "UPDATE notes SET title = ?1, content = ?2 WHERE id = ?3",
                params![enc_title, enc_content, n.id],
            )?;
        }

        // 2. Encrypt Tags (zero tag-name leakage on disk!)
        for t in &plain_tags {
            let enc_name = session.encrypt_str(&t.id, &t.name)?;
            tx.execute(
                "UPDATE tags SET name = ?1 WHERE id = ?2",
                params![enc_name, t.id],
            )?;
        }

        // 3. Encrypt Smart Views (names & filter rules)
        for sv in &plain_views {
            let rules_json = serde_json::to_string(&sv.rules)?;
            let enc_name = session.encrypt_str(&sv.id, &sv.name)?;
            let enc_rules = session.encrypt_str(&sv.id, &rules_json)?;
            tx.execute(
                "UPDATE saved_views SET name = ?1, filter_json = ?2 WHERE id = ?3",
                params![enc_name, enc_rules, sv.id],
            )?;
        }

        // 4. Encrypt Attachment Metadata (filenames & MIME types)
        for att in &plain_attachments {
            let enc_fname = session.encrypt_str(&att.id, &att.filename)?;
            let enc_mime = session.encrypt_str(&att.id, &att.mime_type)?;
            tx.execute(
                "UPDATE note_attachments SET filename = ?1, mime_type = ?2 WHERE id = ?3",
                params![enc_fname, enc_mime, att.id],
            )?;
        }

        // 5. Encrypt Revision Snapshots
        let rev_rows: Vec<(String, String, String)> = {
            let mut stmt = tx.prepare("SELECT id, title, content FROM note_revisions")?;
            let mapped = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
            let mut v = Vec::new();
            for row in mapped {
                v.push(row?);
            }
            v
        };
        for (rev_id, r_title, r_content) in rev_rows {
            let plain_t = match &old_crypto {
                Some(old) => old.decrypt_str(&rev_id, &r_title)?,
                None => r_title,
            };
            let plain_c = match &old_crypto {
                Some(old) => old.decrypt_str(&rev_id, &r_content)?,
                None => r_content,
            };
            let enc_t = session.encrypt_str(&rev_id, &plain_t)?;
            let enc_c = session.encrypt_str(&rev_id, &plain_c)?;
            tx.execute(
                "UPDATE note_revisions SET title = ?1, content = ?2 WHERE id = ?3",
                params![enc_t, enc_c, rev_id],
            )?;
        }

        tx.commit()?;
        self.encrypted_mode = true;
        self.crypto = Some(session);
        self.rebuild_mem_fts(&plain_notes)?;
        Ok(())
    }

    fn unlock_vault(&mut self, passcode: &str) -> AppResult<()> {
        let Some(env) = self.get_vault_envelope()? else {
            self.encrypted_mode = false;
            return Ok(());
        };
        let session = VaultSession::unlock(passcode, &env)?;
        self.encrypted_mode = true;
        self.crypto = Some(session);

        let notes = self.list_notes()?;
        self.rebuild_mem_fts(&notes)?;
        Ok(())
    }

    fn lock_vault(&mut self) {
        if self.encrypted_mode {
            self.crypto = None; // Zeroizing wipes 32-byte key in RAM!
            let _ = self.mem_fts.execute("DELETE FROM mem_notes_fts", []);
        }
    }

    fn change_passcode(&mut self, new_passcode: &str, kdf: KdfParams) -> AppResult<()> {
        let sess = self.crypto.as_ref().ok_or(AppError::VaultLocked)?;
        let new_env = sess.wrap_with_passcode(new_passcode, kdf)?;
        let env_json = serde_json::to_string(&new_env)?;
        self.conn.execute(
            "UPDATE app_meta SET value = ?1 WHERE key = 'vault_envelope'",
            params![env_json],
        )?;
        Ok(())
    }

    fn disable_encryption(&mut self) -> AppResult<()> {
        if !self.encrypted_mode {
            return Ok(());
        }
        let plain_notes = self.list_notes()?;
        let plain_tags = self.list_all_tags()?;
        let plain_views = self.list_smart_views()?;
        let plain_attachments = self.list_all_attachments()?;
        let old_session = self.crypto.clone().ok_or(AppError::VaultLocked)?;

        let tx = self.conn.transaction()?;
        tx.execute("DELETE FROM app_meta WHERE key = 'vault_envelope'", [])?;
        for n in &plain_notes {
            tx.execute(
                "UPDATE notes SET title = ?1, content = ?2 WHERE id = ?3",
                params![n.title, n.content, n.id],
            )?;
            for target in extract_wiki_links(&n.content) {
                tx.execute(
                    "INSERT OR IGNORE INTO note_links (source_note_id, target_title) VALUES (?1, ?2)",
                    params![n.id, target],
                )?;
            }
        }

        for t in &plain_tags {
            tx.execute(
                "UPDATE tags SET name = ?1 WHERE id = ?2",
                params![t.name, t.id],
            )?;
        }

        for sv in &plain_views {
            let rules_json = serde_json::to_string(&sv.rules)?;
            tx.execute(
                "UPDATE saved_views SET name = ?1, filter_json = ?2 WHERE id = ?3",
                params![sv.name, rules_json, sv.id],
            )?;
        }

        for att in &plain_attachments {
            tx.execute(
                "UPDATE note_attachments SET filename = ?1, mime_type = ?2 WHERE id = ?3",
                params![att.filename, att.mime_type, att.id],
            )?;
        }

        let rev_rows: Vec<(String, String, String)> = {
            let mut stmt = tx.prepare("SELECT id, title, content FROM note_revisions")?;
            let mapped = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
            let mut v = Vec::new();
            for row in mapped {
                v.push(row?);
            }
            v
        };
        for (rev_id, enc_t, enc_c) in rev_rows {
            let pt = old_session.decrypt_str(&rev_id, &enc_t)?;
            let pc = old_session.decrypt_str(&rev_id, &enc_c)?;
            tx.execute(
                "UPDATE note_revisions SET title = ?1, content = ?2 WHERE id = ?3",
                params![pt, pc, rev_id],
            )?;
        }

        tx.commit()?;
        self.encrypted_mode = false;
        self.crypto = None;
        let _ = self.mem_fts.execute("DELETE FROM mem_notes_fts", []);
        self.rebuild_disk_fts()?;
        Ok(())
    }

    fn list_notes(&self) -> AppResult<Vec<Note>> {
        if !self.is_unlocked() {
            return Err(AppError::VaultLocked);
        }
        let mut tags_map = self.load_tags_by_note()?;

        let mut stmt = self.conn.prepare(
            "SELECT id, title, content, note_type, code_lang,
                    is_pinned, is_starred, is_archived, is_trashed, is_locked, is_protected, dirty_sync,
                    created_at, updated_at
             FROM notes
             ORDER BY is_pinned DESC, updated_at DESC",
        )?;

        type RawNoteRow = (String, String, String, String, String, [i64; 7], i64, i64);

        let raw_rows: Vec<RawNoteRow> = {
            let mapped = stmt.query_map([], |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    [
                        row.get(5)?,
                        row.get(6)?,
                        row.get(7)?,
                        row.get(8)?,
                        row.get(9)?,
                        row.get(10)?,
                        row.get(11)?,
                    ],
                    row.get(12)?,
                    row.get(13)?,
                ))
            })?;
            let mut out = Vec::new();
            for r in mapped {
                out.push(r?);
            }
            out
        };

        let mut notes = Vec::with_capacity(raw_rows.len());
        for (id, raw_title, raw_content, nt_raw, code_lang, flags, created_at, updated_at) in
            raw_rows
        {
            let title = self.decrypt_field(&id, &raw_title)?;
            let content = self.decrypt_field(&id, &raw_content)?;
            notes.push(Note {
                tags: tags_map.remove(&id).unwrap_or_default(),
                id,
                title,
                content,
                note_type: NoteType::from_db(&nt_raw),
                code_lang,
                pinned: flags[0] != 0,
                starred: flags[1] != 0,
                archived: flags[2] != 0,
                trashed: flags[3] != 0,
                locked: flags[4] != 0,
                protected: flags[5] != 0,
                dirty_sync: flags[6] != 0,
                created_at,
                updated_at,
            });
        }
        Ok(notes)
    }

    fn upsert_note(&mut self, note: &Note) -> AppResult<()> {
        let db_title = self.encrypt_field(&note.id, &note.title)?;
        let db_content = self.encrypt_field(&note.id, &note.content)?;

        // Pre-resolve existing tag IDs and pre-encrypt any brand new tags before entering tx
        let mut resolved_tag_ops: Vec<(String, Option<String>)> = Vec::new();
        for raw_tag in &note.tags {
            let Some(clean) = normalize_tag_name(raw_tag) else {
                continue;
            };
            if let Some(existing_id) = self.find_tag_id_on_conn(&self.conn, &clean)? {
                resolved_tag_ops.push((existing_id, None));
            } else if !resolved_tag_ops
                .iter()
                .any(|(_, maybe_new)| maybe_new.as_deref() == Some(clean.as_str()))
            {
                let id = Uuid::new_v4().to_string();
                let db_tag_name = self.encrypt_field(&id, &clean)?;
                resolved_tag_ops.push((id, Some(db_tag_name)));
            }
        }

        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT INTO notes (
                id, title, content, note_type, code_lang,
                is_pinned, is_starred, is_archived, is_trashed, is_locked, is_protected, dirty_sync,
                created_at, updated_at
             )
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
             ON CONFLICT(id) DO UPDATE SET
                title        = excluded.title,
                content      = excluded.content,
                note_type    = excluded.note_type,
                code_lang    = excluded.code_lang,
                is_pinned    = excluded.is_pinned,
                is_starred   = excluded.is_starred,
                is_archived  = excluded.is_archived,
                is_trashed   = excluded.is_trashed,
                is_locked    = excluded.is_locked,
                is_protected = excluded.is_protected,
                dirty_sync   = excluded.dirty_sync,
                updated_at   = excluded.updated_at",
            params![
                note.id,
                db_title,
                db_content,
                note.note_type.as_str(),
                note.code_lang,
                i64::from(note.pinned),
                i64::from(note.starred),
                i64::from(note.archived),
                i64::from(note.trashed),
                i64::from(note.locked),
                i64::from(note.protected),
                i64::from(note.dirty_sync),
                note.created_at,
                note.updated_at,
            ],
        )?;

        tx.execute("DELETE FROM note_tags WHERE note_id = ?1", params![note.id])?;

        for (tag_id, maybe_insert_name) in resolved_tag_ops {
            if let Some(db_tag_name) = maybe_insert_name {
                tx.execute(
                    "INSERT OR IGNORE INTO tags (id, name, is_expanded, created_at) VALUES (?1, ?2, 1, ?3)",
                    params![tag_id, db_tag_name, note.updated_at],
                )?;
            }
            tx.execute(
                "INSERT OR IGNORE INTO note_tags (note_id, tag_id) VALUES (?1, ?2)",
                params![note.id, tag_id],
            )?;
        }

        // Sync outgoing `[[wiki-links]]` on disk only when vault is unencrypted
        tx.execute(
            "DELETE FROM note_links WHERE source_note_id = ?1",
            params![note.id],
        )?;
        if !self.encrypted_mode {
            for target in extract_wiki_links(&note.content) {
                tx.execute(
                    "INSERT OR IGNORE INTO note_links (source_note_id, target_title) VALUES (?1, ?2)",
                    params![note.id, target],
                )?;
            }
        }

        tx.commit()?;
        self.sync_single_fts(&note.id, &note.title, &note.content)?;
        Ok(())
    }

    fn delete_permanently(&mut self, id: &str) -> AppResult<()> {
        let now = current_unix_ms();
        let tx = self.conn.transaction()?;
        tx.execute("DELETE FROM notes WHERE id = ?1", params![id])?;
        tx.execute(
            "INSERT OR REPLACE INTO sync_tombstones (note_id, deleted_at) VALUES (?1, ?2)",
            params![id, now],
        )?;
        tx.commit()?;
        self.delete_from_fts(id)?;
        Ok(())
    }

    fn empty_trash(&mut self) -> AppResult<usize> {
        let trashed_ids: Vec<String> = {
            let mut stmt = self
                .conn
                .prepare("SELECT id FROM notes WHERE is_trashed = 1")?;
            let rows = stmt.query_map([], |r| r.get(0))?;
            let mut v = Vec::new();
            for id in rows {
                v.push(id?);
            }
            v
        };
        let now = current_unix_ms();
        let tx = self.conn.transaction()?;
        let removed = tx.execute("DELETE FROM notes WHERE is_trashed = 1", [])?;
        for id in &trashed_ids {
            tx.execute(
                "INSERT OR REPLACE INTO sync_tombstones (note_id, deleted_at) VALUES (?1, ?2)",
                params![id, now],
            )?;
        }
        tx.commit()?;
        for id in &trashed_ids {
            self.delete_from_fts(id)?;
        }
        Ok(removed)
    }

    fn search_note_ids(&self, raw_query: &str) -> AppResult<HashSet<String>> {
        if !self.is_unlocked() {
            return Ok(HashSet::new());
        }
        let mut matched = HashSet::new();

        if let Some(fts_expr) = build_fts_prefix_query(raw_query) {
            if self.encrypted_mode {
                let mut stmt = self
                    .mem_fts
                    .prepare("SELECT note_id FROM mem_notes_fts WHERE mem_notes_fts MATCH ?1")?;
                let rows = stmt.query_map(params![fts_expr], |row| row.get::<_, String>(0))?;
                for id in rows {
                    matched.insert(id?);
                }
            } else {
                let mut stmt = self
                    .conn
                    .prepare("SELECT note_id FROM notes_fts WHERE notes_fts MATCH ?1")?;
                let rows = stmt.query_map(params![fts_expr], |row| row.get::<_, String>(0))?;
                for id in rows {
                    matched.insert(id?);
                }
            }
        }

        let clean_tag_like = raw_query.trim().trim_start_matches('#').to_lowercase();
        if !clean_tag_like.is_empty() {
            let tags_by_note = self.load_tags_by_note()?;
            for (note_id, tags) in tags_by_note {
                if tags
                    .iter()
                    .any(|t| t.to_lowercase().contains(&clean_tag_like))
                {
                    matched.insert(note_id);
                }
            }
        }

        Ok(matched)
    }

    fn list_all_tags(&self) -> AppResult<Vec<TagSummary>> {
        if !self.is_unlocked() {
            return Err(AppError::VaultLocked);
        }
        let mut stmt = self.conn.prepare(
            "SELECT t.id, t.name, t.is_expanded, t.icon, t.is_favorite, t.created_at, t.updated_at,
                    COUNT(CASE WHEN n.id IS NOT NULL AND n.is_trashed = 0 THEN 1 END) AS active_count
             FROM tags t
             LEFT JOIN note_tags nt ON nt.tag_id = t.id
             LEFT JOIN notes n ON n.id = nt.note_id
             GROUP BY t.id, t.name, t.is_expanded, t.icon, t.is_favorite, t.created_at, t.updated_at",
        )?;

        let rows = stmt.query_map([], |row| {
            let expanded: i64 = row.get(2)?;
            let icon: String = row.get(3)?;
            let favorite: i64 = row.get(4)?;
            let created_at: i64 = row.get(5)?;
            let updated_at: i64 = row.get(6)?;
            let count: i64 = row.get(7)?;
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                count as usize,
                expanded != 0,
                icon,
                favorite != 0,
                created_at,
                if updated_at > 0 {
                    updated_at
                } else {
                    created_at
                },
            ))
        })?;

        let mut tags = Vec::new();
        for r in rows {
            let (id, raw_name, note_count, expanded, icon, favorite, created_at, updated_at) = r?;
            let plain_name = self.decrypt_field(&id, &raw_name)?;
            tags.push(TagSummary {
                id,
                name: plain_name,
                note_count,
                expanded,
                icon,
                favorite,
                created_at,
                updated_at,
            });
        }
        tags.sort_by_key(|t| t.name.to_lowercase());
        Ok(tags)
    }

    fn create_tag(&mut self, tag_name: &str, now_ms: i64) -> AppResult<()> {
        let Some(clean) = normalize_tag_name(tag_name) else {
            return Ok(());
        };
        if self.find_tag_id_on_conn(&self.conn, &clean)?.is_some() {
            return Ok(());
        }
        let id = Uuid::new_v4().to_string();
        let db_name = self.encrypt_field(&id, &clean)?;
        self.conn.execute(
            "INSERT OR IGNORE INTO tags (id, name, is_expanded, created_at, updated_at) VALUES (?1, ?2, 1, ?3, ?4)",
            params![id, db_name, now_ms, now_ms],
        )?;
        Ok(())
    }

    fn set_tag_expanded(&mut self, tag_name: &str, expanded: bool) -> AppResult<()> {
        let Some(clean) = normalize_tag_name(tag_name) else {
            return Ok(());
        };
        if let Some(existing_id) = self.find_tag_id_on_conn(&self.conn, &clean)? {
            self.conn.execute(
                "UPDATE tags SET is_expanded = ?1 WHERE id = ?2",
                params![i64::from(expanded), existing_id],
            )?;
        } else {
            let now = current_unix_ms();
            let id = Uuid::new_v4().to_string();
            let db_name = self.encrypt_field(&id, &clean)?;
            self.conn.execute(
                "INSERT INTO tags (id, name, is_expanded, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![id, db_name, i64::from(expanded), now, now],
            )?;
        }
        Ok(())
    }

    fn set_tag_icon(&mut self, tag_name: &str, icon: &str, now_ms: i64) -> AppResult<()> {
        let Some(clean) = normalize_tag_name(tag_name) else {
            return Ok(());
        };
        if let Some(existing_id) = self.find_tag_id_on_conn(&self.conn, &clean)? {
            self.conn.execute(
                "UPDATE tags SET icon = ?1, updated_at = ?2 WHERE id = ?3",
                params![icon, now_ms, existing_id],
            )?;
        } else {
            let id = Uuid::new_v4().to_string();
            let db_name = self.encrypt_field(&id, &clean)?;
            self.conn.execute(
                "INSERT INTO tags (id, name, is_expanded, icon, is_favorite, created_at, updated_at)
                 VALUES (?1, ?2, 1, ?3, 0, ?4, ?5)",
                params![id, db_name, icon, now_ms, now_ms],
            )?;
        }
        Ok(())
    }

    fn set_tag_favorite(&mut self, tag_name: &str, favorite: bool, now_ms: i64) -> AppResult<()> {
        let Some(clean) = normalize_tag_name(tag_name) else {
            return Ok(());
        };
        if let Some(existing_id) = self.find_tag_id_on_conn(&self.conn, &clean)? {
            self.conn.execute(
                "UPDATE tags SET is_favorite = ?1, updated_at = ?2 WHERE id = ?3",
                params![i64::from(favorite), now_ms, existing_id],
            )?;
        } else {
            let id = Uuid::new_v4().to_string();
            let db_name = self.encrypt_field(&id, &clean)?;
            self.conn.execute(
                "INSERT INTO tags (id, name, is_expanded, icon, is_favorite, created_at, updated_at)
                 VALUES (?1, ?2, 1, '', ?3, ?4, ?5)",
                params![id, db_name, i64::from(favorite), now_ms, now_ms],
            )?;
        }
        Ok(())
    }

    fn delete_tag_globally(&mut self, tag_name: &str) -> AppResult<()> {
        let Some(clean) = normalize_tag_name(tag_name) else {
            return Ok(());
        };
        let child_prefix = format!("{}/", clean.to_lowercase());
        let to_delete: Vec<String> = self
            .list_all_tags()?
            .into_iter()
            .filter(|t| {
                t.name.eq_ignore_ascii_case(&clean)
                    || t.name.to_lowercase().starts_with(&child_prefix)
            })
            .map(|t| t.id)
            .collect();

        let tx = self.conn.transaction()?;
        for id in to_delete {
            tx.execute("DELETE FROM tags WHERE id = ?1", params![id])?;
        }
        tx.commit()?;
        Ok(())
    }

    fn rename_tag_globally(
        &mut self,
        old_name: &str,
        new_name: &str,
        now_ms: i64,
    ) -> AppResult<()> {
        let Some(old_clean) = normalize_tag_name(old_name) else {
            return Ok(());
        };
        let Some(new_clean) = normalize_tag_name(new_name) else {
            return Ok(());
        };
        if old_clean.eq_ignore_ascii_case(&new_clean) {
            return Ok(());
        }

        let all_tags = self.list_all_tags()?;
        let sub_prefix = format!("{}/", old_clean.to_lowercase());
        let matching_tags: Vec<(String, String)> = all_tags
            .iter()
            .filter(|t| {
                t.name.eq_ignore_ascii_case(&old_clean)
                    || t.name.to_lowercase().starts_with(&sub_prefix)
            })
            .map(|t| (t.id.clone(), t.name.clone()))
            .collect();

        let mut ops: Vec<(String, Option<String>, Option<String>)> = Vec::new();
        for (old_id, current_name) in matching_tags {
            let target_name = if current_name.eq_ignore_ascii_case(&old_clean) {
                new_clean.clone()
            } else {
                format!("{new_clean}/{}", &current_name[old_clean.len() + 1..])
            };

            if let Some(existing_target) = all_tags
                .iter()
                .find(|t| t.id != old_id && t.name.eq_ignore_ascii_case(&target_name))
            {
                ops.push((old_id, Some(existing_target.id.clone()), None));
            } else {
                let db_target = self.encrypt_field(&old_id, &target_name)?;
                ops.push((old_id, None, Some(db_target)));
            }
        }

        let tx = self.conn.transaction()?;
        for (old_id, merge_into_id, maybe_encrypted_rename) in ops {
            if let Some(target_id) = merge_into_id {
                tx.execute(
                    "INSERT OR IGNORE INTO note_tags (note_id, tag_id)
                     SELECT note_id, ?1 FROM note_tags WHERE tag_id = ?2",
                    params![target_id, old_id],
                )?;
                tx.execute("DELETE FROM tags WHERE id = ?1", params![old_id])?;
            } else if let Some(db_target) = maybe_encrypted_rename {
                tx.execute(
                    "UPDATE tags SET name = ?1, updated_at = ?2 WHERE id = ?3",
                    params![db_target, now_ms, old_id],
                )?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    fn list_smart_views(&self) -> AppResult<Vec<SmartView>> {
        if !self.is_unlocked() {
            return Err(AppError::VaultLocked);
        }
        let mut stmt = self.conn.prepare(
            "SELECT id, name, filter_json, created_at FROM saved_views ORDER BY created_at ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, i64>(3)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id, raw_name, raw_json, created_at) = row?;
            let plain_name = self.decrypt_field(&id, &raw_name)?;
            let plain_json = self.decrypt_field(&id, &raw_json)?;
            let rules: SmartFilterRules = serde_json::from_str(&plain_json).unwrap_or_default();
            out.push(SmartView {
                id,
                name: plain_name,
                rules,
                created_at,
            });
        }
        Ok(out)
    }

    fn upsert_smart_view(&mut self, view: &SmartView) -> AppResult<()> {
        let filter_json = serde_json::to_string(&view.rules)?;
        let db_name = self.encrypt_field(&view.id, &view.name)?;
        let db_filter = self.encrypt_field(&view.id, &filter_json)?;
        self.conn.execute(
            "INSERT INTO saved_views (id, name, filter_json, created_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(id) DO UPDATE SET
                name = excluded.name,
                filter_json = excluded.filter_json",
            params![view.id, db_name, db_filter, view.created_at],
        )?;
        Ok(())
    }

    fn delete_smart_view(&mut self, id: &str) -> AppResult<()> {
        self.conn
            .execute("DELETE FROM saved_views WHERE id = ?1", params![id])?;
        Ok(())
    }

    fn record_revision(&mut self, note: &Note, now_ms: i64, max_per_note: usize) -> AppResult<()> {
        if note.content.trim().is_empty() && note.title.trim().is_empty() {
            return Ok(());
        }
        if let Some(latest) = self.list_revisions(&note.id)?.first()
            && latest.content == note.content
            && latest.title == note.title
        {
            return Ok(());
        }

        let rev_id = Uuid::new_v4().to_string();
        let db_title = self.encrypt_field(&rev_id, &note.title)?;
        let db_content = self.encrypt_field(&rev_id, &note.content)?;

        self.conn.execute(
            "INSERT INTO note_revisions (id, note_id, title, content, note_type, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                rev_id,
                note.id,
                db_title,
                db_content,
                note.note_type.as_str(),
                now_ms,
            ],
        )?;

        self.conn.execute(
            "DELETE FROM note_revisions
             WHERE note_id = ?1 AND id NOT IN (
                SELECT id FROM note_revisions
                WHERE note_id = ?1
                ORDER BY created_at DESC
                LIMIT ?2
             )",
            params![note.id, max_per_note as i64],
        )?;
        Ok(())
    }

    fn list_revisions(&self, note_id: &str) -> AppResult<Vec<NoteRevision>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, note_id, title, content, note_type, created_at
             FROM note_revisions
             WHERE note_id = ?1
             ORDER BY created_at DESC",
        )?;
        let raw_rows: Vec<(String, String, String, String, String, i64)> = {
            let mapped = stmt.query_map(params![note_id], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                ))
            })?;
            let mut out = Vec::new();
            for row in mapped {
                out.push(row?);
            }
            out
        };

        let mut revisions = Vec::with_capacity(raw_rows.len());
        for (id, nid, raw_t, raw_c, nt_raw, created_at) in raw_rows {
            revisions.push(NoteRevision {
                title: self.decrypt_field(&id, &raw_t)?,
                content: self.decrypt_field(&id, &raw_c)?,
                id,
                note_id: nid,
                note_type: NoteType::from_db(&nt_raw),
                created_at,
            });
        }
        Ok(revisions)
    }

    fn insert_attachment(&mut self, meta: &AttachmentMeta) -> AppResult<()> {
        let db_filename = self.encrypt_field(&meta.id, &meta.filename)?;
        let db_mime = self.encrypt_field(&meta.id, &meta.mime_type)?;
        self.conn.execute(
            "INSERT OR REPLACE INTO note_attachments
             (id, note_id, filename, mime_type, byte_size, storage_key, sha256, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                meta.id,
                meta.note_id,
                db_filename,
                db_mime,
                meta.byte_size as i64,
                meta.storage_key,
                meta.sha256,
                meta.created_at,
            ],
        )?;
        Ok(())
    }

    fn list_attachments(&self, note_id: &str) -> AppResult<Vec<AttachmentMeta>> {
        if !self.is_unlocked() {
            return Err(AppError::VaultLocked);
        }
        let mut stmt = self.conn.prepare(
            "SELECT id, note_id, filename, mime_type, byte_size, storage_key, sha256, created_at
             FROM note_attachments WHERE note_id = ?1 ORDER BY created_at ASC",
        )?;
        let rows = stmt.query_map(params![note_id], |r| {
            let sz: i64 = r.get(4)?;
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                sz.max(0) as u64,
                r.get::<_, String>(5)?,
                r.get::<_, String>(6)?,
                r.get::<_, i64>(7)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id, nid, raw_fn, raw_mime, byte_size, storage_key, sha256, created_at) = row?;
            out.push(AttachmentMeta {
                filename: self.decrypt_field(&id, &raw_fn)?,
                mime_type: self.decrypt_field(&id, &raw_mime)?,
                id,
                note_id: nid,
                byte_size,
                storage_key,
                sha256,
                created_at,
            });
        }
        Ok(out)
    }

    fn list_all_attachments(&self) -> AppResult<Vec<AttachmentMeta>> {
        if !self.is_unlocked() {
            return Err(AppError::VaultLocked);
        }
        let mut stmt = self.conn.prepare(
            "SELECT id, note_id, filename, mime_type, byte_size, storage_key, sha256, created_at
             FROM note_attachments ORDER BY created_at ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            let sz: i64 = r.get(4)?;
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                sz.max(0) as u64,
                r.get::<_, String>(5)?,
                r.get::<_, String>(6)?,
                r.get::<_, i64>(7)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id, nid, raw_fn, raw_mime, byte_size, storage_key, sha256, created_at) = row?;
            out.push(AttachmentMeta {
                filename: self.decrypt_field(&id, &raw_fn)?,
                mime_type: self.decrypt_field(&id, &raw_mime)?,
                id,
                note_id: nid,
                byte_size,
                storage_key,
                sha256,
                created_at,
            });
        }
        Ok(out)
    }

    fn delete_attachment(&mut self, id: &str) -> AppResult<Option<String>> {
        let key: Option<String> = self
            .conn
            .query_row(
                "SELECT storage_key FROM note_attachments WHERE id = ?1",
                params![id],
                |r| r.get(0),
            )
            .optional()?;
        self.conn
            .execute("DELETE FROM note_attachments WHERE id = ?1", params![id])?;
        Ok(key)
    }

    fn list_backlink_note_ids(&self, target_title: &str) -> AppResult<Vec<String>> {
        let clean = target_title.trim();
        if clean.is_empty() {
            return Ok(Vec::new());
        }
        let mut stmt = self.conn.prepare(
            "SELECT source_note_id FROM note_links WHERE target_title = ?1 COLLATE NOCASE",
        )?;
        let rows = stmt.query_map(params![clean], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for id in rows {
            out.push(id?);
        }
        Ok(out)
    }

    fn get_sync_token(&self) -> AppResult<Option<String>> {
        self.conn
            .query_row(
                "SELECT value FROM app_meta WHERE key = 'sync_token'",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(Into::into)
    }

    fn set_sync_token(&mut self, token: &str) -> AppResult<()> {
        self.conn.execute(
            "INSERT INTO app_meta (key, value) VALUES ('sync_token', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![token],
        )?;
        Ok(())
    }

    fn mark_notes_synced(&mut self, ids: &[String]) -> AppResult<()> {
        let tx = self.conn.transaction()?;
        for id in ids {
            tx.execute("UPDATE notes SET dirty_sync = 0 WHERE id = ?1", params![id])?;
        }
        tx.commit()?;
        Ok(())
    }

    fn drain_sync_tombstones(&mut self) -> AppResult<Vec<String>> {
        let ids: Vec<String> = {
            let mut stmt = self.conn.prepare("SELECT note_id FROM sync_tombstones")?;
            let rows = stmt.query_map([], |r| r.get(0))?;
            let mut v = Vec::new();
            for id in rows {
                v.push(id?);
            }
            v
        };
        self.conn.execute("DELETE FROM sync_tombstones", [])?;
        Ok(ids)
    }
}

pub fn build_fts_prefix_query(raw: &str) -> Option<String> {
    let tokens: Vec<String> = raw
        .split(|c: char| !c.is_alphanumeric())
        .filter(|tok| !tok.is_empty())
        .map(|tok| format!("\"{tok}\"*"))
        .collect();

    if tokens.is_empty() {
        None
    } else {
        Some(tokens.join(" AND "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encryption_wipes_all_disk_plaintext_including_tags_views_and_attachments() {
        let mut repo = SqliteRepository::open_in_memory().unwrap();
        let mut note = Note::new(
            NoteType::Markdown,
            true,
            vec!["classified-tag/2026".into()],
            1_000,
        );
        note.title = "TopSecretProject".into();
        note.content = "LaunchCodeOmega99".into();
        repo.upsert_note(&note).unwrap();
        repo.record_revision(&note, 1_500, 10).unwrap();

        let sv = SmartView::from_dsl("ConfidentialView", "#classified-tag is:pinned", 1_600);
        repo.upsert_smart_view(&sv).unwrap();

        repo.insert_attachment(&AttachmentMeta {
            id: "att-secret-1".into(),
            note_id: note.id.clone(),
            filename: "secret-passport.png".into(),
            mime_type: "image/png".into(),
            byte_size: 4096,
            storage_key: "att-secret-1.blob".into(),
            sha256: "abc123".into(),
            created_at: 1_700,
        })
        .unwrap();

        // Enable Argon2id + XChaCha20-Poly1305 encryption
        repo.enable_encryption("pass-1234", KdfParams::new_fast_for_test())
            .unwrap();

        // 1. Verify raw disk tables contain ZERO plaintext across Notes, Tags, SmartViews, Attachments!
        let (raw_disk_title, raw_disk_content): (String, String) = repo
            .conn
            .query_row(
                "SELECT title, content FROM notes WHERE id = ?1",
                params![note.id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert!(raw_disk_title.starts_with("004:"));
        assert!(!raw_disk_content.contains("LaunchCodeOmega99"));

        let raw_tag_name: String = repo
            .conn
            .query_row("SELECT name FROM tags LIMIT 1", [], |r| r.get(0))
            .unwrap();
        assert!(raw_tag_name.starts_with("004:"));
        assert!(!raw_tag_name.contains("classified"));

        let (raw_sv_name, raw_sv_filter): (String, String) = repo
            .conn
            .query_row(
                "SELECT name, filter_json FROM saved_views WHERE id = ?1",
                params![sv.id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert!(raw_sv_name.starts_with("004:"));
        assert!(raw_sv_filter.starts_with("004:"));
        assert!(!raw_sv_name.contains("ConfidentialView"));

        let raw_att_fname: String = repo
            .conn
            .query_row(
                "SELECT filename FROM note_attachments WHERE id = 'att-secret-1'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(raw_att_fname.starts_with("004:"));
        assert!(!raw_att_fname.contains("passport"));

        let disk_fts_count: i64 = repo
            .conn
            .query_row("SELECT COUNT(*) FROM notes_fts", [], |r| r.get(0))
            .unwrap();
        assert_eq!(disk_fts_count, 0);

        // 2. While unlocked, RAM FTS5 AND encrypted tag search still find the note instantly!
        assert!(
            repo.search_note_ids("LaunchCode")
                .unwrap()
                .contains(&note.id)
        );
        assert!(
            repo.search_note_ids("#classified-tag")
                .unwrap()
                .contains(&note.id)
        );

        // 3. Locking wipes RAM key & RAM FTS5 index!
        repo.lock_vault();
        assert!(!repo.is_unlocked());
        assert!(repo.list_notes().is_err());
        assert!(repo.list_all_tags().is_err());
        assert!(repo.search_note_ids("LaunchCode").unwrap().is_empty());

        // 4. Unlocking with passcode restores full access to notes, tags, smart views, attachments & revisions!
        assert!(repo.unlock_vault("wrong").is_err());
        repo.unlock_vault("pass-1234").unwrap();
        let unlocked_notes = repo.list_notes().unwrap();
        assert_eq!(unlocked_notes[0].title, "TopSecretProject");
        assert_eq!(unlocked_notes[0].tags, vec!["classified-tag/2026"]);
        assert_eq!(repo.list_smart_views().unwrap()[0].name, "ConfidentialView");
        assert_eq!(
            repo.list_attachments(&note.id).unwrap()[0].filename,
            "secret-passport.png"
        );
        assert_eq!(
            repo.list_revisions(&note.id).unwrap()[0].content,
            "LaunchCodeOmega99"
        );
    }

    #[test]
    fn empty_tags_and_hierarchical_subtag_rename_persist() {
        let mut repo = SqliteRepository::open_in_memory().unwrap();
        repo.create_tag("empty-folder", 1_000).unwrap();
        assert_eq!(repo.list_all_tags().unwrap().len(), 1);
        assert_eq!(repo.list_all_tags().unwrap()[0].note_count, 0);

        let n = Note::new(
            NoteType::Markdown,
            false,
            vec!["work/2026/q4".into()],
            2_000,
        );
        repo.upsert_note(&n).unwrap();

        // Renaming parent `work` -> `company` automatically updates `work/2026/q4` -> `company/2026/q4`!
        repo.rename_tag_globally("work", "company", 3_000).unwrap();
        let reloaded = repo.list_notes().unwrap();
        assert_eq!(reloaded[0].tags, vec!["company/2026/q4"]);

        // Icon, favorite, and timestamps persist cleanly across renames
        repo.set_tag_icon("empty-folder", "check", 4_000).unwrap();
        repo.set_tag_favorite("empty-folder", true, 5_000).unwrap();
        repo.rename_tag_globally("empty-folder", "inbox", 6_000)
            .unwrap();
        let inbox = repo
            .list_all_tags()
            .unwrap()
            .into_iter()
            .find(|t| t.name == "inbox")
            .unwrap();
        assert_eq!(inbox.icon, "check");
        assert!(inbox.favorite);
        assert_eq!(inbox.created_at, 1_000);
        assert_eq!(inbox.updated_at, 6_000);
    }
}
