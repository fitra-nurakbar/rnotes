use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::rc::Rc;
use std::time::{Duration, Instant};

use chrono::{Local, TimeZone};
use rfd::FileDialog;
use slint::{
    ComponentHandle, Image, ModelRc, Rgba8Pixel, SharedPixelBuffer, SharedString, StyledText,
    Timer, TimerMode, VecModel,
};

use crate::config::{AppConfig, MAX_FONT_SIZE, MIN_FONT_SIZE};
use crate::crypto::VaultSession;
use crate::domain::editors::{
    SheetDoc, SuperBlockType, SuperDoc, TaskDoc, TotpDoc, generate_totp_code,
};
use crate::domain::note::{
    AttachmentMeta, Note, NoteSortOrder, NoteType, SortField, current_unix_ms, sort_note_refs,
};
use crate::domain::smart_view::SmartView;
use crate::domain::tag::{autocomplete_tags, build_tag_tree, normalize_tag_name};
use crate::error::AppResult;
use crate::services::attachments::{AttachmentStore, format_byte_size};
use crate::services::backup::{
    export_vault_zip_bytes, format_listed_html_article, format_single_note_export,
    import_text_file, maybe_run_scheduled_backup, parse_any_backup_bundle,
};
use crate::services::markdown::{
    ParsedKind, apply_markdown_smart_enter, complete_inline_wiki_link, count_in_note_matches,
    detect_inline_wiki_query, find_match_ranges, format_selection_or_cursor,
    highlight_code_to_styled_markup, parse_markdown_blocks, percent_decode_target,
    replace_all_in_note, toggle_checklist_at_offset,
};
use crate::services::note_service::NoteService;
use crate::services::sn_compat::{SnImportBundle, export_standard_notes_004_full};
use crate::{
    AppWindow, AttachmentItem, BacklinkItem, BlockKind, EditorMode, NavSection, NoteItem, NoteKind,
    PreviewBlock, RevisionItem, SheetCellItem, SheetRowItem, SmartViewItem, SortMode,
    SuperBlockItem, TagItem, TaskRowItem, Theme, TotpItem,
};

const AUTOSAVE_DEBOUNCE_MS: u64 = 300;
const REVISION_WINDOW_MS: i64 = 5 * 60 * 1000;

#[derive(Debug, Clone)]
enum PendingConfirm {
    DeleteNoteForever(String),
    EmptyTrash,
    DeleteTag(String),
}

#[derive(Debug, Clone)]
enum PendingPasscodeAction {
    ExportEncryptedSn004(PathBuf),
    ImportEncryptedBackup(String),
    VerifyPlainSn004Export(PathBuf),
    VerifyZipExport { path: PathBuf, only_selected: bool },
}

pub struct AppController {
    service: NoteService,
    attachments: AttachmentStore,
    config: AppConfig,
    notes: Vec<Note>,
    smart_views: Vec<SmartView>,
    active_section: NavSection,
    active_tag: String,
    active_smart_view_id: String,
    tag_filter_query: String,
    search_query: String,
    search_titles_only: bool,
    search_include_protected: bool,
    search_include_archived: bool,
    search_include_trashed: bool,
    search_filter_tags: Vec<String>,
    find_query: String,
    find_active_idx: usize,
    wiki_open_byte: Option<usize>,
    tag_draft: String,
    sort_order: NoteSortOrder,
    selected_note_id: String,
    draft_note: Option<Note>,
    multi_selected_ids: HashSet<String>,
    unlocked_protected_ids: HashSet<String>,
    dirty_note_id: Option<String>,
    last_revision_by_note: HashMap<String, i64>,
    last_activity: Instant,
    vault_locked: bool,
    pending_confirm: Option<PendingConfirm>,
    pending_passcode: Option<PendingPasscodeAction>,
}

impl AppController {
    pub fn new(
        service: NoteService,
        attachments: AttachmentStore,
        config: AppConfig,
    ) -> AppResult<Self> {
        let encrypted = service.is_encrypted()?;
        let vault_locked = encrypted && !service.is_unlocked();

        let notes = if vault_locked {
            Vec::new()
        } else {
            service.list_notes()?
        };
        let smart_views = if vault_locked {
            Vec::new()
        } else {
            service.list_smart_views().unwrap_or_default()
        };

        let field = match config.sort_mode.as_str() {
            "created" => SortField::Created,
            "title" => SortField::Title,
            _ => SortField::Updated,
        };
        let sort_order = NoteSortOrder {
            field,
            ascending: config.sort_ascending,
        };

        let selected_note_id = notes
            .iter()
            .find(|n| !n.trashed && !n.archived)
            .or_else(|| notes.iter().find(|n| !n.trashed))
            .map(|n| n.id.clone())
            .unwrap_or_default();

        let mut ctrl = Self {
            service,
            attachments,
            config,
            notes,
            smart_views,
            active_section: NavSection::All,
            active_tag: String::new(),
            active_smart_view_id: String::new(),
            tag_filter_query: String::new(),
            search_query: String::new(),
            search_titles_only: false,
            search_include_protected: true,
            search_include_archived: false,
            search_include_trashed: false,
            search_filter_tags: Vec::new(),
            find_query: String::new(),
            find_active_idx: 0,
            wiki_open_byte: None,
            tag_draft: String::new(),
            sort_order,
            selected_note_id,
            draft_note: None,
            multi_selected_ids: HashSet::new(),
            unlocked_protected_ids: HashSet::new(),
            dirty_note_id: None,
            last_revision_by_note: HashMap::new(),
            last_activity: Instant::now(),
            vault_locked,
            pending_confirm: None,
            pending_passcode: None,
        };

        if !ctrl.vault_locked {
            ctrl.run_auto_backup_if_due();
        }

        Ok(ctrl)
    }

    fn run_auto_backup_if_due(&mut self) {
        let extra_tags: Vec<String> = self
            .service
            .list_all_tags()
            .unwrap_or_default()
            .into_iter()
            .map(|t| t.name)
            .collect();
        if let Ok(Some(ts)) = maybe_run_scheduled_backup(
            &self.config.auto_backup_schedule,
            self.config.last_auto_backup_ms,
            self.config.max_backup_snapshots,
            &self.notes,
            &extra_tags,
            &self.smart_views,
            self.service.active_crypto(),
        ) {
            self.config.last_auto_backup_ms = ts;
            let _ = self.config.save();
        }
    }

    fn apply_import_bundle(&mut self, bundle: SnImportBundle) -> AppResult<usize> {
        let count = self.service.import_notes(&bundle.notes)?;
        for tag in &bundle.empty_tags {
            let _ = self.service.create_tag(tag);
        }
        for sv in &bundle.smart_views {
            let _ = self.service.upsert_smart_view(sv);
        }
        let _ = self.reload_from_db();
        if self.selected_note_id.is_empty()
            && let Some(first) = bundle.notes.first()
        {
            self.selected_note_id = first.id.clone();
        }
        Ok(count)
    }

    fn has_protected_notes(&self, subset: &[Note]) -> bool {
        self.service.is_encrypted().unwrap_or(false)
            && subset.iter().any(|n| !n.trashed && n.protected)
    }

    pub fn touch_activity(&mut self) {
        self.last_activity = Instant::now();
    }

    pub fn apply_initial_config(&self, ui: &AppWindow) {
        let theme = ui.global::<Theme>();
        theme.set_palette_index(self.config.effective_palette_index());
        theme.set_font_size_px(self.config.font_size);

        ui.set_theme_preset(SharedString::from(&self.config.theme_preset));
        ui.set_include_subtags(self.config.include_subtags);
        ui.set_auto_lock_minutes(self.config.auto_lock_minutes as i32);
        ui.set_auto_backup_schedule(SharedString::from(&self.config.auto_backup_schedule));

        ui.set_sidebar_width_px(self.config.sidebar_width);
        ui.set_note_list_width_px(self.config.note_list_width);
        ui.set_sidebar_collapsed(self.config.sidebar_collapsed);
        ui.set_focus_mode(self.config.focus_mode);
        ui.set_compact_list(self.config.compact_list);

        let editor_mode = match self.config.editor_mode.as_str() {
            "edit" => EditorMode::Edit,
            "preview" => EditorMode::Preview,
            _ => EditorMode::Split,
        };
        ui.set_editor_mode(editor_mode);

        let sort_mode = match self.sort_order.field {
            SortField::Updated => SortMode::Updated,
            SortField::Created => SortMode::Created,
            SortField::Title => SortMode::Title,
        };
        ui.set_sort_mode(sort_mode);
        ui.set_sort_ascending(self.sort_order.ascending);

        ui.set_show_note_preview(self.config.show_note_preview);
        ui.set_show_note_date(self.config.show_note_date);
        ui.set_show_note_tags(self.config.show_note_tags);
        ui.set_show_note_icon(self.config.show_note_icon);
        ui.set_show_pinned(self.config.show_pinned);
        ui.set_show_protected(self.config.show_protected);
        ui.set_show_archived(self.config.show_archived);
        ui.set_show_trashed(self.config.show_trashed);
        ui.set_default_note_kind(config_str_to_note_kind(&self.config.default_note_kind));
        ui.set_default_title_format(SharedString::from(&self.config.default_title_format));
    }

    fn reload_from_db(&mut self) -> AppResult<()> {
        if self.vault_locked {
            self.notes.clear();
            self.smart_views.clear();
            return Ok(());
        }
        self.notes = self.service.list_notes()?;
        self.smart_views = self.service.list_smart_views().unwrap_or_default();
        Ok(())
    }

    /// Flushes any pending debounced note edit to SQLite immediately and records session revision if due.
    pub fn flush_dirty(&mut self, ui: Option<&AppWindow>) {
        let Some(dirty_id) = self.dirty_note_id.take() else {
            return;
        };
        let Some(note) = self.notes.iter().find(|n| n.id == dirty_id).cloned() else {
            return;
        };

        let result = self.service.save_note(&note);
        let now = current_unix_ms();
        let last_rev = self
            .last_revision_by_note
            .get(&note.id)
            .copied()
            .unwrap_or(0);
        if !note.content.trim().is_empty()
            && (now - last_rev >= REVISION_WINDOW_MS)
            && self.service.record_revision(&note).is_ok()
        {
            self.last_revision_by_note.insert(note.id.clone(), now);
        }

        if let Some(ui) = ui {
            ui.set_is_saving(false);
            match result {
                Ok(()) => ui.set_save_status(SharedString::from("All changes saved")),
                Err(err) => ui.set_save_status(SharedString::from(format!("Save error: {err}"))),
            }
        }
    }

    pub fn sync_all(&mut self, ui: &AppWindow) {
        let encrypted = self.service.is_encrypted().unwrap_or(false);
        ui.set_encryption_enabled(encrypted);
        ui.set_vault_locked(self.vault_locked);

        if self.vault_locked {
            ui.set_notes(ModelRc::new(VecModel::from(Vec::<NoteItem>::new())));
            ui.set_tags(ModelRc::new(VecModel::from(Vec::<TagItem>::new())));
            ui.set_smart_views(ModelRc::new(VecModel::from(Vec::<SmartViewItem>::new())));
            ui.set_has_note(false);
            return;
        }

        if self.active_section == NavSection::SmartView
            && !self
                .smart_views
                .iter()
                .any(|sv| sv.id == self.active_smart_view_id)
        {
            self.active_section = NavSection::All;
            self.active_smart_view_id.clear();
        }

        self.sync_sidebar(ui, encrypted);
        self.sync_note_list(ui);
        self.sync_editor(ui);
    }

    fn sync_sidebar(&self, ui: &AppWindow, encrypted: bool) {
        let non_trashed: Vec<&Note> = self.notes.iter().filter(|n| !n.trashed).collect();
        let all_count = non_trashed.iter().filter(|n| !n.archived).count() as i32;
        let pinned_count = non_trashed.iter().filter(|n| n.pinned).count() as i32;
        let starred_count = non_trashed.iter().filter(|n| n.starred).count() as i32;
        let archived_count = non_trashed.iter().filter(|n| n.archived).count() as i32;
        let untagged_count = non_trashed
            .iter()
            .filter(|n| !n.archived && n.tags.is_empty())
            .count() as i32;
        let trash_count = self.notes.iter().filter(|n| n.trashed).count() as i32;

        let all_tags = self.service.list_all_tags().unwrap_or_default();
        let active_note_tags: Vec<Vec<String>> = non_trashed
            .iter()
            .filter(|n| !n.archived)
            .map(|n| n.tags.clone())
            .collect();
        let tree_nodes = build_tag_tree(&all_tags, &active_note_tags);
        let active_tag_node = tree_nodes
            .iter()
            .find(|node| node.full_name.eq_ignore_ascii_case(&self.active_tag));
        let active_tag_icon = active_tag_node.map(|n| n.icon.clone()).unwrap_or_default();
        let active_tag_has_children = active_tag_node.is_some_and(|n| n.has_children);

        let tag_filter = self.tag_filter_query.trim().to_lowercase();

        let tag_items: Vec<TagItem> = tree_nodes
            .into_iter()
            .filter(|node| {
                tag_filter.is_empty()
                    || node.full_name.to_lowercase().contains(&tag_filter)
                    || node.display_name.to_lowercase().contains(&tag_filter)
            })
            .map(|node| TagItem {
                id: SharedString::from(&node.id),
                full_name: SharedString::from(&node.full_name),
                display_name: SharedString::from(&node.display_name),
                depth: if tag_filter.is_empty() {
                    node.depth as i32
                } else {
                    0
                },
                count: node.note_count as i32,
                has_children: tag_filter.is_empty() && node.has_children,
                expanded: node.expanded,
                icon: SharedString::from(&node.icon),
                favorite: node.favorite,
                created_label: SharedString::from(format_tag_timestamp(node.created_at)),
                updated_label: SharedString::from(format_tag_timestamp(node.updated_at)),
            })
            .collect();

        let now = current_unix_ms();
        let sv_items: Vec<SmartViewItem> = self
            .smart_views
            .iter()
            .map(|sv| {
                let cnt = self.notes.iter().filter(|n| sv.matches(n, now)).count() as i32;
                SmartViewItem {
                    id: SharedString::from(&sv.id),
                    name: SharedString::from(&sv.name),
                    dsl: SharedString::from(sv.to_dsl()),
                    count: cnt,
                }
            })
            .collect();

        let status_label = if encrypted {
            "Encrypted Vault"
        } else {
            "Local Vault"
        };

        ui.set_active_section(self.active_section);
        ui.set_active_tag_id(SharedString::from(&self.active_tag));
        ui.set_active_tag_icon(SharedString::from(active_tag_icon));
        ui.set_active_tag_has_children(active_tag_has_children);
        ui.set_active_smart_view_id(SharedString::from(&self.active_smart_view_id));
        ui.set_all_count(all_count);
        ui.set_pinned_count(pinned_count);
        ui.set_starred_count(starred_count);
        ui.set_archived_count(archived_count);
        ui.set_untagged_count(untagged_count);
        ui.set_trash_count(trash_count);
        ui.set_tags(ModelRc::new(VecModel::from(tag_items)));
        ui.set_smart_views(ModelRc::new(VecModel::from(sv_items)));
        ui.set_vault_status_label(SharedString::from(status_label));
    }

    fn active_search_filter_count(&self) -> usize {
        let mut count = 0usize;
        if self.search_titles_only {
            count += 1;
        }
        if !self.search_include_protected {
            count += 1;
        }
        if self.search_include_archived {
            count += 1;
        }
        if self.search_include_trashed {
            count += 1;
        }
        count + self.search_filter_tags.len()
    }

    fn has_active_search(&self) -> bool {
        !self.search_query.trim().is_empty() || self.active_search_filter_count() > 0
    }

    fn note_matches_tag(note: &Note, target_tag: &str, include_subtags: bool) -> bool {
        let target = target_tag.to_lowercase();
        let prefix = format!("{target}/");
        note.tags.iter().any(|t| {
            let lower = t.to_lowercase();
            lower == target || (include_subtags && lower.starts_with(&prefix))
        })
    }

    fn filtered_notes(&self) -> Vec<&Note> {
        let q = self.search_query.trim();
        let fts_matches = if q.is_empty() || self.search_titles_only {
            None
        } else {
            self.service.search_note_ids(q).ok()
        };
        let q_lower = q.to_lowercase();
        let now = current_unix_ms();
        let active_sv = if self.active_section == NavSection::SmartView {
            self.smart_views
                .iter()
                .find(|sv| sv.id == self.active_smart_view_id)
        } else {
            None
        };

        let is_searching = self.has_active_search();
        let allow_protected = if is_searching {
            self.search_include_protected
        } else {
            self.config.show_protected
        };
        let allow_archived = if is_searching {
            self.search_include_archived
        } else {
            self.config.show_archived
        };
        let allow_trashed = if is_searching {
            self.search_include_trashed
        } else {
            self.config.show_trashed
        };

        let mut list: Vec<&Note> = self
            .notes
            .iter()
            .filter(|note| match self.active_section {
                NavSection::All => {
                    (!note.trashed || allow_trashed)
                        && (!note.archived || allow_archived)
                        && (!note.pinned || self.config.show_pinned)
                        && (!note.protected || allow_protected)
                }
                NavSection::Pinned => {
                    !note.trashed && note.pinned && (!note.protected || allow_protected)
                }
                NavSection::Starred => {
                    !note.trashed && note.starred && (!note.protected || allow_protected)
                }
                NavSection::Archived => {
                    !note.trashed && note.archived && (!note.protected || allow_protected)
                }
                NavSection::Untagged => {
                    (!note.trashed || allow_trashed)
                        && (!note.archived || allow_archived)
                        && note.tags.is_empty()
                        && (!note.pinned || self.config.show_pinned)
                        && (!note.protected || allow_protected)
                }
                NavSection::Trash => note.trashed && (!note.protected || allow_protected),
                NavSection::Tag => {
                    (!note.trashed || allow_trashed)
                        && (!note.archived || allow_archived)
                        && (!note.pinned || self.config.show_pinned)
                        && (!note.protected || allow_protected)
                        && Self::note_matches_tag(
                            note,
                            &self.active_tag,
                            self.config.include_subtags,
                        )
                }
                NavSection::SmartView => active_sv.is_some_and(|sv| sv.matches(note, now)),
            })
            .filter(|note| {
                self.search_filter_tags
                    .iter()
                    .all(|ft| Self::note_matches_tag(note, ft, self.config.include_subtags))
            })
            .filter(|note| {
                if q.is_empty() {
                    true
                } else if self.search_titles_only {
                    note.title.to_lowercase().contains(&q_lower)
                } else {
                    fts_matches
                        .as_ref()
                        .is_some_and(|ids| ids.contains(&note.id))
                }
            })
            .collect();

        sort_note_refs(&mut list, self.sort_order);
        list
    }

    fn active_note(&self) -> Option<&Note> {
        self.draft_note
            .as_ref()
            .or_else(|| self.notes.iter().find(|n| n.id == self.selected_note_id))
    }

    fn discard_draft(&mut self) {
        self.draft_note = None;
    }

    fn commit_draft(&mut self) -> bool {
        let Some(draft) = self.draft_note.take() else {
            return false;
        };
        let _ = self.service.save_note(&draft);
        self.selected_note_id = draft.id.clone();
        self.notes.insert(0, draft);
        true
    }

    fn open_draft_note(&mut self, note_type: NoteType) -> bool {
        if matches!(
            self.active_section,
            NavSection::Trash | NavSection::Archived
        ) {
            self.active_section = NavSection::All;
        }
        let pinned = self.active_section == NavSection::Pinned;
        let starred = self.active_section == NavSection::Starred;
        let tags: Vec<String> =
            if self.active_section == NavSection::Tag && !self.active_tag.is_empty() {
                vec![self.active_tag.clone()]
            } else {
                Vec::new()
            };

        if let Some(existing) = &self.draft_note
            && existing.note_type == note_type
        {
            return false;
        }

        let now = current_unix_ms();
        let mut draft = Note::new(note_type, pinned, tags, now);
        draft.starred = starred;
        let formatted_title =
            format_default_note_title(&self.config.default_title_format, draft.created_at);
        if !formatted_title.is_empty() {
            draft.title = formatted_title;
        }
        if note_type == NoteType::Authenticator {
            self.unlocked_protected_ids.insert(draft.id.clone());
        }
        self.draft_note = Some(draft);
        self.selected_note_id.clear();
        self.multi_selected_ids.clear();
        true
    }

    fn create_note_with_defaults(&mut self, ui: &AppWindow, note_type: NoteType) {
        self.touch_activity();
        self.flush_dirty(Some(ui));

        if self.has_active_search() {
            self.search_query.clear();
            self.search_filter_tags.clear();
            self.search_titles_only = false;
            self.search_include_protected = true;
            self.search_include_archived = false;
            self.search_include_trashed = false;
            ui.set_search_query(SharedString::default());
        }

        self.open_draft_note(note_type);
        ui.set_save_status(SharedString::from("New draft — type to save"));
        self.sync_all(ui);
    }

    fn sync_note_list(&mut self, ui: &AppWindow) {
        let now = current_unix_ms();
        let has_draft = self.draft_note.is_some();
        let (next_selected, visible_ids) = {
            let visible = self.filtered_notes();
            let next_sel = if has_draft {
                String::new()
            } else if !self.selected_note_id.is_empty()
                && !visible.iter().any(|n| n.id == self.selected_note_id)
            {
                visible.first().map(|n| n.id.clone()).unwrap_or_default()
            } else if self.selected_note_id.is_empty() && !visible.is_empty() {
                visible[0].id.clone()
            } else {
                self.selected_note_id.clone()
            };
            let ids: HashSet<String> = visible.iter().map(|n| n.id.clone()).collect();
            (next_sel, ids)
        };
        self.selected_note_id = next_selected;
        self.multi_selected_ids
            .retain(|id| visible_ids.contains(id));

        let visible = self.filtered_notes();
        let items: Vec<NoteItem> = visible
            .iter()
            .map(|note| {
                let unlocked_prot = self.unlocked_protected_ids.contains(&note.id);
                let kind_badge = match note.note_type {
                    NoteType::Markdown => "",
                    NoteType::Plain => "TXT",
                    NoteType::Code => "CODE",
                    NoteType::Tasks => "TASKS",
                    NoteType::Super => "SUPER",
                    NoteType::Authenticator => "2FA",
                    NoteType::Spreadsheet => "SHEET",
                };
                NoteItem {
                    id: SharedString::from(&note.id),
                    title: SharedString::from(note.display_title()),
                    preview: SharedString::from(note.preview_snippet(unlocked_prot)),
                    updated_label: SharedString::from(note.relative_updated_label(now)),
                    pinned: note.pinned,
                    starred: note.starred,
                    archived: note.archived,
                    trashed: note.trashed,
                    locked: note.locked,
                    protected: note.protected,
                    multi_selected: self.multi_selected_ids.contains(&note.id),
                    kind_badge: SharedString::from(kind_badge),
                    tag_summary: SharedString::from(note.tag_summary()),
                    checklist_summary: SharedString::from(note.checklist_summary()),
                    tags: ModelRc::new(VecModel::from(
                        note.tags
                            .iter()
                            .take(3)
                            .map(SharedString::from)
                            .collect::<Vec<_>>(),
                    )),
                }
            })
            .collect();

        let is_search_active = self.has_active_search();
        let filter_count = self.active_search_filter_count() as i32;
        let result_count = items.len();

        let section_title = if is_search_active {
            if result_count == 1 {
                "1 search result".to_string()
            } else {
                format!("{result_count} search results")
            }
        } else {
            match self.active_section {
                NavSection::All => "Notes".to_string(),
                NavSection::Pinned => "Pinned".to_string(),
                NavSection::Starred => "Starred".to_string(),
                NavSection::Archived => "Archived".to_string(),
                NavSection::Untagged => "Untagged".to_string(),
                NavSection::Trash => "Trash".to_string(),
                NavSection::Tag => self.active_tag.clone(),
                NavSection::SmartView => self
                    .smart_views
                    .iter()
                    .find(|sv| sv.id == self.active_smart_view_id)
                    .map(|sv| sv.name.clone())
                    .unwrap_or_else(|| "Smart View".to_string()),
            }
        };

        ui.set_is_search_active(is_search_active);
        ui.set_active_search_filter_count(filter_count);
        ui.set_search_titles_only(self.search_titles_only);
        ui.set_search_include_protected(self.search_include_protected);
        ui.set_search_include_archived(self.search_include_archived);
        ui.set_search_include_trashed(self.search_include_trashed);
        ui.set_search_filter_tags(ModelRc::new(VecModel::from(
            self.search_filter_tags
                .iter()
                .map(SharedString::from)
                .collect::<Vec<_>>(),
        )));
        ui.set_section_title(SharedString::from(section_title));
        ui.set_notes(ModelRc::new(VecModel::from(items)));
        ui.set_selected_note_id(SharedString::from(&self.selected_note_id));
        ui.set_multi_count(self.multi_selected_ids.len() as i32);
    }

    fn sync_editor(&self, ui: &AppWindow) {
        let Some(note) = self.active_note() else {
            ui.set_has_note(false);
            ui.set_note_title(SharedString::default());
            ui.set_note_content(SharedString::default());
            ui.set_note_tags(ModelRc::new(VecModel::from(Vec::<SharedString>::new())));
            ui.set_tag_suggestions(ModelRc::new(VecModel::from(Vec::<SharedString>::new())));
            ui.set_preview_blocks(ModelRc::new(VecModel::from(Vec::<PreviewBlock>::new())));
            ui.set_attachments(ModelRc::new(VecModel::from(Vec::<AttachmentItem>::new())));
            ui.set_backlinks(ModelRc::new(VecModel::from(Vec::<BacklinkItem>::new())));
            ui.set_checklist_done(0);
            ui.set_checklist_total(0);
            ui.set_stats_label(SharedString::from("0 words, 0 chars"));
            ui.set_updated_label(SharedString::default());
            return;
        };

        let now = current_unix_ms();
        let protected_unlocked = !note.protected || self.unlocked_protected_ids.contains(&note.id);

        ui.set_has_note(true);
        ui.set_note_kind(note_type_to_slint(note.note_type));
        ui.set_code_lang(SharedString::from(&note.code_lang));
        ui.set_is_pinned(note.pinned);
        ui.set_is_starred(note.starred);
        ui.set_is_archived(note.archived);
        ui.set_is_trashed(note.trashed);
        ui.set_is_locked(note.locked);
        ui.set_is_protected(note.protected);
        ui.set_protected_unlocked(protected_unlocked);

        let tag_chips: Vec<SharedString> = note.tags.iter().map(SharedString::from).collect();
        ui.set_note_tags(ModelRc::new(VecModel::from(tag_chips)));

        let all_tags = self.service.list_all_tags().unwrap_or_default();
        let suggestions: Vec<SharedString> =
            autocomplete_tags(&all_tags, &note.tags, &self.tag_draft, 5)
                .into_iter()
                .map(SharedString::from)
                .collect();
        ui.set_tag_suggestions(ModelRc::new(VecModel::from(suggestions)));

        let backlinks: Vec<BacklinkItem> = self
            .service
            .find_backlinks(&self.notes, note)
            .into_iter()
            .map(|src| BacklinkItem {
                id: SharedString::from(&src.id),
                title: SharedString::from(src.display_title()),
            })
            .collect();
        ui.set_backlinks(ModelRc::new(VecModel::from(backlinks)));

        let note_attachments = self.service.list_attachments(&note.id).unwrap_or_default();
        let attachment_items: Vec<AttachmentItem> = note_attachments
            .iter()
            .map(|a| AttachmentItem {
                id: SharedString::from(&a.id),
                filename: SharedString::from(&a.filename),
                size_label: SharedString::from(format_byte_size(a.byte_size)),
                is_image: a.mime_type.starts_with("image/"),
            })
            .collect();
        ui.set_attachments(ModelRc::new(VecModel::from(attachment_items)));

        if ui.get_note_title().as_str() != note.title {
            ui.set_note_title(SharedString::from(&note.title));
        }

        if !protected_unlocked {
            ui.set_stats_label(SharedString::from("Protected note (locked)"));
            ui.set_updated_label(SharedString::from(format!(
                "Updated {}",
                note.relative_updated_label(now)
            )));
            return;
        }

        if ui.get_note_content().as_str() != note.content {
            ui.set_note_content(SharedString::from(&note.content));
        }

        let (done, total) = note.checklist_counts();
        ui.set_checklist_done(done as i32);
        ui.set_checklist_total(total as i32);
        ui.set_stats_label(SharedString::from(note.stats_label()));
        ui.set_updated_label(SharedString::from(format!(
            "Updated {}",
            note.relative_updated_label(now)
        )));

        let match_cnt = count_in_note_matches(&note.content, &self.find_query);
        ui.set_find_match_count(match_cnt as i32);
        ui.set_find_active_index(if match_cnt == 0 {
            0
        } else {
            (self.find_active_idx.min(match_cnt - 1)) as i32
        });
        if self.wiki_open_byte.is_none() {
            ui.set_wiki_suggestions(ModelRc::new(VecModel::from(Vec::<SharedString>::new())));
        }

        let dark_mode = ui.global::<Theme>().get_dark_mode();
        self.sync_specialized_models(ui, note, &note_attachments, dark_mode);
    }

    fn sync_specialized_models(
        &self,
        ui: &AppWindow,
        note: &Note,
        note_attachments: &[AttachmentMeta],
        dark_mode: bool,
    ) {
        match note.note_type {
            NoteType::Markdown => {
                let blocks = build_slint_preview_blocks(
                    &note.content,
                    note_attachments,
                    &self.attachments,
                    self.service.active_crypto(),
                    dark_mode,
                );
                ui.set_preview_blocks(ModelRc::new(VecModel::from(blocks)));
            }
            NoteType::Code => {
                let markup =
                    highlight_code_to_styled_markup(&note.content, &note.code_lang, dark_mode);
                let styled = StyledText::from_markdown(&markup)
                    .unwrap_or_else(|_| StyledText::from_plain_text(&note.content));
                ui.set_highlighted_code(styled);
            }
            NoteType::Tasks => {
                let doc = TaskDoc::parse_or_migrate(&note.content);
                let items: Vec<TaskRowItem> = doc
                    .tasks
                    .into_iter()
                    .map(|t| TaskRowItem {
                        id: SharedString::from(t.id),
                        text: SharedString::from(t.text),
                        completed: t.completed,
                    })
                    .collect();
                ui.set_task_items(ModelRc::new(VecModel::from(items)));
            }
            NoteType::Super => {
                let doc = SuperDoc::parse_or_migrate(&note.content);
                let items: Vec<SuperBlockItem> = doc
                    .blocks
                    .into_iter()
                    .map(|b| {
                        let btype = match b.block_type {
                            SuperBlockType::Heading1 => "heading1",
                            SuperBlockType::Heading2 => "heading2",
                            SuperBlockType::Paragraph => "paragraph",
                            SuperBlockType::Checklist => "checklist",
                            SuperBlockType::Callout => "callout",
                            SuperBlockType::Toggle => "toggle",
                            SuperBlockType::Quote => "quote",
                            SuperBlockType::Code => "code",
                            SuperBlockType::Divider => "divider",
                        };
                        SuperBlockItem {
                            id: SharedString::from(b.id),
                            block_type: SharedString::from(btype),
                            text: SharedString::from(b.text),
                            secondary_text: SharedString::from(b.secondary_text),
                            checked: b.checked,
                            expanded: b.expanded,
                        }
                    })
                    .collect();
                ui.set_super_blocks(ModelRc::new(VecModel::from(items)));
            }
            NoteType::Authenticator => {
                self.refresh_totp_model(ui, &note.content);
            }
            NoteType::Spreadsheet => {
                let doc = SheetDoc::parse_or_default(&note.content);
                let mut rows = Vec::with_capacity(doc.rows);
                for r in 0..doc.rows {
                    let mut cells = Vec::with_capacity(doc.cols);
                    for c in 0..doc.cols {
                        cells.push(SheetCellItem {
                            row: r as i32,
                            col: c as i32,
                            raw: SharedString::from(doc.get_raw(r, c)),
                            display: SharedString::from(doc.evaluate_cell(r, c)),
                        });
                    }
                    rows.push(SheetRowItem {
                        row_index: r as i32,
                        cells: ModelRc::new(VecModel::from(cells)),
                    });
                }
                ui.set_sheet_rows(ModelRc::new(VecModel::from(rows)));
            }
            NoteType::Plain => {}
        }
    }

    fn refresh_totp_model(&self, ui: &AppWindow, raw_content: &str) {
        let doc = TotpDoc::parse_or_default(raw_content);
        let unix_secs = (current_unix_ms().max(0) as u64) / 1000;
        let items: Vec<TotpItem> = doc
            .accounts
            .iter()
            .map(|acc| {
                let (code, rem) =
                    generate_totp_code(acc, unix_secs).unwrap_or_else(|_| ("ERR".to_string(), 0));
                TotpItem {
                    id: SharedString::from(&acc.id),
                    issuer: SharedString::from(&acc.issuer),
                    account: SharedString::from(&acc.account),
                    code: SharedString::from(code),
                    seconds_left: rem as i32,
                }
            })
            .collect();
        ui.set_totp_tokens(ModelRc::new(VecModel::from(items)));
    }

    fn persist_config(&self, ui: &AppWindow) {
        if let Err(err) = self.config.save() {
            ui.set_save_status(SharedString::from(format!("Config warning: {err}")));
        }
    }

    /// Saves metadata-only mutations WITHOUT altering `note.updated_at` (Standard Notes parity!).
    fn save_metadata_only(&mut self, note_id: &str, ui: &AppWindow, status_msg: &str) {
        if self.dirty_note_id.as_deref() == Some(note_id) {
            self.dirty_note_id = None;
        }
        if let Some(note) = self.notes.iter().find(|n| n.id == note_id).cloned() {
            match self.service.save_note(&note) {
                Ok(()) => ui.set_save_status(SharedString::from(status_msg)),
                Err(e) => ui.set_save_status(SharedString::from(format!("Save error: {e}"))),
            }
        }
        self.sync_all(ui);
    }

    /// Saves a content mutation on the selected note immediately and refreshes UI.
    fn save_active_content_immediately(&mut self, new_content: String, ui: &AppWindow) {
        let id = self.selected_note_id.clone();
        let Some(note) = self.notes.iter_mut().find(|n| n.id == id && !n.locked) else {
            return;
        };
        note.content = new_content;
        note.updated_at = current_unix_ms();
        note.dirty_sync = true;
        let snapshot = note.clone();
        self.dirty_note_id = None;

        if let Err(e) = self.service.save_note(&snapshot) {
            ui.set_save_status(SharedString::from(format!("Save error: {e}")));
        } else {
            ui.set_save_status(SharedString::from("All changes saved"));
        }
        ui.set_note_content(SharedString::from(&snapshot.content));
        self.sync_all(ui);
    }

    fn open_confirm(
        &mut self,
        ui: &AppWindow,
        action: PendingConfirm,
        title: &str,
        message: &str,
        button_label: &str,
    ) {
        self.pending_confirm = Some(action);
        ui.set_confirm_title(SharedString::from(title));
        ui.set_confirm_message(SharedString::from(message));
        ui.set_confirm_button_label(SharedString::from(button_label));
        ui.set_show_confirm(true);
    }

    fn lock_vault_internal(&mut self, ui: &AppWindow) {
        if !self.service.is_encrypted().unwrap_or(false) {
            return;
        }
        self.flush_dirty(Some(ui));
        self.service.lock_vault();
        self.vault_locked = true;
        self.discard_draft();
        self.notes.clear();
        self.smart_views.clear();
        self.multi_selected_ids.clear();
        self.unlocked_protected_ids.clear();
        ui.set_lock_error_message(SharedString::default());
        ui.set_show_settings(false);
        ui.set_show_history(false);
        self.sync_all(ui);
    }

    fn refresh_history_modal(&self, ui: &AppWindow) {
        let revs = self
            .service
            .list_revisions(&self.selected_note_id)
            .unwrap_or_default();
        let items: Vec<RevisionItem> = revs
            .into_iter()
            .map(|r| {
                let ts = Local
                    .timestamp_millis_opt(r.created_at)
                    .single()
                    .map(|dt| dt.format("%Y-%m-%d %H:%M:%S").to_string())
                    .unwrap_or_else(|| r.created_at.to_string());
                let words = r.content.split_whitespace().count();
                let chars = r.content.chars().count();
                RevisionItem {
                    id: SharedString::from(r.id),
                    timestamp_label: SharedString::from(ts),
                    summary: SharedString::from(format!(
                        "{} · {} words, {} chars",
                        r.note_type.label(),
                        words,
                        chars
                    )),
                    title: SharedString::from(r.title),
                    content: SharedString::from(r.content),
                }
            })
            .collect();
        ui.set_revisions(ModelRc::new(VecModel::from(items)));
    }

    fn export_single_note_by_id(&self, note_id: &str, ui: &AppWindow) {
        let Some(note) = self.notes.iter().find(|n| n.id == note_id) else {
            return;
        };
        let (suggested_name, formatted_body) = format_single_note_export(note);
        let Some(path) = FileDialog::new()
            .set_title("Export Note")
            .set_file_name(&suggested_name)
            .save_file()
        else {
            return;
        };
        match fs::write(&path, formatted_body) {
            Ok(()) => ui.set_save_status(SharedString::from("Exported note")),
            Err(err) => ui.set_save_status(SharedString::from(format!("Export failed: {err}"))),
        }
    }
}

fn format_tag_timestamp(ms: i64) -> String {
    if ms <= 0 {
        return String::new();
    }
    Local
        .timestamp_millis_opt(ms)
        .single()
        .map(|dt| dt.format("%a, %b %d, %Y %-I:%M:%S %p").to_string())
        .unwrap_or_default()
}

fn migrate_note_content(from: NoteType, to: NoteType, content: &str) -> String {
    match (from, to) {
        (_, NoteType::Tasks) => TaskDoc::parse_or_migrate(content).to_json(),
        (NoteType::Tasks, NoteType::Markdown | NoteType::Plain) => {
            TaskDoc::parse_or_migrate(content).to_markdown()
        }
        (_, NoteType::Super) => SuperDoc::parse_or_migrate(content).to_json(),
        (NoteType::Super, NoteType::Markdown | NoteType::Plain) => {
            SuperDoc::parse_or_migrate(content).to_markdown()
        }
        (_, NoteType::Authenticator) => TotpDoc::parse_or_default(content).to_json(),
        (_, NoteType::Spreadsheet) => SheetDoc::parse_or_default(content).to_json(),
        _ => content.to_string(),
    }
}

fn format_default_note_title(fmt: &str, now_ms: i64) -> String {
    let Some(dt) = Local.timestamp_millis_opt(now_ms).single() else {
        return String::new();
    };
    match fmt {
        "date" => dt.format("%A, %b %-d, %Y").to_string(),
        "iso" => dt.format("%Y-%m-%d").to_string(),
        "empty" => String::new(),
        _ => dt.format("%A, %b %-d, %Y, %-I:%M %p").to_string(),
    }
}

fn config_str_to_note_kind(s: &str) -> NoteKind {
    match s {
        "plain" => NoteKind::Plain,
        "code" => NoteKind::Code,
        "tasks" => NoteKind::Tasks,
        "super" => NoteKind::SuperDoc,
        "authenticator" => NoteKind::Authenticator,
        "spreadsheet" => NoteKind::Spreadsheet,
        _ => NoteKind::Markdown,
    }
}

fn note_kind_to_config_str(k: NoteKind) -> &'static str {
    match k {
        NoteKind::Plain => "plain",
        NoteKind::Markdown => "markdown",
        NoteKind::Code => "code",
        NoteKind::Tasks => "tasks",
        NoteKind::SuperDoc => "super",
        NoteKind::Authenticator => "authenticator",
        NoteKind::Spreadsheet => "spreadsheet",
    }
}

fn note_type_to_slint(nt: NoteType) -> NoteKind {
    match nt {
        NoteType::Plain => NoteKind::Plain,
        NoteType::Markdown => NoteKind::Markdown,
        NoteType::Code => NoteKind::Code,
        NoteType::Tasks => NoteKind::Tasks,
        NoteType::Super => NoteKind::SuperDoc,
        NoteType::Authenticator => NoteKind::Authenticator,
        NoteType::Spreadsheet => NoteKind::Spreadsheet,
    }
}

fn slint_to_note_type(nk: NoteKind) -> NoteType {
    match nk {
        NoteKind::Plain => NoteType::Plain,
        NoteKind::Markdown => NoteType::Markdown,
        NoteKind::Code => NoteType::Code,
        NoteKind::Tasks => NoteType::Tasks,
        NoteKind::SuperDoc => NoteType::Super,
        NoteKind::Authenticator => NoteType::Authenticator,
        NoteKind::Spreadsheet => NoteType::Spreadsheet,
    }
}

fn to_styled(md_inline: &str) -> StyledText {
    StyledText::from_markdown(md_inline).unwrap_or_else(|_| StyledText::from_plain_text(md_inline))
}

fn build_slint_preview_blocks(
    markdown: &str,
    note_attachments: &[AttachmentMeta],
    store: &AttachmentStore,
    crypto: Option<&VaultSession>,
    dark_mode: bool,
) -> Vec<PreviewBlock> {
    parse_markdown_blocks(markdown)
        .into_iter()
        .map(|b| {
            let empty_headers = ModelRc::new(VecModel::from(Vec::<SharedString>::new()));
            let empty_rows = ModelRc::new(VecModel::from(Vec::<ModelRc<SharedString>>::new()));

            match b.kind {
                ParsedKind::Heading(level) => {
                    let kind = match level {
                        1 => BlockKind::Heading1,
                        2 => BlockKind::Heading2,
                        3 => BlockKind::Heading3,
                        _ => BlockKind::Heading4,
                    };
                    PreviewBlock {
                        kind,
                        styled: to_styled(&b.text),
                        raw_text: SharedString::default(),
                        meta: SharedString::default(),
                        checked: false,
                        indent: 0,
                        byte_offset: 0,
                        table_headers: empty_headers,
                        table_rows: empty_rows,
                        image_data: Image::default(),
                        has_image: false,
                    }
                }
                ParsedKind::Paragraph => PreviewBlock {
                    kind: BlockKind::Paragraph,
                    styled: to_styled(&b.text),
                    raw_text: SharedString::default(),
                    meta: SharedString::default(),
                    checked: false,
                    indent: 0,
                    byte_offset: 0,
                    table_headers: empty_headers,
                    table_rows: empty_rows,
                    image_data: Image::default(),
                    has_image: false,
                },
                ParsedKind::Checklist { checked } => PreviewBlock {
                    kind: BlockKind::Checklist,
                    styled: to_styled(&b.text),
                    raw_text: SharedString::default(),
                    meta: SharedString::default(),
                    checked,
                    indent: b.indent as i32,
                    byte_offset: b.byte_offset as i32,
                    table_headers: empty_headers,
                    table_rows: empty_rows,
                    image_data: Image::default(),
                    has_image: false,
                },
                ParsedKind::Bullet => PreviewBlock {
                    kind: BlockKind::Bullet,
                    styled: to_styled(&b.text),
                    raw_text: SharedString::default(),
                    meta: SharedString::default(),
                    checked: false,
                    indent: b.indent as i32,
                    byte_offset: 0,
                    table_headers: empty_headers,
                    table_rows: empty_rows,
                    image_data: Image::default(),
                    has_image: false,
                },
                ParsedKind::Ordered { number } => PreviewBlock {
                    kind: BlockKind::Ordered,
                    styled: to_styled(&b.text),
                    raw_text: SharedString::default(),
                    meta: SharedString::from(format!("{number}.")),
                    checked: false,
                    indent: b.indent as i32,
                    byte_offset: 0,
                    table_headers: empty_headers,
                    table_rows: empty_rows,
                    image_data: Image::default(),
                    has_image: false,
                },
                ParsedKind::Quote => PreviewBlock {
                    kind: BlockKind::Quote,
                    styled: to_styled(&b.text),
                    raw_text: SharedString::default(),
                    meta: SharedString::default(),
                    checked: false,
                    indent: 0,
                    byte_offset: 0,
                    table_headers: empty_headers,
                    table_rows: empty_rows,
                    image_data: Image::default(),
                    has_image: false,
                },
                ParsedKind::Code { language } => {
                    let markup = highlight_code_to_styled_markup(&b.text, &language, dark_mode);
                    PreviewBlock {
                        kind: BlockKind::Code,
                        styled: to_styled(&markup),
                        raw_text: SharedString::from(&b.text),
                        meta: SharedString::from(language),
                        checked: false,
                        indent: 0,
                        byte_offset: 0,
                        table_headers: empty_headers,
                        table_rows: empty_rows,
                        image_data: Image::default(),
                        has_image: false,
                    }
                }
                ParsedKind::Table { headers, rows } => {
                    let hdr_model: Vec<SharedString> =
                        headers.into_iter().map(SharedString::from).collect();
                    let row_models: Vec<ModelRc<SharedString>> = rows
                        .into_iter()
                        .map(|r| {
                            let cells: Vec<SharedString> =
                                r.into_iter().map(SharedString::from).collect();
                            ModelRc::new(VecModel::from(cells))
                        })
                        .collect();
                    PreviewBlock {
                        kind: BlockKind::Table,
                        styled: StyledText::default(),
                        raw_text: SharedString::default(),
                        meta: SharedString::default(),
                        checked: false,
                        indent: 0,
                        byte_offset: 0,
                        table_headers: ModelRc::new(VecModel::from(hdr_model)),
                        table_rows: ModelRc::new(VecModel::from(row_models)),
                        image_data: Image::default(),
                        has_image: false,
                    }
                }
                ParsedKind::Image { alt, url } => {
                    let decoded_img = resolve_inline_image(&url, note_attachments, store, crypto);
                    let has_image = decoded_img.is_some();
                    PreviewBlock {
                        kind: BlockKind::Image,
                        styled: StyledText::default(),
                        raw_text: SharedString::from(url),
                        meta: SharedString::from(alt),
                        checked: false,
                        indent: 0,
                        byte_offset: 0,
                        table_headers: empty_headers,
                        table_rows: empty_rows,
                        image_data: decoded_img.unwrap_or_default(),
                        has_image,
                    }
                }
                ParsedKind::Divider => PreviewBlock {
                    kind: BlockKind::Divider,
                    styled: StyledText::default(),
                    raw_text: SharedString::default(),
                    meta: SharedString::default(),
                    checked: false,
                    indent: 0,
                    byte_offset: 0,
                    table_headers: empty_headers,
                    table_rows: empty_rows,
                    image_data: Image::default(),
                    has_image: false,
                },
            }
        })
        .collect()
}

fn resolve_inline_image(
    url: &str,
    note_attachments: &[AttachmentMeta],
    store: &AttachmentStore,
    crypto: Option<&VaultSession>,
) -> Option<Image> {
    if let Some(att_id) = url.strip_prefix("attachment://") {
        let meta = note_attachments.iter().find(|a| a.id == att_id.trim())?;
        let (w, h, rgba) = store.decode_rgba_preview(meta, crypto)?;
        let buf = SharedPixelBuffer::<Rgba8Pixel>::clone_from_slice(&rgba, w, h);
        return Some(Image::from_rgba8(buf));
    }
    let path = std::path::Path::new(url);
    if path.exists() {
        let bytes = fs::read(path).ok()?;
        let img = image::load_from_memory(&bytes).ok()?;
        let resized = if img.width() > 720 {
            img.thumbnail(720, 720)
        } else {
            img
        };
        let rgba = resized.to_rgba8();
        let buf = SharedPixelBuffer::<Rgba8Pixel>::clone_from_slice(
            rgba.as_raw(),
            rgba.width(),
            rgba.height(),
        );
        return Some(Image::from_rgba8(buf));
    }
    None
}

/// Starts the 1-second periodic housekeeping timer for live TOTP 2FA refresh and idle auto-lock.
pub fn start_background_timers(ui: &AppWindow, controller: Rc<RefCell<AppController>>) -> Timer {
    let timer = Timer::default();
    let weak = ui.as_weak();
    timer.start(TimerMode::Repeated, Duration::from_secs(1), move || {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        let is_max = ui.window().is_maximized();
        if ui.get_window_maximized() != is_max {
            ui.set_window_maximized(is_max);
        }
        let mut s = controller.borrow_mut();

        if s.vault_locked {
            return;
        }

        // 2. Check idle auto-lock timeout
        let mins = s.config.auto_lock_minutes;
        if mins > 0
            && s.service.is_encrypted().unwrap_or(false)
            && s.last_activity.elapsed() >= Duration::from_secs(u64::from(mins) * 60)
        {
            s.lock_vault_internal(&ui);
            return;
        }

        // 3. Live 1-second refresh for active Authenticator (TOTP 2FA) notes
        if let Some(note) = s.notes.iter().find(|n| n.id == s.selected_note_id)
            && note.note_type == NoteType::Authenticator
            && (!note.protected || s.unlocked_protected_ids.contains(&note.id))
        {
            s.refresh_totp_model(&ui, &note.content);
        }
    });
    timer
}

pub fn attach_callbacks(ui: &AppWindow, controller: Rc<RefCell<AppController>>) {
    let autosave_timer = Rc::new(Timer::default());

    let schedule_autosave = {
        let timer = Rc::clone(&autosave_timer);
        let ctrl = Rc::clone(&controller);
        let weak_ui = ui.as_weak();
        move || {
            let ctrl_inner = Rc::clone(&ctrl);
            let weak_inner = weak_ui.clone();
            timer.start(
                TimerMode::SingleShot,
                Duration::from_millis(AUTOSAVE_DEBOUNCE_MS),
                move || {
                    let mut state = ctrl_inner.borrow_mut();
                    let upgraded = weak_inner.upgrade();
                    state.flush_dirty(upgraded.as_ref());
                },
            );
        }
    };

    // Activity tracking & OS window state sync
    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_user_activity(move || {
            ctrl.borrow_mut().touch_activity();
            if let Some(ui) = weak.upgrade() {
                let is_max = ui.window().is_maximized();
                if ui.get_window_maximized() != is_max {
                    ui.set_window_maximized(is_max);
                }
            }
        });
    }

    // Native frameless window controls
    {
        let weak = ui.as_weak();
        ui.on_window_minimize(move || {
            if let Some(ui) = weak.upgrade() {
                // Wayland does not report unminimize (`winit::Window::is_minimized()` is always `None`),
                // so Slint's cached minimized flag stays `true` after restoring from the dock.
                // Clearing it first forces the `false -> true` transition that emits `xdg_toplevel.set_minimized()`.
                if ui.window().is_minimized() {
                    ui.window().set_minimized(false);
                }
                ui.window().set_minimized(true);
                ui.window().request_redraw();
            }
        });
    }

    {
        let weak = ui.as_weak();
        ui.on_window_toggle_maximize(move || {
            if let Some(ui) = weak.upgrade() {
                let next = !ui.window().is_maximized();
                ui.window().set_maximized(next);
                ui.set_window_maximized(next);
            }
        });
    }

    {
        let weak = ui.as_weak();
        ui.on_window_close(move || {
            if let Some(ui) = weak.upgrade() {
                let _ = ui.hide();
            }
        });
    }

    // Pane widths & collapse persistence
    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_pane_widths_changed(move |sb_w, nl_w| {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                s.config.sidebar_width = sb_w;
                s.config.note_list_width = nl_w;
                s.persist_config(&ui);
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_sidebar_collapsed_changed(move |collapsed| {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                s.config.sidebar_collapsed = collapsed;
                s.persist_config(&ui);
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_focus_mode_changed(move |enabled| {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                s.config.focus_mode = enabled;
                s.persist_config(&ui);
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_editor_mode_changed(move |mode| {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                s.config.editor_mode = match mode {
                    EditorMode::Edit => "edit".to_string(),
                    EditorMode::Preview => "preview".to_string(),
                    EditorMode::Split => "split".to_string(),
                };
                s.persist_config(&ui);
            }
        });
    }

    // Sidebar Navigation, Hierarchical Tags & Smart Views
    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_select_section(move |section| {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                s.touch_activity();
                s.flush_dirty(Some(&ui));
                s.discard_draft();
                s.active_section = section;
                s.active_tag.clear();
                s.active_smart_view_id.clear();
                s.multi_selected_ids.clear();
                s.sync_all(&ui);
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_select_tag(move |tag_id| {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                s.touch_activity();
                s.flush_dirty(Some(&ui));
                s.discard_draft();
                s.active_section = NavSection::Tag;
                s.active_tag = tag_id.to_string();
                s.active_smart_view_id.clear();
                s.multi_selected_ids.clear();
                s.sync_all(&ui);
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_toggle_tag_expand(move |tag_name, expanded| {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                let _ = s.service.set_tag_expanded(tag_name.as_str(), expanded);
                s.sync_all(&ui);
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_create_empty_tag(move |raw| {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                if let Some(clean) = normalize_tag_name(raw.as_str()) {
                    if let Err(e) = s.service.create_tag(&clean) {
                        ui.set_save_status(SharedString::from(format!("Tag error: {e}")));
                    } else {
                        s.active_section = NavSection::Tag;
                        s.active_tag = clean;
                        s.sync_all(&ui);
                    }
                }
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_request_delete_tag(move |tag_name| {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                let t = tag_name.to_string();
                s.open_confirm(
                    &ui,
                    PendingConfirm::DeleteTag(t.clone()),
                    "Delete Tag Globally?",
                    &format!(
                        "Remove #{t} from the sidebar and untag any notes currently using it? Notes themselves will not be deleted."
                    ),
                    "Delete Tag",
                );
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_rename_active_tag(move |raw_new_name| {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                s.flush_dirty(Some(&ui));
                let old_tag = s.active_tag.clone();
                if old_tag.is_empty() {
                    return;
                }
                let Some(new_tag) = normalize_tag_name(raw_new_name.as_str()) else {
                    return;
                };
                if new_tag != old_tag {
                    match s.service.rename_tag_globally(&old_tag, &new_tag) {
                        Ok(()) => {
                            let _ = s.reload_from_db();
                            s.active_tag = new_tag;
                        }
                        Err(e) => {
                            ui.set_save_status(SharedString::from(format!("Rename error: {e}")))
                        }
                    }
                }
                s.sync_all(&ui);
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_rename_tag(move |old_full, raw_new| {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                s.flush_dirty(Some(&ui));
                let old_tag = old_full.to_string();
                let target_raw = if raw_new.contains('/') {
                    raw_new.to_string()
                } else if let Some((parent, _)) = old_tag.rsplit_once('/') {
                    format!("{parent}/{raw_new}")
                } else {
                    raw_new.to_string()
                };
                let Some(new_tag) = normalize_tag_name(&target_raw) else {
                    return;
                };
                if new_tag != old_tag {
                    match s.service.rename_tag_globally(&old_tag, &new_tag) {
                        Ok(()) => {
                            let _ = s.reload_from_db();
                            if s.active_tag == old_tag {
                                s.active_tag = new_tag.clone();
                            }
                            if ui.get_tag_menu_full_name() == old_tag.as_str() {
                                let display = new_tag
                                    .rsplit_once('/')
                                    .map(|(_, leaf)| leaf)
                                    .unwrap_or(&new_tag);
                                ui.set_tag_menu_full_name(SharedString::from(&new_tag));
                                ui.set_tag_menu_display_name(SharedString::from(display));
                                ui.set_tag_menu_name_draft(SharedString::from(display));
                                ui.set_tag_menu_updated(SharedString::from(format_tag_timestamp(
                                    current_unix_ms(),
                                )));
                            }
                        }
                        Err(e) => {
                            ui.set_save_status(SharedString::from(format!("Rename error: {e}")));
                        }
                    }
                }
                s.sync_all(&ui);
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_set_tag_icon(move |full_name, icon_key| {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                if let Err(e) = s
                    .service
                    .set_tag_icon(full_name.as_str(), icon_key.as_str())
                {
                    ui.set_save_status(SharedString::from(format!("Tag icon error: {e}")));
                } else {
                    if ui.get_tag_menu_full_name() == full_name {
                        ui.set_tag_menu_icon(icon_key);
                        ui.set_tag_menu_updated(SharedString::from(format_tag_timestamp(
                            current_unix_ms(),
                        )));
                    }
                    s.sync_all(&ui);
                }
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_toggle_tag_favorite(move |full_name| {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                let current = s
                    .service
                    .list_all_tags()
                    .unwrap_or_default()
                    .into_iter()
                    .find(|t| t.name.eq_ignore_ascii_case(full_name.as_str()))
                    .is_some_and(|t| t.favorite);
                let next = !current;
                if let Err(e) = s.service.set_tag_favorite(full_name.as_str(), next) {
                    ui.set_save_status(SharedString::from(format!("Favorite error: {e}")));
                } else {
                    if ui.get_tag_menu_full_name() == full_name {
                        ui.set_tag_menu_favorite(next);
                        ui.set_tag_menu_updated(SharedString::from(format_tag_timestamp(
                            current_unix_ms(),
                        )));
                    }
                    s.sync_all(&ui);
                }
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_select_smart_view(move |id| {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                s.flush_dirty(Some(&ui));
                s.discard_draft();
                s.active_section = NavSection::SmartView;
                s.active_smart_view_id = id.to_string();
                s.active_tag.clear();
                s.multi_selected_ids.clear();
                s.sync_all(&ui);
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_create_smart_view(move |name, dsl| {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                let view = SmartView::from_dsl(name.as_str(), dsl.as_str(), current_unix_ms());
                if s.service.upsert_smart_view(&view).is_ok() {
                    s.active_section = NavSection::SmartView;
                    s.active_smart_view_id = view.id.clone();
                    let _ = s.reload_from_db();
                    s.sync_all(&ui);
                }
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_delete_smart_view(move |id| {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                let _ = s.service.delete_smart_view(id.as_str());
                let _ = s.reload_from_db();
                s.sync_all(&ui);
            }
        });
    }

    // Note List Selection, Multi-Select, Keyboard Navigation & Context Actions
    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_select_note(move |id, ctrl_mod, shift_mod| {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                s.touch_activity();
                s.flush_dirty(Some(&ui));
                s.discard_draft();
                let target_id = id.to_string();

                if shift_mod {
                    let visible_ids: Vec<String> =
                        s.filtered_notes().iter().map(|n| n.id.clone()).collect();
                    let anchor_pos = visible_ids
                        .iter()
                        .position(|x| x == &s.selected_note_id)
                        .unwrap_or(0);
                    if let Some(target_pos) = visible_ids.iter().position(|x| x == &target_id) {
                        let (lo, hi) = if anchor_pos <= target_pos {
                            (anchor_pos, target_pos)
                        } else {
                            (target_pos, anchor_pos)
                        };
                        for span_id in &visible_ids[lo..=hi] {
                            s.multi_selected_ids.insert(span_id.clone());
                        }
                    }
                    s.selected_note_id = target_id;
                } else if ctrl_mod {
                    if !s.selected_note_id.is_empty() && s.multi_selected_ids.is_empty() {
                        let prev = s.selected_note_id.clone();
                        s.multi_selected_ids.insert(prev);
                    }
                    if !s.multi_selected_ids.remove(&target_id) {
                        s.multi_selected_ids.insert(target_id.clone());
                        s.selected_note_id = target_id;
                    }
                } else {
                    s.multi_selected_ids.clear();
                    s.selected_note_id = target_id;
                }

                s.sync_note_list(&ui);
                s.sync_editor(&ui);
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_select_adjacent_note(move |delta| {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                s.flush_dirty(Some(&ui));
                s.discard_draft();
                let visible_ids: Vec<String> =
                    s.filtered_notes().iter().map(|n| n.id.clone()).collect();
                if visible_ids.is_empty() {
                    return;
                }
                let cur_idx = visible_ids
                    .iter()
                    .position(|id| id == &s.selected_note_id)
                    .unwrap_or(0) as isize;
                let next_idx =
                    (cur_idx + delta as isize).clamp(0, (visible_ids.len() as isize) - 1) as usize;
                s.multi_selected_ids.clear();
                s.selected_note_id = visible_ids[next_idx].clone();
                s.sync_note_list(&ui);
                s.sync_editor(&ui);
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_note_context_action(move |note_id, action| {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                s.flush_dirty(Some(&ui));
                let id = note_id.to_string();

                match action.as_str() {
                    "pin" => {
                        if let Some(n) = s.notes.iter_mut().find(|n| n.id == id) {
                            n.pinned = !n.pinned;
                            n.dirty_sync = true;
                        }
                        s.save_metadata_only(&id, &ui, "Updated pin");
                    }
                    "star" => {
                        if let Some(n) = s.notes.iter_mut().find(|n| n.id == id) {
                            n.starred = !n.starred;
                            n.dirty_sync = true;
                        }
                        s.save_metadata_only(&id, &ui, "Updated star");
                    }
                    "lock" => {
                        if let Some(n) = s.notes.iter_mut().find(|n| n.id == id) {
                            n.locked = !n.locked;
                            n.dirty_sync = true;
                        }
                        s.save_metadata_only(&id, &ui, "Toggled read-only lock");
                    }
                    "archive" => {
                        if let Some(n) = s.notes.iter_mut().find(|n| n.id == id) {
                            n.archived = !n.archived;
                            n.dirty_sync = true;
                        }
                        s.save_metadata_only(&id, &ui, "Updated archive state");
                    }
                    "duplicate" => {
                        if let Some(orig) = s.notes.iter().find(|n| n.id == id) {
                            let dup = orig.duplicate(current_unix_ms());
                            if s.service.save_note(&dup).is_ok() {
                                s.selected_note_id = dup.id.clone();
                                s.notes.insert(0, dup);
                                s.sync_all(&ui);
                            }
                        }
                    }
                    "export" => {
                        s.export_single_note_by_id(&id, &ui);
                    }
                    "trash" => {
                        if let Some(n) = s.notes.iter_mut().find(|n| n.id == id) {
                            n.trashed = !n.trashed;
                            if n.trashed {
                                n.pinned = false;
                            }
                            n.dirty_sync = true;
                        }
                        s.save_metadata_only(&id, &ui, "Updated trash status");
                    }
                    _ => {}
                }
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_bulk_action(move |act| {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                s.flush_dirty(Some(&ui));
                if act.as_str() == "clear" {
                    s.multi_selected_ids.clear();
                    s.sync_note_list(&ui);
                    return;
                }
                let ids: Vec<String> = s.multi_selected_ids.iter().cloned().collect();
                if act.as_str() == "export-zip" {
                    let subset: Vec<Note> = s
                        .notes
                        .iter()
                        .filter(|n| ids.contains(&n.id))
                        .cloned()
                        .collect();
                    let Some(path) = FileDialog::new()
                        .set_title("Export Selected Notes (.zip)")
                        .set_file_name("rnotes-selected-notes.zip")
                        .add_filter("ZIP Archive", &["zip"])
                        .save_file()
                    else {
                        return;
                    };
                    if s.has_protected_notes(&subset) {
                        s.pending_passcode = Some(PendingPasscodeAction::VerifyZipExport {
                            path,
                            only_selected: true,
                        });
                        ui.set_prompt_title(SharedString::from("Protected Notes Verification"));
                        ui.set_prompt_subtitle(SharedString::from(
                            "Selection includes Protected notes. Enter your vault passcode to export unencrypted ZIP:",
                        ));
                        ui.set_prompt_action_label(SharedString::from("Verify & Export"));
                        ui.set_show_passcode_prompt(true);
                        return;
                    }
                    let atts = s.service.list_all_attachments().unwrap_or_default();
                    if export_vault_zip_bytes(
                        &subset,
                        &atts,
                        Some(&s.attachments),
                        s.service.active_crypto(),
                    )
                    .and_then(|b| Ok(fs::write(&path, b)?))
                    .is_ok()
                    {
                        ui.set_save_status(SharedString::from("Exported selected notes (.zip) ✓"));
                    }
                    return;
                }
                for id in &ids {
                    if let Some(n) = s.notes.iter_mut().find(|n| &n.id == id) {
                        match act.as_str() {
                            "pin" => n.pinned = !n.pinned,
                            "star" => n.starred = !n.starred,
                            "archive" => n.archived = !n.archived,
                            "trash" => {
                                n.trashed = true;
                                n.pinned = false;
                            }
                            _ => {}
                        }
                        n.dirty_sync = true;
                        let clone = n.clone();
                        let _ = s.service.save_note(&clone);
                    }
                }
                s.multi_selected_ids.clear();
                s.sync_all(&ui);
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_bulk_tag_action(move |raw_tag, is_remove| {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                s.flush_dirty(Some(&ui));
                let Some(clean) = normalize_tag_name(raw_tag.as_str()) else {
                    return;
                };
                let ids: Vec<String> = s.multi_selected_ids.iter().cloned().collect();
                for id in &ids {
                    if let Some(n) = s.notes.iter_mut().find(|n| &n.id == id && !n.locked) {
                        let changed = if is_remove {
                            n.remove_tag(&clean)
                        } else {
                            n.add_tags_from_input(&clean)
                        };
                        if changed {
                            let clone = n.clone();
                            let _ = s.service.save_note(&clone);
                        }
                    }
                }
                ui.set_save_status(SharedString::from(if is_remove {
                    format!("Removed #{clean} from selection")
                } else {
                    format!("Tagged selection #{clean}")
                }));
                s.sync_all(&ui);
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_create_default_note(move || {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                let slint_kind = config_str_to_note_kind(&s.config.default_note_kind);
                let note_type = slint_to_note_type(slint_kind);
                s.create_note_with_defaults(&ui, note_type);
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_create_note_of_kind(move |slint_kind| {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                s.create_note_with_defaults(&ui, slint_to_note_type(slint_kind));
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_search_edited(move |query| {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                s.flush_dirty(Some(&ui));
                s.discard_draft();
                s.search_query = query.to_string();
                s.sync_note_list(&ui);
                s.sync_editor(&ui);
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_change_sort(move |mode| {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                s.sort_order.field = match mode {
                    SortMode::Updated => {
                        s.config.sort_mode = "updated".to_string();
                        SortField::Updated
                    }
                    SortMode::Created => {
                        s.config.sort_mode = "created".to_string();
                        SortField::Created
                    }
                    SortMode::Title => {
                        s.config.sort_mode = "title".to_string();
                        SortField::Title
                    }
                };
                ui.set_sort_mode(mode);
                s.persist_config(&ui);
                s.sync_note_list(&ui);
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_toggle_sort_direction(move || {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                s.sort_order.ascending = !s.sort_order.ascending;
                s.config.sort_ascending = s.sort_order.ascending;
                ui.set_sort_ascending(s.sort_order.ascending);
                s.persist_config(&ui);
                s.sync_note_list(&ui);
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_toggle_compact_list(move || {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                s.config.compact_list = !s.config.compact_list;
                ui.set_compact_list(s.config.compact_list);
                s.persist_config(&ui);
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_toggle_view_pref(move |key| {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                match key.as_str() {
                    "preview" => {
                        s.config.show_note_preview = !s.config.show_note_preview;
                        ui.set_show_note_preview(s.config.show_note_preview);
                    }
                    "date" => {
                        s.config.show_note_date = !s.config.show_note_date;
                        ui.set_show_note_date(s.config.show_note_date);
                    }
                    "tags" => {
                        s.config.show_note_tags = !s.config.show_note_tags;
                        ui.set_show_note_tags(s.config.show_note_tags);
                    }
                    "icon" => {
                        s.config.show_note_icon = !s.config.show_note_icon;
                        ui.set_show_note_icon(s.config.show_note_icon);
                    }
                    "pinned" => {
                        s.config.show_pinned = !s.config.show_pinned;
                        ui.set_show_pinned(s.config.show_pinned);
                    }
                    "protected" => {
                        s.config.show_protected = !s.config.show_protected;
                        ui.set_show_protected(s.config.show_protected);
                    }
                    "archived" => {
                        s.config.show_archived = !s.config.show_archived;
                        ui.set_show_archived(s.config.show_archived);
                    }
                    "trashed" => {
                        s.config.show_trashed = !s.config.show_trashed;
                        ui.set_show_trashed(s.config.show_trashed);
                    }
                    _ => return,
                }
                s.persist_config(&ui);
                s.sync_note_list(&ui);
                s.sync_editor(&ui);
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_change_default_note_kind(move |kind| {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                s.config.default_note_kind = note_kind_to_config_str(kind).to_string();
                ui.set_default_note_kind(kind);
                s.persist_config(&ui);
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_change_default_title_format(move |fmt| {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                s.config.default_title_format = fmt.to_string();
                ui.set_default_title_format(fmt);
                s.persist_config(&ui);
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_reset_list_preferences(move || {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                let defaults = AppConfig::default();
                s.config.sort_mode = defaults.sort_mode;
                s.config.sort_ascending = defaults.sort_ascending;
                s.config.show_note_preview = defaults.show_note_preview;
                s.config.show_note_date = defaults.show_note_date;
                s.config.show_note_tags = defaults.show_note_tags;
                s.config.show_note_icon = defaults.show_note_icon;
                s.config.show_pinned = defaults.show_pinned;
                s.config.show_protected = defaults.show_protected;
                s.config.show_archived = defaults.show_archived;
                s.config.show_trashed = defaults.show_trashed;
                s.config.default_note_kind = defaults.default_note_kind;
                s.config.default_title_format = defaults.default_title_format;
                s.sort_order = NoteSortOrder {
                    field: SortField::Updated,
                    ascending: false,
                };
                s.apply_initial_config(&ui);
                s.persist_config(&ui);
                s.sync_note_list(&ui);
                s.sync_editor(&ui);
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_toggle_search_titles_only(move || {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                s.search_titles_only = !s.search_titles_only;
                s.sync_note_list(&ui);
                s.sync_editor(&ui);
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_toggle_search_include_protected(move || {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                s.search_include_protected = !s.search_include_protected;
                s.sync_note_list(&ui);
                s.sync_editor(&ui);
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_toggle_search_include_archived(move || {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                s.search_include_archived = !s.search_include_archived;
                s.sync_note_list(&ui);
                s.sync_editor(&ui);
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_toggle_search_include_trashed(move || {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                s.search_include_trashed = !s.search_include_trashed;
                s.sync_note_list(&ui);
                s.sync_editor(&ui);
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_add_search_filter_tag(move |tag| {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                let clean = tag.to_string();
                if !clean.is_empty()
                    && !s
                        .search_filter_tags
                        .iter()
                        .any(|t| t.eq_ignore_ascii_case(&clean))
                {
                    s.search_filter_tags.push(clean);
                }
                s.sync_note_list(&ui);
                s.sync_editor(&ui);
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_remove_search_filter_tag(move |tag| {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                s.search_filter_tags
                    .retain(|t| !t.eq_ignore_ascii_case(tag.as_str()));
                s.sync_note_list(&ui);
                s.sync_editor(&ui);
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_clear_search_tag_filters(move || {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                s.search_filter_tags.clear();
                s.sync_note_list(&ui);
                s.sync_editor(&ui);
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_clear_all_search_filters(move || {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                s.search_query.clear();
                s.search_titles_only = false;
                s.search_include_protected = true;
                s.search_include_archived = false;
                s.search_include_trashed = false;
                s.search_filter_tags.clear();
                ui.set_search_query(SharedString::default());
                s.sync_note_list(&ui);
                s.sync_editor(&ui);
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_request_empty_trash(move || {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                let count = s.notes.iter().filter(|n| n.trashed).count();
                if count == 0 {
                    return;
                }
                s.open_confirm(
                    &ui,
                    PendingConfirm::EmptyTrash,
                    "Empty Trash Permanently?",
                    &format!(
                        "Permanently delete all {count} note(s) in Trash? This action cannot be undone."
                    ),
                    "Empty Trash",
                );
            }
        });
    }

    // Editor Content, Smart Enter, Snippets, Find/Replace & Metadata Toggles
    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        let schedule = schedule_autosave.clone();
        ui.on_title_edited(move |new_title| {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                s.touch_activity();
                let incoming_title = new_title.to_string();
                let mut was_draft = false;
                if let Some(draft) = s.draft_note.as_mut() {
                    if incoming_title.trim().is_empty() {
                        draft.title = incoming_title;
                        return;
                    }
                    if draft.title == incoming_title {
                        return;
                    }
                    was_draft = s.commit_draft();
                }

                let selected_id = s.selected_note_id.clone();
                let mut committed_snapshot: Option<Note> = None;
                if let Some(note) = s
                    .notes
                    .iter_mut()
                    .find(|n| n.id == selected_id && !n.locked)
                {
                    note.title = incoming_title;
                    note.updated_at = current_unix_ms();
                    note.dirty_sync = true;
                    if was_draft {
                        committed_snapshot = Some(note.clone());
                    } else {
                        s.dirty_note_id = Some(selected_id);
                    }
                }
                if let Some(snapshot) = committed_snapshot {
                    let _ = s.service.save_note(&snapshot);
                    let enc = s.service.is_encrypted().unwrap_or(false);
                    s.sync_sidebar(&ui, enc);
                    s.sync_note_list(&ui);
                    ui.set_is_saving(false);
                    ui.set_save_status(SharedString::from("All changes saved"));
                } else {
                    ui.set_is_saving(true);
                    ui.set_save_status(SharedString::from("Saving..."));
                    s.sync_note_list(&ui);
                    schedule();
                }
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        let schedule = schedule_autosave;
        ui.on_content_edited(move |new_content, cursor_byte| {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                s.touch_activity();
                let incoming = new_content.to_string();
                let was_draft = if s.draft_note.is_some() {
                    if incoming.is_empty() {
                        return;
                    }
                    s.commit_draft()
                } else {
                    false
                };

                let selected_id = s.selected_note_id.clone();
                let dark_mode = ui.global::<Theme>().get_dark_mode();

                let mut smart_replaced: Option<String> = None;
                let mut stats_and_done: Option<(usize, usize, String, NoteType, String)> = None;
                let mut draft_snapshot: Option<Note> = None;

                if let Some(note) = s
                    .notes
                    .iter_mut()
                    .find(|n| n.id == selected_id && !n.locked)
                {
                    let final_text = if note.note_type == NoteType::Markdown
                        && let Some(auto) = apply_markdown_smart_enter(&note.content, &incoming)
                    {
                        smart_replaced = Some(auto.clone());
                        auto
                    } else {
                        incoming
                    };

                    note.content = final_text.clone();
                    note.updated_at = current_unix_ms();
                    note.dirty_sync = true;
                    if was_draft {
                        draft_snapshot = Some(note.clone());
                    }
                    let (done, total) = note.checklist_counts();
                    stats_and_done = Some((
                        done,
                        total,
                        note.stats_label(),
                        note.note_type,
                        note.code_lang.clone(),
                    ));
                }

                if let Some((done, total, stats, ntype, clang)) = stats_and_done {
                    if let Some(ref auto_txt) = smart_replaced {
                        ui.set_note_content(SharedString::from(auto_txt));
                    }
                    if let Some(snapshot) = draft_snapshot {
                        let _ = s.service.save_note(&snapshot);
                        s.dirty_note_id = None;
                        ui.set_is_saving(false);
                        ui.set_save_status(SharedString::from("All changes saved"));
                        let enc = s.service.is_encrypted().unwrap_or(false);
                        s.sync_sidebar(&ui, enc);
                    } else {
                        s.dirty_note_id = Some(selected_id.clone());
                        ui.set_is_saving(true);
                        ui.set_save_status(SharedString::from("Saving..."));
                    }
                    ui.set_checklist_done(done as i32);
                    ui.set_checklist_total(total as i32);
                    ui.set_stats_label(SharedString::from(stats));

                    let content_ref = ui.get_note_content().to_string();
                    ui.set_find_match_count(
                        count_in_note_matches(&content_ref, &s.find_query) as i32
                    );

                    // Live inline `[[` Wiki-Link Autocomplete detection!
                    if ntype == NoteType::Markdown
                        && let Some((open_off, query)) =
                            detect_inline_wiki_query(&content_ref, cursor_byte)
                    {
                        s.wiki_open_byte = Some(open_off);
                        let q_low = query.to_lowercase();
                        let mut matches: Vec<SharedString> = s
                            .notes
                            .iter()
                            .filter(|n| !n.trashed && n.id != selected_id)
                            .map(|n| n.display_title())
                            .filter(|t| t != "Untitled" && t.to_lowercase().contains(&q_low))
                            .take(5)
                            .map(SharedString::from)
                            .collect();
                        matches.dedup();
                        ui.set_wiki_suggestions(ModelRc::new(VecModel::from(matches)));
                    } else {
                        s.wiki_open_byte = None;
                        ui.set_wiki_suggestions(ModelRc::new(VecModel::from(
                            Vec::<SharedString>::new(),
                        )));
                    }

                    if ntype == NoteType::Markdown {
                        let atts = s.service.list_attachments(&selected_id).unwrap_or_default();
                        let blocks = build_slint_preview_blocks(
                            &content_ref,
                            &atts,
                            &s.attachments,
                            s.service.active_crypto(),
                            dark_mode,
                        );
                        ui.set_preview_blocks(ModelRc::new(VecModel::from(blocks)));
                    } else if ntype == NoteType::Code {
                        let markup =
                            highlight_code_to_styled_markup(&content_ref, &clang, dark_mode);
                        ui.set_highlighted_code(to_styled(&markup));
                    }

                    s.sync_note_list(&ui);
                    // Refresh backlinks in case `[[...]]` was added
                    if let Some(cur) = s.notes.iter().find(|n| n.id == selected_id) {
                        let bl: Vec<BacklinkItem> = s
                            .service
                            .find_backlinks(&s.notes, cur)
                            .into_iter()
                            .map(|src| BacklinkItem {
                                id: SharedString::from(&src.id),
                                title: SharedString::from(src.display_title()),
                            })
                            .collect();
                        ui.set_backlinks(ModelRc::new(VecModel::from(bl)));
                    }
                    schedule();
                }
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_change_note_kind(move |new_slint_kind| {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                s.flush_dirty(Some(&ui));
                let target_type = slint_to_note_type(new_slint_kind);

                if let Some(draft) = s.draft_note.as_mut() {
                    if draft.note_type == target_type {
                        return;
                    }
                    draft.content =
                        migrate_note_content(draft.note_type, target_type, &draft.content);
                    draft.note_type = target_type;
                    if target_type == NoteType::Authenticator {
                        let draft_id = draft.id.clone();
                        s.unlocked_protected_ids.insert(draft_id);
                    }
                    s.sync_editor(&ui);
                    return;
                }

                let id = s.selected_note_id.clone();
                if let Some(note) = s.notes.iter_mut().find(|n| n.id == id && !n.locked) {
                    if note.note_type == target_type {
                        return;
                    }
                    note.content = migrate_note_content(note.note_type, target_type, &note.content);
                    note.note_type = target_type;
                    note.updated_at = current_unix_ms();
                    note.dirty_sync = true;
                    let snapshot = note.clone();
                    let _ = s.service.save_note(&snapshot);
                    ui.set_note_content(SharedString::from(&snapshot.content));
                }
                s.sync_all(&ui);
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_change_code_lang(move |lang| {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                if let Some(draft) = s.draft_note.as_mut() {
                    draft.code_lang = lang.to_string();
                    ui.set_code_lang(lang);
                    s.sync_editor(&ui);
                    return;
                }
                let id = s.selected_note_id.clone();
                if let Some(n) = s.notes.iter_mut().find(|n| n.id == id) {
                    n.code_lang = lang.to_string();
                    n.dirty_sync = true;
                }
                s.save_metadata_only(&id, &ui, "Updated code language");
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_format_selection(move |kind, anchor_byte, cursor_byte| {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                s.commit_draft();
                let id = s.selected_note_id.clone();
                let Some(cur) = s.notes.iter().find(|n| n.id == id && !n.locked) else {
                    return;
                };
                let (updated, new_anchor, new_cursor) = format_selection_or_cursor(
                    &cur.content,
                    kind.as_str(),
                    anchor_byte,
                    cursor_byte,
                );
                s.save_active_content_immediately(updated, &ui);
                ui.invoke_select_editor_range(new_anchor, new_cursor);
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_complete_wiki_link(move |chosen_title, cursor_byte| {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                s.commit_draft();
                let id = s.selected_note_id.clone();
                let Some(open_off) = s.wiki_open_byte.take() else {
                    return;
                };
                let Some(cur) = s.notes.iter().find(|n| n.id == id && !n.locked) else {
                    return;
                };
                let (updated, next_cur) = complete_inline_wiki_link(
                    &cur.content,
                    open_off,
                    cursor_byte,
                    chosen_title.as_str(),
                );
                ui.set_wiki_suggestions(ModelRc::new(VecModel::from(Vec::<SharedString>::new())));
                s.save_active_content_immediately(updated, &ui);
                ui.invoke_select_editor_range(next_cur, next_cur);
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_find_query_edited(move |q| {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                s.find_query = q.to_string();
                s.find_active_idx = 0;
                let ranges = s
                    .notes
                    .iter()
                    .find(|n| n.id == s.selected_note_id)
                    .map(|n| find_match_ranges(&n.content, &s.find_query))
                    .unwrap_or_default();
                ui.set_find_match_count(ranges.len() as i32);
                ui.set_find_active_index(0);
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_find_step(move |delta| {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                let ranges = s
                    .notes
                    .iter()
                    .find(|n| n.id == s.selected_note_id)
                    .map(|n| find_match_ranges(&n.content, &s.find_query))
                    .unwrap_or_default();
                if ranges.is_empty() {
                    ui.set_find_match_count(0);
                    return;
                }
                let len = ranges.len() as isize;
                let next =
                    ((s.find_active_idx as isize) + (delta as isize)).rem_euclid(len) as usize;
                s.find_active_idx = next;
                let (start, end) = ranges[next];
                ui.set_find_match_count(ranges.len() as i32);
                ui.set_find_active_index(next as i32);
                ui.invoke_select_editor_range(start as i32, end as i32);
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_replace_current_clicked(move |needle, replacement| {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                let id = s.selected_note_id.clone();
                let Some(note) = s.notes.iter().find(|n| n.id == id && !n.locked) else {
                    return;
                };
                let ranges = find_match_ranges(&note.content, needle.as_str());
                if ranges.is_empty() {
                    return;
                }
                let idx = s.find_active_idx.min(ranges.len() - 1);
                let (start, end) = ranges[idx];
                let mut updated = String::with_capacity(note.content.len() + replacement.len());
                updated.push_str(&note.content[..start]);
                updated.push_str(replacement.as_str());
                updated.push_str(&note.content[end..]);

                let next_ranges = find_match_ranges(&updated, needle.as_str());
                s.find_active_idx = if next_ranges.is_empty() {
                    0
                } else {
                    idx.min(next_ranges.len() - 1)
                };
                let highlight = next_ranges.get(s.find_active_idx).copied();
                s.save_active_content_immediately(updated, &ui);
                if let Some((hs, he)) = highlight {
                    ui.invoke_select_editor_range(hs as i32, he as i32);
                }
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_replace_all_clicked(move |needle, replacement| {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                let id = s.selected_note_id.clone();
                let Some(note) = s.notes.iter().find(|n| n.id == id && !n.locked) else {
                    return;
                };
                let (replaced, count) =
                    replace_all_in_note(&note.content, needle.as_str(), replacement.as_str());
                if count > 0 {
                    s.save_active_content_immediately(replaced, &ui);
                    ui.set_save_status(SharedString::from(format!(
                        "Replaced {count} occurrence(s)"
                    )));
                }
            }
        });
    }

    // Metadata Toggles (Preserving `updated_at`!)
    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_toggle_pin(move || {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                s.commit_draft();
                let id = s.selected_note_id.clone();
                if let Some(n) = s.notes.iter_mut().find(|n| n.id == id) {
                    n.pinned = !n.pinned;
                    n.dirty_sync = true;
                }
                s.save_metadata_only(&id, &ui, "Updated pin");
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_toggle_star(move || {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                s.commit_draft();
                let id = s.selected_note_id.clone();
                if let Some(n) = s.notes.iter_mut().find(|n| n.id == id) {
                    n.starred = !n.starred;
                    n.dirty_sync = true;
                }
                s.save_metadata_only(&id, &ui, "Updated star");
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_toggle_archive(move || {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                s.commit_draft();
                let id = s.selected_note_id.clone();
                if let Some(n) = s.notes.iter_mut().find(|n| n.id == id) {
                    n.archived = !n.archived;
                    n.dirty_sync = true;
                }
                s.save_metadata_only(&id, &ui, "Updated archive state");
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_toggle_lock(move || {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                s.flush_dirty(Some(&ui));
                s.commit_draft();
                let id = s.selected_note_id.clone();
                if let Some(n) = s.notes.iter_mut().find(|n| n.id == id) {
                    n.locked = !n.locked;
                    n.dirty_sync = true;
                }
                s.save_metadata_only(&id, &ui, "Toggled read-only lock");
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_toggle_protect(move || {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                s.flush_dirty(Some(&ui));
                if !s.service.is_encrypted().unwrap_or(false) {
                    ui.set_settings_feedback(SharedString::from(
                        "Set a Vault Passcode first to enable Protected Notes",
                    ));
                    ui.set_save_status(SharedString::from(
                        "Set a Vault Passcode in Preferences first",
                    ));
                    ui.set_show_settings(true);
                    return;
                }
                s.commit_draft();
                let id = s.selected_note_id.clone();
                if let Some(n) = s.notes.iter_mut().find(|n| n.id == id) {
                    n.protected = !n.protected;
                    n.dirty_sync = true;
                    s.unlocked_protected_ids.remove(&id);
                }
                s.save_metadata_only(&id, &ui, "Updated note protection");
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_unlock_protected_note(move |pw| {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                let id = s.selected_note_id.clone();
                let valid = if s.service.is_encrypted().unwrap_or(false) {
                    s.service.unlock_vault(pw.as_str()).is_ok()
                } else {
                    true
                };
                if valid {
                    s.unlocked_protected_ids.insert(id);
                    ui.set_save_status(SharedString::from("Protected note unlocked for session"));
                    s.sync_all(&ui);
                } else {
                    ui.set_save_status(SharedString::from("Incorrect vault passcode"));
                }
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_duplicate_active_note(move || {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                s.flush_dirty(Some(&ui));
                if let Some(orig) = s.notes.iter().find(|n| n.id == s.selected_note_id) {
                    let dup = orig.duplicate(current_unix_ms());
                    if s.service.save_note(&dup).is_ok() {
                        s.selected_note_id = dup.id.clone();
                        s.notes.insert(0, dup);
                        ui.set_save_status(SharedString::from("Duplicated note"));
                        s.sync_all(&ui);
                    }
                }
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_toggle_trash(move || {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                s.flush_dirty(Some(&ui));
                if s.draft_note.is_some() {
                    s.discard_draft();
                    ui.set_save_status(SharedString::from("Discarded empty draft"));
                    s.sync_all(&ui);
                    return;
                }
                let id = s.selected_note_id.clone();
                if let Some(n) = s.notes.iter_mut().find(|n| n.id == id) {
                    n.trashed = !n.trashed;
                    if n.trashed {
                        n.pinned = false;
                    }
                    n.dirty_sync = true;
                }
                s.save_metadata_only(&id, &ui, "Updated trash state");
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_request_delete_permanently(move || {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                let id = s.selected_note_id.clone();
                if let Some(n) = s.notes.iter().find(|n| n.id == id) {
                    let title = n.display_title();
                    s.open_confirm(
                        &ui,
                        PendingConfirm::DeleteNoteForever(id),
                        "Delete Note Forever?",
                        &format!(
                            "Permanently delete \"{title}\" and all its revision history? This cannot be undone."
                        ),
                        "Delete Forever",
                    );
                }
            }
        });
    }

    // Interactive Markdown Checklist, Clickable Links & Clipboard Copy
    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_toggle_checklist(move |byte_offset| {
            if let Some(ui) = weak.upgrade() {
                if byte_offset < 0 {
                    return;
                }
                let mut s = ctrl.borrow_mut();
                s.commit_draft();
                let id = s.selected_note_id.clone();
                if let Some(note) = s.notes.iter().find(|n| n.id == id && !n.locked) {
                    let updated = toggle_checklist_at_offset(&note.content, byte_offset as usize);
                    if updated != note.content {
                        s.save_active_content_immediately(updated, &ui);
                    }
                }
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_preview_link_clicked(move |raw_url| {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                s.flush_dirty(Some(&ui));
                let url = raw_url.as_str();

                if let Some(encoded_target) = url.strip_prefix("rnotes://note/") {
                    let target_title = percent_decode_target(encoded_target);
                    let found_info = s
                        .notes
                        .iter()
                        .find(|n| {
                            !n.trashed && n.display_title().eq_ignore_ascii_case(&target_title)
                        })
                        .map(|n| (n.id.clone(), n.archived));
                    if let Some((found_id, is_archived)) = found_info {
                        s.selected_note_id = found_id;
                        if is_archived && s.active_section != NavSection::Archived {
                            s.active_section = NavSection::Archived;
                        } else if s.active_section != NavSection::All {
                            s.active_section = NavSection::All;
                        }
                        s.sync_all(&ui);
                    } else if let Ok(mut created) =
                        s.service
                            .create_note(NoteType::Markdown, false, false, None)
                    {
                        created.title = target_title;
                        let _ = s.service.save_note(&created);
                        s.selected_note_id = created.id.clone();
                        s.notes.insert(0, created);
                        s.active_section = NavSection::All;
                        ui.set_save_status(SharedString::from("Created linked wiki-note"));
                        s.sync_all(&ui);
                    }
                    return;
                }

                if let Some(att_id) = url.strip_prefix("attachment://") {
                    let list = s
                        .service
                        .list_attachments(&s.selected_note_id)
                        .unwrap_or_default();
                    if let Some(meta) = list.iter().find(|a| a.id == att_id.trim()) {
                        let _ = s
                            .attachments
                            .open_with_system(meta, s.service.active_crypto());
                    }
                    return;
                }

                if url.starts_with("http://")
                    || url.starts_with("https://")
                    || url.starts_with("mailto:")
                {
                    let _ = Command::new("xdg-open").arg(url).spawn();
                }
            }
        });
    }

    {
        let weak = ui.as_weak();
        ui.on_copy_text(move |txt| {
            if let Some(ui) = weak.upgrade() {
                match arboard::Clipboard::new().and_then(|mut cb| cb.set_text(txt.to_string())) {
                    Ok(()) => ui.set_save_status(SharedString::from("Copied to clipboard ✓")),
                    Err(e) => {
                        ui.set_save_status(SharedString::from(format!("Clipboard error: {e}")))
                    }
                }
            }
        });
    }

    // Tag Chips, Tag Autocomplete & Backlink Jump
    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_tag_draft_edited(move |draft| {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                s.tag_draft = draft.to_string();
                let attached = s
                    .notes
                    .iter()
                    .find(|n| n.id == s.selected_note_id)
                    .map(|n| n.tags.clone())
                    .unwrap_or_default();
                let all_tags = s.service.list_all_tags().unwrap_or_default();
                let suggestions: Vec<SharedString> =
                    autocomplete_tags(&all_tags, &attached, &s.tag_draft, 5)
                        .into_iter()
                        .map(SharedString::from)
                        .collect();
                ui.set_tag_suggestions(ModelRc::new(VecModel::from(suggestions)));
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_add_note_tag(move |raw| {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                s.commit_draft();
                let id = s.selected_note_id.clone();
                let changed = s
                    .notes
                    .iter_mut()
                    .find(|n| n.id == id && !n.locked)
                    .is_some_and(|n| n.add_tags_from_input(raw.as_str()));
                s.tag_draft.clear();
                ui.set_tag_draft(SharedString::default());
                if changed {
                    s.save_metadata_only(&id, &ui, "Added tag");
                } else {
                    s.sync_editor(&ui);
                }
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_remove_note_tag(move |tag_name| {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                let id = s.selected_note_id.clone();
                let changed = s
                    .notes
                    .iter_mut()
                    .find(|n| n.id == id && !n.locked)
                    .is_some_and(|n| n.remove_tag(tag_name.as_str()));
                if changed {
                    s.save_metadata_only(&id, &ui, "Removed tag");
                }
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_jump_to_note(move |target_id| {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                s.flush_dirty(Some(&ui));
                s.discard_draft();
                s.active_section = NavSection::All;
                s.selected_note_id = target_id.to_string();
                s.multi_selected_ids.clear();
                s.sync_all(&ui);
            }
        });
    }

    // ==================== Specialized Editors Callbacks ====================
    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_task_add(move |txt| {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                let is_draft = s.draft_note.is_some();
                let active_content = s
                    .active_note()
                    .filter(|n| !n.locked)
                    .map(|n| n.content.clone());
                if let Some(content) = active_content {
                    let mut doc = TaskDoc::parse_or_migrate(&content);
                    if doc.add_task(txt.as_str()) {
                        if is_draft {
                            s.commit_draft();
                        }
                        s.save_active_content_immediately(doc.to_json(), &ui);
                    }
                }
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_task_toggle(move |task_id| {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                if let Some(n) = s
                    .notes
                    .iter()
                    .find(|n| n.id == s.selected_note_id && !n.locked)
                {
                    let mut doc = TaskDoc::parse_or_migrate(&n.content);
                    if doc.toggle_task(task_id.as_str()) {
                        s.save_active_content_immediately(doc.to_json(), &ui);
                    }
                }
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_task_delete(move |task_id| {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                if let Some(n) = s
                    .notes
                    .iter()
                    .find(|n| n.id == s.selected_note_id && !n.locked)
                {
                    let mut doc = TaskDoc::parse_or_migrate(&n.content);
                    if doc.delete_task(task_id.as_str()) {
                        s.save_active_content_immediately(doc.to_json(), &ui);
                    }
                }
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_task_clear_completed(move || {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                if let Some(n) = s
                    .notes
                    .iter()
                    .find(|n| n.id == s.selected_note_id && !n.locked)
                {
                    let mut doc = TaskDoc::parse_or_migrate(&n.content);
                    if doc.clear_completed() > 0 {
                        s.save_active_content_immediately(doc.to_json(), &ui);
                    }
                }
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_super_slash(move |cmd| {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                s.commit_draft();
                if let Some(n) = s
                    .notes
                    .iter()
                    .find(|n| n.id == s.selected_note_id && !n.locked)
                {
                    let mut doc = SuperDoc::parse_or_migrate(&n.content);
                    doc.add_block_from_slash(cmd.as_str());
                    s.save_active_content_immediately(doc.to_json(), &ui);
                }
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_super_edit_block(move |block_id, new_txt| {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                if s.draft_note.is_some() && new_txt.is_empty() {
                    return;
                }
                s.commit_draft();
                if let Some(n) = s
                    .notes
                    .iter()
                    .find(|n| n.id == s.selected_note_id && !n.locked)
                {
                    let mut doc = SuperDoc::parse_or_migrate(&n.content);
                    if let Some(b) = doc.blocks.iter_mut().find(|b| b.id == block_id.as_str()) {
                        b.text = new_txt.to_string();
                        s.save_active_content_immediately(doc.to_json(), &ui);
                    }
                }
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_super_toggle_check(move |block_id| {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                if let Some(n) = s
                    .notes
                    .iter()
                    .find(|n| n.id == s.selected_note_id && !n.locked)
                {
                    let mut doc = SuperDoc::parse_or_migrate(&n.content);
                    if let Some(b) = doc.blocks.iter_mut().find(|b| b.id == block_id.as_str()) {
                        b.checked = !b.checked;
                        s.save_active_content_immediately(doc.to_json(), &ui);
                    }
                }
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_super_toggle_expand(move |block_id| {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                if let Some(n) = s
                    .notes
                    .iter()
                    .find(|n| n.id == s.selected_note_id && !n.locked)
                {
                    let mut doc = SuperDoc::parse_or_migrate(&n.content);
                    if let Some(b) = doc.blocks.iter_mut().find(|b| b.id == block_id.as_str()) {
                        b.expanded = !b.expanded;
                        s.save_active_content_immediately(doc.to_json(), &ui);
                    }
                }
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_super_move_block(move |block_id, delta| {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                if let Some(n) = s
                    .notes
                    .iter()
                    .find(|n| n.id == s.selected_note_id && !n.locked)
                {
                    let mut doc = SuperDoc::parse_or_migrate(&n.content);
                    if doc.move_block(block_id.as_str(), delta as isize) {
                        s.save_active_content_immediately(doc.to_json(), &ui);
                    }
                }
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_super_delete_block(move |block_id| {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                if let Some(n) = s
                    .notes
                    .iter()
                    .find(|n| n.id == s.selected_note_id && !n.locked)
                {
                    let mut doc = SuperDoc::parse_or_migrate(&n.content);
                    let before = doc.blocks.len();
                    doc.blocks.retain(|b| b.id != block_id.as_str());
                    if doc.blocks.len() != before {
                        s.save_active_content_immediately(doc.to_json(), &ui);
                    }
                }
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_totp_add(move |issuer, account, secret| {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                let is_draft = s.draft_note.is_some();
                let active_content = s
                    .active_note()
                    .filter(|n| !n.locked)
                    .map(|n| n.content.clone());
                if let Some(content) = active_content {
                    let mut doc = TotpDoc::parse_or_default(&content);
                    match doc.add_account(issuer.as_str(), account.as_str(), secret.as_str()) {
                        Ok(()) => {
                            if is_draft {
                                s.commit_draft();
                            }
                            s.save_active_content_immediately(doc.to_json(), &ui);
                        }
                        Err(e) => ui.set_save_status(SharedString::from(format!("2FA error: {e}"))),
                    }
                }
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_totp_remove(move |acc_id| {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                if let Some(n) = s
                    .notes
                    .iter()
                    .find(|n| n.id == s.selected_note_id && !n.locked)
                {
                    let mut doc = TotpDoc::parse_or_default(&n.content);
                    if doc.remove_account(acc_id.as_str()) {
                        s.save_active_content_immediately(doc.to_json(), &ui);
                    }
                }
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_sheet_update_cell(move |row, col, val| {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                if row < 0 || col < 0 {
                    return;
                }
                let is_draft = s.draft_note.is_some();
                if is_draft && val.is_empty() {
                    return;
                }
                if is_draft {
                    s.commit_draft();
                }
                if let Some(n) = s
                    .notes
                    .iter()
                    .find(|n| n.id == s.selected_note_id && !n.locked)
                {
                    let mut doc = SheetDoc::parse_or_default(&n.content);
                    doc.set_raw(row as usize, col as usize, val.to_string());
                    s.save_active_content_immediately(doc.to_json(), &ui);
                }
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_sheet_add_row(move || {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                s.commit_draft();
                if let Some(n) = s
                    .notes
                    .iter()
                    .find(|n| n.id == s.selected_note_id && !n.locked)
                {
                    let mut doc = SheetDoc::parse_or_default(&n.content);
                    doc.add_row();
                    s.save_active_content_immediately(doc.to_json(), &ui);
                }
            }
        });
    }

    // ==================== Revision History & Attachments ====================
    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_open_history(move || {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                s.flush_dirty(Some(&ui));
                s.refresh_history_modal(&ui);
                ui.set_show_history(true);
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_create_snapshot_now(move || {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                s.flush_dirty(Some(&ui));
                if let Some(note) = s.notes.iter().find(|n| n.id == s.selected_note_id).cloned()
                    && s.service.record_revision(&note).is_ok()
                {
                    s.last_revision_by_note
                        .insert(note.id.clone(), current_unix_ms());
                    s.refresh_history_modal(&ui);
                    ui.set_save_status(SharedString::from("Captured revision snapshot"));
                }
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_restore_revision(move |rev_id| {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                let revs = s
                    .service
                    .list_revisions(&s.selected_note_id)
                    .unwrap_or_default();
                let Some(rev) = revs.into_iter().find(|r| r.id == rev_id.as_str()) else {
                    return;
                };
                if let Some(cur) = s.notes.iter().find(|n| n.id == s.selected_note_id).cloned() {
                    // Snapshot current version first before overwriting!
                    let _ = s.service.record_revision(&cur);
                }
                let sel_id = s.selected_note_id.clone();
                if let Some(note) = s.notes.iter_mut().find(|n| n.id == sel_id) {
                    note.title = rev.title;
                    note.content = rev.content;
                    note.note_type = rev.note_type;
                    note.updated_at = current_unix_ms();
                    note.dirty_sync = true;
                    let updated = note.clone();
                    let _ = s.service.save_note(&updated);
                    ui.set_note_title(SharedString::from(&updated.title));
                    ui.set_note_content(SharedString::from(&updated.content));
                }
                ui.set_show_history(false);
                ui.set_save_status(SharedString::from("Restored revision"));
                s.sync_all(&ui);
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_restore_revision_as_copy(move |rev_id| {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                let revs = s
                    .service
                    .list_revisions(&s.selected_note_id)
                    .unwrap_or_default();
                let Some(rev) = revs.into_iter().find(|r| r.id == rev_id.as_str()) else {
                    return;
                };
                if let Ok(mut copy) = s.service.create_note(rev.note_type, false, false, None) {
                    copy.title = format!(
                        "{} (Restored)",
                        if rev.title.is_empty() {
                            "Untitled"
                        } else {
                            &rev.title
                        }
                    );
                    copy.content = rev.content;
                    let _ = s.service.save_note(&copy);
                    s.selected_note_id = copy.id.clone();
                    s.notes.insert(0, copy);
                    ui.set_show_history(false);
                    ui.set_save_status(SharedString::from("Restored revision as new note"));
                    s.sync_all(&ui);
                }
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_attach_file(move || {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                s.flush_dirty(Some(&ui));
                let note_id = s.active_note().map(|n| n.id.clone()).unwrap_or_default();
                if note_id.is_empty() {
                    return;
                }
                let Some(path) = FileDialog::new()
                    .set_title("Attach File or Image to Note")
                    .pick_file()
                else {
                    return;
                };
                match s
                    .attachments
                    .save_file_from_path(&note_id, &path, s.service.active_crypto())
                {
                    Ok(meta) => {
                        s.commit_draft();
                        let is_img = meta.mime_type.starts_with("image/");
                        let fname = meta.filename.clone();
                        let att_id = meta.id.clone();
                        if s.service.insert_attachment(&meta).is_ok() {
                            // If Markdown & image, auto-append inline image link for instant preview!
                            if is_img
                                && let Some(n) =
                                    s.notes.iter().find(|n| n.id == note_id && !n.locked)
                                && n.note_type == NoteType::Markdown
                            {
                                let next = format!(
                                    "{}\n\n![{fname}](attachment://{att_id})\n",
                                    n.content.trim_end()
                                );
                                s.save_active_content_immediately(next, &ui);
                            } else {
                                s.sync_all(&ui);
                            }
                            ui.set_save_status(SharedString::from(format!("Attached {fname}")));
                        }
                    }
                    Err(e) => ui.set_save_status(SharedString::from(format!("Attach failed: {e}"))),
                }
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_paste_clipboard_image(move |cursor_byte| -> bool {
            let Some(ui) = weak.upgrade() else {
                return false;
            };
            let mut s = ctrl.borrow_mut();
            let note_id = s.active_note().map(|n| n.id.clone()).unwrap_or_default();
            if note_id.is_empty() {
                return false;
            }
            let Ok(mut cb) = arboard::Clipboard::new() else {
                return false;
            };
            let Ok(img) = cb.get_image() else {
                return false;
            };
            s.flush_dirty(Some(&ui));
            match s.attachments.save_clipboard_rgba(
                &note_id,
                img.width as u32,
                img.height as u32,
                img.bytes.into_owned(),
                s.service.active_crypto(),
            ) {
                Ok(meta) => {
                    s.commit_draft();
                    let fname = meta.filename.clone();
                    let att_id = meta.id.clone();
                    if s.service.insert_attachment(&meta).is_ok() {
                        if let Some(n) = s.notes.iter().find(|n| n.id == note_id && !n.locked)
                            && n.note_type == NoteType::Markdown
                        {
                            let mut pos = (cursor_byte.max(0) as usize).min(n.content.len());
                            while pos > 0 && !n.content.is_char_boundary(pos) {
                                pos -= 1;
                            }
                            let embed = format!("\n![{fname}](attachment://{att_id})\n");
                            let mut next = String::with_capacity(n.content.len() + embed.len());
                            next.push_str(&n.content[..pos]);
                            next.push_str(&embed);
                            let after_pos = next.len() as i32;
                            next.push_str(&n.content[pos..]);
                            s.save_active_content_immediately(next, &ui);
                            ui.invoke_select_editor_range(after_pos, after_pos);
                        } else {
                            s.sync_all(&ui);
                        }
                        ui.set_save_status(SharedString::from("Pasted clipboard image ✓"));
                        return true;
                    }
                    false
                }
                Err(e) => {
                    ui.set_save_status(SharedString::from(format!("Paste error: {e}")));
                    false
                }
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_open_attachment(move |att_id| {
            if let Some(ui) = weak.upgrade() {
                let s = ctrl.borrow();
                let list = s
                    .service
                    .list_attachments(&s.selected_note_id)
                    .unwrap_or_default();
                if let Some(meta) = list.iter().find(|a| a.id == att_id.as_str())
                    && let Err(e) = s
                        .attachments
                        .open_with_system(meta, s.service.active_crypto())
                {
                    ui.set_save_status(SharedString::from(format!("Open failed: {e}")));
                }
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_insert_attachment_link(move |att_id| {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                let list = s
                    .service
                    .list_attachments(&s.selected_note_id)
                    .unwrap_or_default();
                let Some(meta) = list.iter().find(|a| a.id == att_id.as_str()) else {
                    return;
                };
                if let Some(n) = s
                    .notes
                    .iter()
                    .find(|n| n.id == s.selected_note_id && !n.locked)
                {
                    let md_embed = if meta.mime_type.starts_with("image/") {
                        format!("\n![{}](attachment://{})\n", meta.filename, meta.id)
                    } else {
                        format!("\n[📎 {}](attachment://{})\n", meta.filename, meta.id)
                    };
                    let next = format!("{}{}", n.content, md_embed);
                    s.save_active_content_immediately(next, &ui);
                }
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_delete_attachment(move |att_id| {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                if let Ok(Some(storage_key)) = s.service.delete_attachment(att_id.as_str()) {
                    s.attachments.delete_blob(&storage_key);
                    ui.set_save_status(SharedString::from("Removed attachment"));
                    s.sync_editor(&ui);
                }
            }
        });
    }

    // ==================== Security, Encryption, Themes, Backups & Sync ====================
    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_unlock_vault(move |passcode| {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                s.touch_activity();
                match s.service.unlock_vault(passcode.as_str()) {
                    Ok(()) => {
                        s.vault_locked = false;
                        ui.set_lock_error_message(SharedString::default());
                        let _ = s.reload_from_db();
                        s.selected_note_id = s
                            .notes
                            .iter()
                            .find(|n| !n.trashed && !n.archived)
                            .or_else(|| s.notes.iter().find(|n| !n.trashed))
                            .map(|n| n.id.clone())
                            .unwrap_or_default();
                        s.run_auto_backup_if_due();
                        ui.set_save_status(SharedString::from("Vault unlocked"));
                        s.sync_all(&ui);
                    }
                    Err(_) => {
                        ui.set_lock_error_message(SharedString::from(
                            "Incorrect passcode — unable to unwrap Vault Root Key.",
                        ));
                    }
                }
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_lock_vault_now(move || {
            if let Some(ui) = weak.upgrade() {
                ctrl.borrow_mut().lock_vault_internal(&ui);
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_enable_or_change_passcode(move |pw| {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                s.flush_dirty(Some(&ui));
                let already_enc = s.service.is_encrypted().unwrap_or(false);
                let res = if already_enc {
                    s.service.change_passcode(pw.as_str())
                } else {
                    let metas = s.service.list_all_attachments().unwrap_or_default();
                    s.service.enable_encryption(pw.as_str()).and_then(|()| {
                        s.attachments
                            .rekey_blobs(&metas, None, s.service.active_crypto())
                    })
                };
                match res {
                    Ok(()) => {
                        ui.set_settings_feedback(SharedString::from(if already_enc {
                            "Passcode rotated (O(1) key wrap) ✓"
                        } else {
                            "Vault encrypted with XChaCha20-Poly1305 ✓"
                        }));
                        s.sync_all(&ui);
                    }
                    Err(e) => {
                        ui.set_settings_feedback(SharedString::from(format!("Crypto error: {e}")))
                    }
                }
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_disable_encryption(move || {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                s.flush_dirty(Some(&ui));
                let old_crypto = s.service.active_crypto().cloned();
                let metas = s.service.list_all_attachments().unwrap_or_default();
                match s.service.disable_encryption() {
                    Ok(()) => {
                        let _ = s.attachments.rekey_blobs(&metas, old_crypto.as_ref(), None);
                        ui.set_settings_feedback(SharedString::from("Local encryption disabled"));
                        s.sync_all(&ui);
                    }
                    Err(e) => {
                        ui.set_settings_feedback(SharedString::from(format!("Error: {e}")));
                    }
                }
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_change_auto_lock(move |mins| {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                s.config.auto_lock_minutes = mins.max(0) as u32;
                ui.set_auto_lock_minutes(mins.max(0));
                s.persist_config(&ui);
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_select_theme_preset(move |preset| {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                s.config.theme_preset = preset.to_string();
                let idx = s.config.effective_palette_index();
                s.config.dark_mode = idx != 1;
                ui.global::<Theme>().set_palette_index(idx);
                ui.set_theme_preset(preset);
                s.persist_config(&ui);
                s.sync_editor(&ui);
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_cycle_quick_theme(move || {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                let next_preset = if s.config.effective_palette_index() == 1 {
                    "dark-charcoal"
                } else {
                    "clean-light"
                };
                s.config.theme_preset = next_preset.to_string();
                let idx = s.config.effective_palette_index();
                s.config.dark_mode = idx != 1;
                ui.global::<Theme>().set_palette_index(idx);
                ui.set_theme_preset(SharedString::from(next_preset));
                s.persist_config(&ui);
                s.sync_all(&ui);
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_tag_filter_edited(move |q| {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                s.tag_filter_query = q.to_string();
                let encrypted = s.service.is_encrypted().unwrap_or(false);
                s.sync_sidebar(&ui, encrypted);
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_font_size_adjusted(move |delta| {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                let next = (s.config.font_size + delta).clamp(MIN_FONT_SIZE, MAX_FONT_SIZE);
                if next != s.config.font_size {
                    s.config.font_size = next;
                    ui.global::<Theme>().set_font_size_px(next);
                    s.persist_config(&ui);
                }
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_toggle_include_subtags(move || {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                s.config.include_subtags = !s.config.include_subtags;
                ui.set_include_subtags(s.config.include_subtags);
                s.persist_config(&ui);
                s.sync_all(&ui);
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_change_backup_schedule(move |sched| {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                s.config.auto_backup_schedule = sched.to_string();
                ui.set_auto_backup_schedule(sched);
                s.persist_config(&ui);
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_export_sn004_plain(move || {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                s.flush_dirty(Some(&ui));
                let Some(path) = FileDialog::new()
                    .set_title("Export Standard Notes 004 Backup (Decrypted)")
                    .set_file_name("standard-notes-backup-004.json")
                    .add_filter("JSON Backup", &["json"])
                    .save_file()
                else {
                    return;
                };
                if s.has_protected_notes(&s.notes) {
                    s.pending_passcode = Some(PendingPasscodeAction::VerifyPlainSn004Export(path));
                    ui.set_prompt_title(SharedString::from("Protected Notes Verification"));
                    ui.set_prompt_subtitle(SharedString::from(
                        "Vault contains Protected notes. Enter your vault passcode to export unencrypted JSON:",
                    ));
                    ui.set_prompt_action_label(SharedString::from("Verify & Export"));
                    ui.set_show_passcode_prompt(true);
                    return;
                }
                let extra_tags: Vec<String> = s
                    .service
                    .list_all_tags()
                    .unwrap_or_default()
                    .into_iter()
                    .map(|t| t.name)
                    .collect();
                match export_standard_notes_004_full(
                    &s.notes,
                    &extra_tags,
                    &s.smart_views,
                    None,
                    None,
                )
                .and_then(|json| Ok(fs::write(&path, json)?))
                {
                    Ok(()) => {
                        ui.set_settings_feedback(SharedString::from("Exported SN 004 JSON ✓"))
                    }
                    Err(e) => {
                        ui.set_settings_feedback(SharedString::from(format!("Export failed: {e}")))
                    }
                }
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_export_sn004_encrypted(move || {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                s.flush_dirty(Some(&ui));
                let Some(path) = FileDialog::new()
                    .set_title("Export Encrypted Standard Notes 004 Backup")
                    .set_file_name("standard-notes-encrypted-004.json")
                    .add_filter("JSON Backup", &["json"])
                    .save_file()
                else {
                    return;
                };
                s.pending_passcode = Some(PendingPasscodeAction::ExportEncryptedSn004(path));
                ui.set_prompt_title(SharedString::from("Encrypt Standard Notes 004 Backup"));
                ui.set_prompt_subtitle(SharedString::from(
                    "Choose a passcode to encrypt all items with Argon2id + XChaCha20-Poly1305:",
                ));
                ui.set_prompt_action_label(SharedString::from("Encrypt & Save"));
                ui.set_show_passcode_prompt(true);
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_import_backup_json(move || {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                s.flush_dirty(Some(&ui));
                let Some(path) = FileDialog::new()
                    .set_title("Import Standard Notes 004 or rnotes Backup")
                    .add_filter("JSON Backup", &["json", "txt"])
                    .pick_file()
                else {
                    return;
                };
                let Ok(raw) = fs::read_to_string(&path) else {
                    ui.set_settings_feedback(SharedString::from("Failed to read file"));
                    return;
                };
                match parse_any_backup_bundle(&raw, None, s.service.active_crypto()) {
                    Ok(bundle) => {
                        if let Ok(count) = s.apply_import_bundle(bundle) {
                            ui.set_settings_feedback(SharedString::from(format!(
                                "Imported {count} notes ✓"
                            )));
                            s.sync_all(&ui);
                        }
                    }
                    Err(_)
                        if raw.contains("\"key_params\"")
                            || raw.contains("enc:v1:")
                            || raw.contains("004:") =>
                    {
                        s.pending_passcode =
                            Some(PendingPasscodeAction::ImportEncryptedBackup(raw));
                        ui.set_prompt_title(SharedString::from("Decrypt Standard Notes Backup"));
                        ui.set_prompt_subtitle(SharedString::from(
                            "This backup file is encrypted. Enter its passcode to decrypt and import:",
                        ));
                        ui.set_prompt_action_label(SharedString::from("Decrypt & Import"));
                        ui.set_show_passcode_prompt(true);
                    }
                    Err(e) => {
                        ui.set_settings_feedback(SharedString::from(format!("Import error: {e}")));
                    }
                }
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_import_markdown_files(move || {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                s.flush_dirty(Some(&ui));
                let Some(paths) = FileDialog::new()
                    .set_title("Import Markdown / Plain Text Files")
                    .add_filter("Notes", &["md", "markdown", "txt"])
                    .pick_files()
                else {
                    return;
                };
                let mut batch = Vec::new();
                for p in paths {
                    if let Ok(n) = import_text_file(&p) {
                        batch.push(n);
                    }
                }
                if let Ok(cnt) = s.service.import_notes(&batch) {
                    let _ = s.reload_from_db();
                    if let Some(first) = batch.first() {
                        s.selected_note_id = first.id.clone();
                    }
                    ui.set_settings_feedback(SharedString::from(format!(
                        "Imported {cnt} file(s) ✓"
                    )));
                    s.sync_all(&ui);
                }
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_export_vault_zip(move || {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                s.flush_dirty(Some(&ui));
                let Some(path) = FileDialog::new()
                    .set_title("Export Vault Archive (.zip)")
                    .set_file_name("rnotes-vault-archive.zip")
                    .add_filter("ZIP Archive", &["zip"])
                    .save_file()
                else {
                    return;
                };
                if s.has_protected_notes(&s.notes) {
                    s.pending_passcode = Some(PendingPasscodeAction::VerifyZipExport {
                        path,
                        only_selected: false,
                    });
                    ui.set_prompt_title(SharedString::from("Protected Notes Verification"));
                    ui.set_prompt_subtitle(SharedString::from(
                        "Vault contains Protected notes. Enter your vault passcode to export unencrypted ZIP:",
                    ));
                    ui.set_prompt_action_label(SharedString::from("Verify & Export"));
                    ui.set_show_passcode_prompt(true);
                    return;
                }
                let atts = s.service.list_all_attachments().unwrap_or_default();
                match export_vault_zip_bytes(
                    &s.notes,
                    &atts,
                    Some(&s.attachments),
                    s.service.active_crypto(),
                )
                .and_then(|bytes| Ok(fs::write(&path, bytes)?))
                {
                    Ok(()) => {
                        ui.set_settings_feedback(SharedString::from("Exported ZIP archive ✓"))
                    }
                    Err(e) => {
                        ui.set_settings_feedback(SharedString::from(format!("ZIP failed: {e}")))
                    }
                }
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_export_active_note(move || {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                s.flush_dirty(Some(&ui));
                let id = s.selected_note_id.clone();
                s.export_single_note_by_id(&id, &ui);
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_export_html_article(move || {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                s.flush_dirty(Some(&ui));
                let Some(note) = s.notes.iter().find(|n| n.id == s.selected_note_id) else {
                    return;
                };
                let (suggested, html_doc) = format_listed_html_article(note);
                let Some(path) = FileDialog::new()
                    .set_title("Export Listed-Style HTML Article")
                    .set_file_name(&suggested)
                    .add_filter("HTML Document", &["html"])
                    .save_file()
                else {
                    return;
                };
                match fs::write(&path, html_doc) {
                    Ok(()) => ui.set_save_status(SharedString::from("Exported HTML article ✓")),
                    Err(e) => {
                        ui.set_save_status(SharedString::from(format!("HTML export error: {e}")))
                    }
                }
            }
        });
    }

    // ==================== Modal Dispatch (Confirm & Passcode Prompt) ====================
    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_confirm_accepted(move || {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                ui.set_show_confirm(false);
                let Some(action) = s.pending_confirm.take() else {
                    return;
                };
                match action {
                    PendingConfirm::DeleteNoteForever(id) => {
                        if s.service.delete_permanently(&id).is_ok() {
                            s.notes.retain(|n| n.id != id);
                            if s.selected_note_id == id {
                                s.selected_note_id.clear();
                            }
                            ui.set_save_status(SharedString::from("Permanently deleted note"));
                        }
                    }
                    PendingConfirm::EmptyTrash => {
                        if let Ok(removed) = s.service.empty_trash() {
                            s.notes.retain(|n| !n.trashed);
                            s.selected_note_id.clear();
                            ui.set_save_status(SharedString::from(format!(
                                "Emptied trash ({removed} deleted)"
                            )));
                        }
                    }
                    PendingConfirm::DeleteTag(tag_name) => {
                        if s.service.delete_tag_globally(&tag_name).is_ok() {
                            let _ = s.reload_from_db();
                            if s.active_section == NavSection::Tag && s.active_tag == tag_name {
                                s.active_section = NavSection::All;
                                s.active_tag.clear();
                            }
                            ui.set_save_status(SharedString::from(format!("Deleted #{tag_name}")));
                        }
                    }
                }
                s.sync_all(&ui);
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_confirm_cancelled(move || {
            if let Some(ui) = weak.upgrade() {
                ctrl.borrow_mut().pending_confirm = None;
                ui.set_show_confirm(false);
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_passcode_prompt_submitted(move |pw| {
            if let Some(ui) = weak.upgrade() {
                let mut s = ctrl.borrow_mut();
                ui.set_show_passcode_prompt(false);
                let Some(task) = s.pending_passcode.take() else {
                    return;
                };
                match task {
                    PendingPasscodeAction::ExportEncryptedSn004(path) => {
                        let extra_tags: Vec<String> = s
                            .service
                            .list_all_tags()
                            .unwrap_or_default()
                            .into_iter()
                            .map(|t| t.name)
                            .collect();
                        match export_standard_notes_004_full(
                            &s.notes,
                            &extra_tags,
                            &s.smart_views,
                            Some(pw.as_str()),
                            None,
                        )
                        .and_then(|json| Ok(fs::write(&path, json)?))
                        {
                            Ok(()) => ui.set_settings_feedback(SharedString::from(
                                "Exported encrypted SN 004 ✓",
                            )),
                            Err(e) => ui.set_settings_feedback(SharedString::from(format!(
                                "Encrypt error: {e}"
                            ))),
                        }
                    }
                    PendingPasscodeAction::ImportEncryptedBackup(raw_json) => {
                        match parse_any_backup_bundle(&raw_json, Some(pw.as_str()), None) {
                            Ok(bundle) => {
                                if let Ok(cnt) = s.apply_import_bundle(bundle) {
                                    ui.set_settings_feedback(SharedString::from(format!(
                                        "Decrypted & imported {cnt} notes ✓"
                                    )));
                                    s.sync_all(&ui);
                                }
                            }
                            Err(e) => ui.set_settings_feedback(SharedString::from(format!(
                                "Decrypt failed: {e}"
                            ))),
                        }
                    }
                    PendingPasscodeAction::VerifyPlainSn004Export(path) => {
                        if s.service.unlock_vault(pw.as_str()).is_err() {
                            ui.set_settings_feedback(SharedString::from(
                                "Incorrect passcode — plain export cancelled",
                            ));
                            return;
                        }
                        let extra_tags: Vec<String> = s
                            .service
                            .list_all_tags()
                            .unwrap_or_default()
                            .into_iter()
                            .map(|t| t.name)
                            .collect();
                        if export_standard_notes_004_full(
                            &s.notes,
                            &extra_tags,
                            &s.smart_views,
                            None,
                            None,
                        )
                        .and_then(|json| Ok(fs::write(&path, json)?))
                        .is_ok()
                        {
                            ui.set_settings_feedback(SharedString::from(
                                "Verified & exported SN 004 JSON ✓",
                            ));
                        }
                    }
                    PendingPasscodeAction::VerifyZipExport {
                        path,
                        only_selected,
                    } => {
                        if s.service.unlock_vault(pw.as_str()).is_err() {
                            ui.set_settings_feedback(SharedString::from(
                                "Incorrect passcode — ZIP export cancelled",
                            ));
                            return;
                        }
                        let subset: Vec<Note> = if only_selected {
                            let ids = s.multi_selected_ids.clone();
                            s.notes
                                .iter()
                                .filter(|n| ids.contains(&n.id))
                                .cloned()
                                .collect()
                        } else {
                            s.notes.clone()
                        };
                        let atts = s.service.list_all_attachments().unwrap_or_default();
                        if export_vault_zip_bytes(
                            &subset,
                            &atts,
                            Some(&s.attachments),
                            s.service.active_crypto(),
                        )
                        .and_then(|b| Ok(fs::write(&path, b)?))
                        .is_ok()
                        {
                            ui.set_settings_feedback(SharedString::from(
                                "Verified & exported ZIP archive ✓",
                            ));
                            ui.set_save_status(SharedString::from("Exported ZIP archive ✓"));
                        }
                    }
                }
            }
        });
    }

    {
        let ctrl = Rc::clone(&controller);
        let weak = ui.as_weak();
        ui.on_passcode_prompt_cancelled(move || {
            if let Some(ui) = weak.upgrade() {
                ctrl.borrow_mut().pending_passcode = None;
                ui.set_show_passcode_prompt(false);
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_default_note_titles_and_maps_note_kinds() {
        let ts_ms = 1_765_100_000_000;
        assert!(!format_default_note_title("datetime", ts_ms).is_empty());
        assert!(!format_default_note_title("date", ts_ms).is_empty());
        assert_eq!(format_default_note_title("empty", ts_ms), "");
        let iso = format_default_note_title("iso", ts_ms);
        assert_eq!(iso.len(), 10);
        assert_eq!(&iso[4..5], "-");

        for k in [
            NoteKind::Markdown,
            NoteKind::Plain,
            NoteKind::Code,
            NoteKind::Tasks,
            NoteKind::SuperDoc,
            NoteKind::Authenticator,
            NoteKind::Spreadsheet,
        ] {
            assert_eq!(config_str_to_note_kind(note_kind_to_config_str(k)), k);
        }
    }

    #[test]
    fn draft_note_stays_out_of_list_until_committed_and_does_not_duplicate() {
        use crate::storage::sqlite::SqliteRepository;

        let temp_dir =
            std::env::temp_dir().join(format!("rnotes-draft-test-{}", uuid::Uuid::new_v4()));
        let repo = SqliteRepository::open_in_memory().unwrap();
        let mut service = NoteService::new(Box::new(repo)).unwrap();
        let _existing = service
            .create_note(NoteType::Markdown, false, false, None)
            .unwrap();
        let attachments = AttachmentStore::new_in_dir(temp_dir.clone()).unwrap();
        let mut ctrl = AppController::new(service, attachments, AppConfig::default()).unwrap();

        let initial_count = ctrl.notes.len();
        assert!(initial_count >= 1);
        assert_eq!(ctrl.filtered_notes().len(), initial_count);

        // First `+` opens draft without persisting or adding to NoteList
        assert!(ctrl.open_draft_note(NoteType::Markdown));
        let first_draft_id = ctrl.active_note().unwrap().id.clone();
        assert_eq!(ctrl.notes.len(), initial_count);
        assert_eq!(ctrl.filtered_notes().len(), initial_count);
        assert_eq!(ctrl.service.list_notes().unwrap().len(), initial_count);

        // Repeated `+` with same kind does not create a second draft
        assert!(!ctrl.open_draft_note(NoteType::Markdown));
        assert_eq!(ctrl.active_note().unwrap().id, first_draft_id);
        assert_eq!(ctrl.notes.len(), initial_count);

        // Switching draft kind replaces draft without committing
        assert!(ctrl.open_draft_note(NoteType::Tasks));
        assert_eq!(ctrl.active_note().unwrap().note_type, NoteType::Tasks);
        assert_eq!(ctrl.notes.len(), initial_count);
        assert_eq!(ctrl.service.list_notes().unwrap().len(), initial_count);

        // Discarding leaves NoteList and SQLite untouched
        ctrl.discard_draft();
        assert!(ctrl.draft_note.is_none());
        assert_eq!(ctrl.notes.len(), initial_count);
        assert_eq!(ctrl.service.list_notes().unwrap().len(), initial_count);

        // Opening and committing inserts into NoteList and persists to SQLite
        assert!(ctrl.open_draft_note(NoteType::Markdown));
        if let Some(d) = ctrl.draft_note.as_mut() {
            d.content = "Actual content".into();
        }
        assert!(ctrl.commit_draft());
        assert!(ctrl.draft_note.is_none());
        assert_eq!(ctrl.notes.len(), initial_count + 1);
        assert_eq!(ctrl.filtered_notes().len(), initial_count + 1);
        assert_eq!(ctrl.service.list_notes().unwrap().len(), initial_count + 1);
        assert_eq!(ctrl.selected_note_id, ctrl.notes[0].id);

        let _ = fs::remove_dir_all(&temp_dir);
    }
}
