use std::collections::{BTreeSet, HashMap};

use chrono::{SecondsFormat, TimeZone, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::crypto::{
    Sn004KeyParams, VaultKeyEnvelope, VaultSession, decode_key_32, derive_sn004_root_keys,
    hex_encode, sn004_decrypt_item_payload, sn004_decrypt_string, sn004_encrypt_item_payload,
};
use crate::domain::editors::{SheetDoc, SuperDoc, TaskDoc, TotpDoc};
use crate::domain::note::{Note, NoteType, current_unix_ms};
use crate::domain::smart_view::SmartView;
use crate::domain::tag::normalize_tag_name;
use crate::error::{AppError, AppResult};

#[derive(Debug, Default)]
pub struct SnImportBundle {
    pub notes: Vec<Note>,
    pub empty_tags: Vec<String>,
    pub smart_views: Vec<SmartView>,
}

/// Official Standard Notes `004` export/import root file structure.
#[derive(Debug, Serialize, Deserialize)]
pub struct SnExportFile {
    #[serde(default = "default_sn_version")]
    pub version: String,
    #[serde(default)]
    pub items: Vec<SnItem>,
    /// Official Standard Notes `004` `key_params` (or legacy `VaultKeyEnvelope`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_params: Option<Value>,
}

fn default_sn_version() -> String {
    "004".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnItem {
    pub uuid: String,
    pub content_type: String,
    #[serde(default)]
    pub content: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enc_item_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub items_key_id: Option<String>,
    #[serde(default)]
    pub created_at: String,
    #[serde(default)]
    pub updated_at: String,
    #[serde(default)]
    pub deleted: bool,
}

#[derive(Debug, Serialize, Deserialize, Default)]
struct SnRef {
    uuid: String,
    content_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    reference_type: Option<String>,
}

/// Converts internal `Note` content into official Standard Notes editor schema for `004` export/sync.
pub fn note_content_to_official_sn(note: &Note) -> String {
    match note.note_type {
        NoteType::Super => SuperDoc::parse_or_migrate(&note.content).to_sn_lexical_json(),
        NoteType::Tasks => TaskDoc::parse_or_migrate(&note.content).to_markdown(),
        NoteType::Authenticator => {
            TotpDoc::parse_or_default(&note.content).to_sn_token_vault_json()
        }
        NoteType::Spreadsheet => SheetDoc::parse_or_default(&note.content).to_sn_sheets_json(),
        _ => note.content.clone(),
    }
}

/// Normalizes incoming official Standard Notes editor payloads into `rnotes`'s canonical representation.
pub fn official_sn_to_note_content(note_type: NoteType, raw_text: &str) -> String {
    match note_type {
        NoteType::Super => SuperDoc::parse_or_migrate(raw_text).to_json(),
        NoteType::Tasks => TaskDoc::parse_or_migrate(raw_text).to_json(),
        NoteType::Authenticator => TotpDoc::parse_or_default(raw_text).to_json(),
        NoteType::Spreadsheet => SheetDoc::parse_or_default(raw_text).to_json(),
        _ => raw_text.to_string(),
    }
}

/// Convenience wrapper for notes-only export (used by quick callers and tests).
pub fn export_standard_notes_004(notes: &[Note], passcode: Option<&str>) -> AppResult<String> {
    export_standard_notes_004_full(notes, &[], &[], passcode, None)
}

#[cfg(test)]
fn export_standard_notes_004_fast_test(
    notes: &[Note],
    extra_tags: &[String],
    smart_views: &[SmartView],
    passcode: Option<&str>,
) -> AppResult<String> {
    let kp = passcode.map(|_| Sn004KeyParams::new_fast_for_test("local@rnotes"));
    export_standard_notes_004_with_kp(notes, extra_tags, smart_views, passcode, kp, None)
}

/// Exports `notes`, `extra_tags` (including empty 0-note tags & `parentId` folders), and `smart_views`
/// into a 100% official **Standard Notes Protocol `004`** JSON file!
pub fn export_standard_notes_004_full(
    notes: &[Note],
    extra_tags: &[String],
    smart_views: &[SmartView],
    passcode: Option<&str>,
    session_override: Option<&VaultSession>,
) -> AppResult<String> {
    let kp = match passcode {
        Some(pw) if !pw.trim().is_empty() => Some(Sn004KeyParams::new_random("local@rnotes")?),
        _ => None,
    };
    export_standard_notes_004_with_kp(
        notes,
        extra_tags,
        smart_views,
        passcode,
        kp,
        session_override,
    )
}

fn export_standard_notes_004_with_kp(
    notes: &[Note],
    extra_tags: &[String],
    smart_views: &[SmartView],
    passcode: Option<&str>,
    kp: Option<Sn004KeyParams>,
    session_override: Option<&VaultSession>,
) -> AppResult<String> {
    let now_iso = ms_to_iso8601(current_unix_ms());
    let mut items: Vec<SnItem> = Vec::new();

    // Determine active encryption mode:
    // Mode A: Official SN 004 password-derived `master_key` wrapping an `SN|ItemsKey` item
    // Mode B: Automated scheduled backup using already-unlocked `VaultSession` raw items key
    let mut active_items_key: Option<(Zeroizing<[u8; 32]>, Option<String>)> = None;
    let mut header_key_params: Option<Value> = None;

    if let (Some(pw), Some(key_params)) = (passcode, kp)
        && !pw.trim().is_empty()
    {
        let derived = derive_sn004_root_keys(pw, &key_params)?;
        let mut items_key = Zeroizing::new([0u8; 32]);
        getrandom::getrandom(items_key.as_mut())
            .map_err(|e| AppError::Crypto(format!("RNG error: {e}")))?;

        let items_key_uuid = Uuid::new_v4().to_string();
        let ik_plain = serde_json::to_string(&json!({
            "itemsKey": hex_encode(items_key.as_ref()),
            "version": "004"
        }))?;
        let (enc_ik_content, enc_ik_item_key) =
            sn004_encrypt_item_payload(&derived.master_key, &items_key_uuid, &ik_plain)?;

        items.push(SnItem {
            uuid: items_key_uuid.clone(),
            content_type: "SN|ItemsKey".to_string(),
            content: Value::String(enc_ik_content),
            enc_item_key: Some(enc_ik_item_key),
            items_key_id: None,
            created_at: now_iso.clone(),
            updated_at: now_iso.clone(),
            deleted: false,
        });

        active_items_key = Some((items_key, Some(items_key_uuid)));
        header_key_params = Some(serde_json::to_value(&key_params)?);
    } else if let Some(sess) = session_override {
        let mut ik = Zeroizing::new([0u8; 32]);
        ik.copy_from_slice(sess.raw_items_key());
        active_items_key = Some((ik, None));
        header_key_params = Some(json!({ "version": "004", "origin": "rnotes-vault-session" }));
    }

    let seal_item = |uuid: &str,
                     ctype: &str,
                     plain_obj: Value,
                     c_at: String,
                     u_at: String|
     -> AppResult<SnItem> {
        if let Some((ref ik, ref ik_id)) = active_items_key {
            let plain_str = serde_json::to_string(&plain_obj)?;
            let (enc_content, enc_item_key) = sn004_encrypt_item_payload(ik, uuid, &plain_str)?;
            Ok(SnItem {
                uuid: uuid.to_string(),
                content_type: ctype.to_string(),
                content: Value::String(enc_content),
                enc_item_key: Some(enc_item_key),
                items_key_id: ik_id.clone(),
                created_at: c_at,
                updated_at: u_at,
                deleted: false,
            })
        } else {
            Ok(SnItem {
                uuid: uuid.to_string(),
                content_type: ctype.to_string(),
                content: plain_obj,
                enc_item_key: None,
                items_key_id: None,
                created_at: c_at,
                updated_at: u_at,
                deleted: false,
            })
        }
    };

    // Collect every tag path (including synthesized parent folders AND empty 0-note tags!)
    let mut all_tag_paths: BTreeSet<String> = BTreeSet::new();
    let mut tag_to_note_ids: HashMap<String, Vec<String>> = HashMap::new();

    for raw_t in extra_tags {
        if let Some(clean) = normalize_tag_name(raw_t) {
            let mut accum = String::new();
            for seg in clean.split('/').filter(|s| !s.is_empty()) {
                if !accum.is_empty() {
                    accum.push('/');
                }
                accum.push_str(seg);
                all_tag_paths.insert(accum.clone());
            }
        }
    }

    for note in notes {
        for tag in &note.tags {
            if let Some(clean) = normalize_tag_name(tag) {
                let mut accum = String::new();
                for seg in clean.split('/').filter(|s| !s.is_empty()) {
                    if !accum.is_empty() {
                        accum.push('/');
                    }
                    accum.push_str(seg);
                    all_tag_paths.insert(accum.clone());
                }
                tag_to_note_ids
                    .entry(clean)
                    .or_default()
                    .push(note.id.clone());
            }
        }

        let sn_text = note_content_to_official_sn(note);
        let content_obj = json!({
            "title": note.title,
            "text": sn_text,
            "noteType": note.note_type.as_str(),
            "codeLanguage": note.code_lang,
            "editorIdentifier": note.note_type.sn_editor_identifier(),
            "trashed": note.trashed,
            "references": [],
            "appData": {
                "org.standardnotes.sn": {
                    "pinned": note.pinned,
                    "archived": note.archived,
                    "locked": note.locked,
                    "starred": note.starred,
                    "protected": note.protected
                }
            }
        });

        items.push(seal_item(
            &note.id,
            "Note",
            content_obj,
            ms_to_iso8601(note.created_at),
            ms_to_iso8601(note.updated_at),
        )?);
    }

    // Assign stable UUIDs to each tag path so children can reference their parent's UUID via `parentId`!
    let mut path_to_uuid: HashMap<String, String> = HashMap::new();
    for path in &all_tag_paths {
        path_to_uuid.insert(path.clone(), Uuid::new_v4().to_string());
    }

    for path in &all_tag_paths {
        let tag_uuid = path_to_uuid[path].clone();
        let (maybe_parent_uuid, leaf_title) = match path.rsplit_once('/') {
            Some((parent_path, leaf)) => (path_to_uuid.get(parent_path).cloned(), leaf.to_string()),
            None => (None, path.clone()),
        };

        let mut refs: Vec<SnRef> = tag_to_note_ids
            .remove(path)
            .unwrap_or_default()
            .into_iter()
            .map(|id| SnRef {
                uuid: id,
                content_type: "Note".to_string(),
                reference_type: None,
            })
            .collect();

        if let Some(ref p_uuid) = maybe_parent_uuid {
            refs.push(SnRef {
                uuid: p_uuid.clone(),
                content_type: "Tag".to_string(),
                reference_type: Some("TagToParentTag".to_string()),
            });
        }

        let mut sn_app_data = json!({});
        if let Some(ref p_uuid) = maybe_parent_uuid {
            sn_app_data["parentId"] = Value::String(p_uuid.clone());
        }

        let tag_obj = json!({
            "title": leaf_title,
            "references": refs,
            "appData": {
                "org.standardnotes.sn": sn_app_data
            }
        });

        items.push(seal_item(
            &tag_uuid,
            "Tag",
            tag_obj,
            now_iso.clone(),
            now_iso.clone(),
        )?);
    }

    // Export Smart Views as `SN|SmartView`
    for sv in smart_views {
        let sv_obj = json!({
            "title": sv.name,
            "dsl": sv.to_dsl(),
            "predicate": sv.rules,
        });
        let created_iso = ms_to_iso8601(sv.created_at);
        items.push(seal_item(
            &sv.id,
            "SN|SmartView",
            sv_obj,
            created_iso.clone(),
            created_iso,
        )?);
    }

    let file = SnExportFile {
        version: "004".to_string(),
        items,
        key_params: header_key_params,
    };

    Ok(serde_json::to_string_pretty(&file)?)
}

/// Imports an official **Standard Notes `004`** export file (decrypted OR encrypted with official
/// `SN|ItemsKey` + per-item `enc_item_key`, OR legacy `VaultKeyEnvelope`, OR active `VaultSession`),
/// reconstructing `parentId` & dot-notation tag folders, empty tags, and `SN|SmartView` items!
pub fn import_standard_notes_004_full(
    raw_json: &str,
    passcode: Option<&str>,
    session_override: Option<&VaultSession>,
) -> AppResult<SnImportBundle> {
    let parsed: SnExportFile = serde_json::from_str(raw_json)?;

    // 1. Resolve decryption keys (`items_keys_by_id`, `default_items_key`, or `legacy_session`)
    let mut items_keys_by_id: HashMap<String, Zeroizing<[u8; 32]>> = HashMap::new();
    let mut default_items_key: Option<Zeroizing<[u8; 32]>> = session_override.map(|s| {
        let mut k = Zeroizing::new([0u8; 32]);
        k.copy_from_slice(s.raw_items_key());
        k
    });
    let mut legacy_session: Option<VaultSession> = session_override.cloned();

    if let Some(ref kp_val) = parsed.key_params {
        if kp_val.get("wrapped_key_b64").is_some() {
            // Legacy rnotes `VaultKeyEnvelope`
            let env: VaultKeyEnvelope = serde_json::from_value(kp_val.clone())?;
            let pw = passcode.ok_or_else(|| {
                AppError::Crypto("Backup terenkripsi membutuhkan passcode untuk diimpor".into())
            })?;
            legacy_session = Some(VaultSession::unlock(pw, &env)?);
        } else if kp_val.get("pw_nonce").is_some() {
            // Official Standard Notes `004` `key_params`!
            let kp: Sn004KeyParams = serde_json::from_value(kp_val.clone())?;
            let pw = passcode.ok_or_else(|| {
                AppError::Crypto(
                    "Backup Standard Notes 004 terenkripsi membutuhkan passcode".into(),
                )
            })?;
            let derived = derive_sn004_root_keys(pw, &kp)?;

            // Unwrap every `SN|ItemsKey` item in `parsed.items` using `derived.master_key`!
            for ik_item in parsed
                .items
                .iter()
                .filter(|i| i.content_type == "SN|ItemsKey" && !i.deleted)
            {
                let ik_json_str = match (&ik_item.content, &ik_item.enc_item_key) {
                    (Value::String(enc_c), Some(enc_k)) if enc_k.starts_with("004:") => {
                        sn004_decrypt_item_payload(
                            &derived.master_key,
                            &ik_item.uuid,
                            enc_c,
                            enc_k,
                        )?
                    }
                    (Value::String(enc_c), _) if enc_c.starts_with("004:") => {
                        sn004_decrypt_string(&derived.master_key, &ik_item.uuid, enc_c)?
                    }
                    (Value::Object(map), _) => serde_json::to_string(map)?,
                    _ => continue,
                };
                let ik_obj: Value = serde_json::from_str(&ik_json_str)?;
                if let Some(ik_hex) = ik_obj.get("itemsKey").and_then(Value::as_str) {
                    let key_32 = decode_key_32(ik_hex)?;
                    if default_items_key.is_none() {
                        default_items_key = Some(key_32.clone());
                    }
                    items_keys_by_id.insert(ik_item.uuid.clone(), key_32);
                }
            }

            // Fallback if an encrypted 004 file encrypted items directly with `master_key` without `SN|ItemsKey`
            if default_items_key.is_none() {
                default_items_key = Some(derived.master_key);
            }
        }
    }

    let decrypt_sn_item = |item: &SnItem| -> AppResult<Option<Value>> {
        match &item.content {
            Value::Object(map) => Ok(Some(Value::Object(map.clone()))),
            Value::String(s) => {
                if s.trim_start().starts_with('{') {
                    return Ok(Some(serde_json::from_str(s)?));
                }
                if s.starts_with("004:")
                    && let Some(ref enc_k) = item.enc_item_key
                    && enc_k.starts_with("004:")
                {
                    let ik = item
                        .items_key_id
                        .as_ref()
                        .and_then(|id| items_keys_by_id.get(id))
                        .or(default_items_key.as_ref())
                        .ok_or_else(|| {
                            AppError::Crypto(
                                "File backup Standard Notes 004 terenkripsi — masukkan passcode"
                                    .into(),
                            )
                        })?;
                    let dec = sn004_decrypt_item_payload(ik, &item.uuid, s, enc_k)?;
                    return Ok(Some(serde_json::from_str(&dec)?));
                }
                if let Some(ref sess) = legacy_session {
                    let dec = sess.decrypt_str(&item.uuid, s)?;
                    return Ok(Some(serde_json::from_str(&dec)?));
                }
                if let Some(ref ik) = default_items_key
                    && s.starts_with("004:")
                {
                    let dec = sn004_decrypt_string(ik, &item.uuid, s)?;
                    return Ok(Some(serde_json::from_str(&dec)?));
                }
                Err(AppError::Crypto(
                    "File backup Standard Notes ini terenkripsi — masukkan passcode terlebih dahulu"
                        .into(),
                ))
            }
            _ => Ok(None),
        }
    };

    let mut notes_by_id: HashMap<String, Note> = HashMap::new();
    // Raw tags keyed by Tag UUID: `(raw_title, parent_tag_uuid, referenced_note_ids)`
    let mut raw_tags_by_uuid: HashMap<String, (String, Option<String>, Vec<String>)> =
        HashMap::new();
    let mut smart_views: Vec<SmartView> = Vec::new();
    let fallback_now = current_unix_ms();

    for item in parsed.items {
        if item.deleted || item.content_type == "SN|ItemsKey" {
            continue;
        }
        let Some(content_obj) = decrypt_sn_item(&item)? else {
            continue;
        };

        match item.content_type.as_str() {
            "Note" => {
                let id = if item.uuid.trim().is_empty() {
                    Uuid::new_v4().to_string()
                } else {
                    item.uuid
                };
                let title = content_obj
                    .get("title")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let raw_text = content_obj
                    .get("text")
                    .and_then(Value::as_str)
                    .unwrap_or("");

                let note_type = if let Some(nt) =
                    content_obj.get("noteType").and_then(Value::as_str)
                {
                    NoteType::from_db(nt)
                } else if let Some(ed) = content_obj.get("editorIdentifier").and_then(Value::as_str)
                {
                    NoteType::from_sn_identifier(ed)
                } else if raw_text.trim_start().starts_with("{\"root\":") {
                    NoteType::Super
                } else {
                    NoteType::Markdown
                };

                let normalized_content = official_sn_to_note_content(note_type, raw_text);

                let code_lang = content_obj
                    .get("codeLanguage")
                    .and_then(Value::as_str)
                    .unwrap_or("rust")
                    .to_string();

                let trashed = content_obj
                    .get("trashed")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);

                let app_sn = content_obj
                    .get("appData")
                    .and_then(|a| a.get("org.standardnotes.sn"));

                let flag = |key: &str| -> bool {
                    app_sn
                        .and_then(|sn| sn.get(key))
                        .and_then(Value::as_bool)
                        .or_else(|| content_obj.get(key).and_then(Value::as_bool))
                        .unwrap_or(false)
                };

                let created_at = iso8601_to_ms(&item.created_at).unwrap_or(fallback_now);
                let updated_at = iso8601_to_ms(&item.updated_at).unwrap_or(created_at);

                notes_by_id.insert(
                    id.clone(),
                    Note {
                        id,
                        title,
                        content: normalized_content,
                        note_type,
                        code_lang,
                        pinned: flag("pinned"),
                        starred: flag("starred"),
                        archived: flag("archived"),
                        trashed,
                        locked: flag("locked"),
                        protected: flag("protected"),
                        dirty_sync: true,
                        created_at,
                        updated_at,
                        tags: Vec::new(),
                    },
                );
            }
            "Tag" => {
                let raw_title = content_obj
                    .get("title")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .to_string();
                if raw_title.is_empty() {
                    continue;
                }

                let mut parent_id = content_obj
                    .get("appData")
                    .and_then(|a| a.get("org.standardnotes.sn"))
                    .and_then(|sn| sn.get("parentId"))
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .map(str::to_string);

                let mut ref_note_ids = Vec::new();
                if let Some(refs) = content_obj.get("references").and_then(Value::as_array) {
                    for r in refs {
                        let ctype = r
                            .get("content_type")
                            .and_then(Value::as_str)
                            .unwrap_or("Note");
                        let rtype = r.get("reference_type").and_then(Value::as_str);
                        if ctype == "Note"
                            && let Some(uid) = r.get("uuid").and_then(Value::as_str)
                        {
                            ref_note_ids.push(uid.to_string());
                        } else if ctype == "Tag"
                            && parent_id.is_none()
                            && (rtype == Some("TagToParentTag") || rtype.is_none())
                            && let Some(p_uid) = r.get("uuid").and_then(Value::as_str)
                        {
                            parent_id = Some(p_uid.to_string());
                        }
                    }
                }
                let tag_uuid = if item.uuid.trim().is_empty() {
                    Uuid::new_v4().to_string()
                } else {
                    item.uuid
                };
                raw_tags_by_uuid.insert(tag_uuid, (raw_title, parent_id, ref_note_ids));
            }
            "SN|SmartView" => {
                let title = content_obj
                    .get("title")
                    .and_then(Value::as_str)
                    .unwrap_or("Imported View");
                let created_at = iso8601_to_ms(&item.created_at).unwrap_or(fallback_now);
                let mut sv = if let Some(pred) = content_obj.get("predicate")
                    && let Ok(rules) = serde_json::from_value(pred.clone())
                {
                    SmartView::new(title, rules, created_at)
                } else if let Some(dsl) = content_obj.get("dsl").and_then(Value::as_str) {
                    SmartView::from_dsl(title, dsl, created_at)
                } else {
                    SmartView::from_dsl(title, "", created_at)
                };
                if !item.uuid.trim().is_empty() {
                    sv.id = item.uuid;
                }
                smart_views.push(sv);
            }
            _ => {}
        }
    }

    // Reconstruct full hierarchical tag paths from `parentId` chains AND classic SN dot-notation (`work.2026.q4`)!
    let mut empty_tags = Vec::new();
    for tag_uuid in raw_tags_by_uuid.keys() {
        let full_raw_path = resolve_tag_hierarchy_path(tag_uuid, &raw_tags_by_uuid);
        let Some(clean_tag) = normalize_tag_name(&full_raw_path) else {
            continue;
        };
        let (_, _, ref note_ids) = raw_tags_by_uuid[tag_uuid];
        let mut attached_any = false;
        for nid in note_ids {
            if let Some(note) = notes_by_id.get_mut(nid) {
                attached_any = true;
                if !note.tags.contains(&clean_tag) {
                    note.tags.push(clean_tag.clone());
                    note.tags.sort();
                }
            }
        }
        if !attached_any && !empty_tags.contains(&clean_tag) {
            empty_tags.push(clean_tag);
        }
    }
    empty_tags.sort();

    let mut notes: Vec<Note> = notes_by_id.into_values().collect();
    notes.sort_by_key(|a| std::cmp::Reverse(a.updated_at));

    Ok(SnImportBundle {
        notes,
        empty_tags,
        smart_views,
    })
}

fn resolve_tag_hierarchy_path(
    tag_uuid: &str,
    map: &HashMap<String, (String, Option<String>, Vec<String>)>,
) -> String {
    let mut segments = Vec::new();
    let mut visited = Vec::new();
    let mut cursor = Some(tag_uuid);

    while let Some(uid) = cursor {
        if visited.contains(&uid) || visited.len() > 16 {
            break;
        }
        visited.push(uid);
        let Some((title, parent_opt, _)) = map.get(uid) else {
            break;
        };
        // Classic Standard Notes dot-nesting (`work.2026.q4` -> `work/2026/q4`) when no explicit slash
        let normalized_seg = if parent_opt.is_none() && !title.contains('/') && title.contains('.')
        {
            title.replace('.', "/")
        } else {
            title.clone()
        };
        segments.push(normalized_seg);
        cursor = parent_opt.as_deref();
    }

    segments.reverse();
    segments.join("/")
}

pub fn ms_to_iso8601(ms: i64) -> String {
    Utc.timestamp_millis_opt(ms)
        .single()
        .map(|dt| dt.to_rfc3339_opts(SecondsFormat::Millis, true))
        .unwrap_or_else(|| "1970-01-01T00:00:00.000Z".to_string())
}

pub fn iso8601_to_ms(iso: &str) -> Option<i64> {
    chrono::DateTime::parse_from_rfc3339(iso.trim())
        .ok()
        .map(|dt| dt.timestamp_millis())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrips_official_standard_notes_004_with_items_key_parent_tags_and_lexical_super() {
        let mut n = Note::new(
            NoteType::Super,
            true,
            vec!["work/2026/q4".into()],
            1_700_000_000_000,
        );
        n.title = "Standard Notes 004 Full Spec".into();
        n.archived = true;
        n.locked = true;

        let sv = SmartView::from_dsl("Urgent", "#work is:pinned", 1_700_000_000_000);
        let extra_tags = vec!["empty-inbox".to_string()];

        // 1. Decrypted SN 004 export/import (verifying Lexical Super, parentId folders & empty tags)
        let sn_json = export_standard_notes_004_fast_test(
            &[n.clone()],
            &extra_tags,
            std::slice::from_ref(&sv),
            None,
        )
        .unwrap();
        assert!(sn_json.contains("\"version\": \"004\""));
        assert!(sn_json.contains("\"parentId\""));
        assert!(sn_json.contains("\\\"type\\\":\\\"root\\\"")); // Lexical Super AST!

        let bundle = import_standard_notes_004_full(&sn_json, None, None).unwrap();
        assert_eq!(bundle.notes.len(), 1);
        assert_eq!(bundle.notes[0].title, "Standard Notes 004 Full Spec");
        assert_eq!(bundle.notes[0].note_type, NoteType::Super);
        assert_eq!(bundle.notes[0].tags, vec!["work/2026/q4"]);
        assert!(bundle.empty_tags.contains(&"empty-inbox".to_string()));
        assert_eq!(bundle.smart_views.len(), 1);
        assert_eq!(bundle.smart_views[0].name, "Urgent");

        // 2. Official Encrypted SN 004 (`SN|ItemsKey` + per-item `enc_item_key`) export/import!
        let enc_json =
            export_standard_notes_004_fast_test(&[n], &extra_tags, &[sv], Some("vault-pw"))
                .unwrap();
        assert!(enc_json.contains("\"SN|ItemsKey\""));
        assert!(enc_json.contains("\"pw_nonce\""));
        assert!(!enc_json.contains("Standard Notes 004 Full Spec"));
        assert!(!enc_json.contains("empty-inbox"));

        assert!(import_standard_notes_004_full(&enc_json, Some("wrong"), None).is_err());
        let dec_bundle = import_standard_notes_004_full(&enc_json, Some("vault-pw"), None).unwrap();
        assert_eq!(dec_bundle.notes[0].title, "Standard Notes 004 Full Spec");
        assert_eq!(dec_bundle.notes[0].tags, vec!["work/2026/q4"]);
        assert!(dec_bundle.empty_tags.contains(&"empty-inbox".to_string()));
        assert_eq!(dec_bundle.smart_views[0].name, "Urgent");
    }
}
