use std::fs;
use std::io::{Cursor, Write};
use std::path::Path;

use chrono::{Local, TimeZone};
use pulldown_cmark::{Options, Parser, html};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zip::ZipWriter;
use zip::write::SimpleFileOptions;

use crate::crypto::VaultSession;
use crate::domain::editors::{SheetDoc, SuperDoc, TaskDoc};
use crate::domain::note::{AttachmentMeta, Note, NoteType, current_unix_ms};
use crate::domain::smart_view::SmartView;
use crate::domain::tag::normalize_tag_name;
use crate::error::AppResult;
use crate::services::attachments::AttachmentStore;
use crate::services::sn_compat::{
    SnImportBundle, export_standard_notes_004, export_standard_notes_004_full,
    import_standard_notes_004_full,
};
use crate::storage::paths::resolve_backups_dir;

#[derive(Debug, Serialize, Deserialize)]
pub struct BackupBundle {
    pub app: String,
    pub version: u32,
    pub exported_at: i64,
    pub notes: Vec<BackupNote>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct BackupNote {
    pub id: String,
    pub title: String,
    pub content: String,
    #[serde(default = "default_note_type")]
    pub note_type: String,
    #[serde(default = "default_code_lang")]
    pub code_lang: String,
    #[serde(default)]
    pub pinned: bool,
    #[serde(default)]
    pub starred: bool,
    #[serde(default)]
    pub archived: bool,
    #[serde(default)]
    pub trashed: bool,
    #[serde(default)]
    pub locked: bool,
    #[serde(default)]
    pub protected: bool,
    pub created_at: i64,
    pub updated_at: i64,
    #[serde(default)]
    pub tags: Vec<String>,
}

fn default_note_type() -> String {
    "markdown".to_string()
}

fn default_code_lang() -> String {
    "rust".to_string()
}

#[cfg(test)]
pub fn export_json_bundle(notes: &[Note], exported_at: i64) -> AppResult<String> {
    let items: Vec<BackupNote> = notes
        .iter()
        .map(|n| BackupNote {
            id: n.id.clone(),
            title: n.title.clone(),
            content: n.content.clone(),
            note_type: n.note_type.as_str().to_string(),
            code_lang: n.code_lang.clone(),
            pinned: n.pinned,
            starred: n.starred,
            archived: n.archived,
            trashed: n.trashed,
            locked: n.locked,
            protected: n.protected,
            created_at: n.created_at,
            updated_at: n.updated_at,
            tags: n.tags.clone(),
        })
        .collect();

    let bundle = BackupBundle {
        app: "rnotes".to_string(),
        version: 2,
        exported_at,
        notes: items,
    };

    Ok(serde_json::to_string_pretty(&bundle)?)
}

/// Automatically detects and imports EITHER a Standard Notes `004` JSON file (notes + empty tags + smart views)
/// OR an `rnotes` JSON bundle!
pub fn parse_any_backup_bundle(
    raw_json: &str,
    passcode: Option<&str>,
    session_override: Option<&VaultSession>,
) -> AppResult<SnImportBundle> {
    if raw_json.contains("\"items\"") && raw_json.contains("\"content_type\"") {
        return import_standard_notes_004_full(raw_json, passcode, session_override);
    }
    Ok(SnImportBundle {
        notes: parse_json_bundle(raw_json)?,
        empty_tags: Vec::new(),
        smart_views: Vec::new(),
    })
}

#[cfg(test)]
pub fn parse_any_backup_json(raw_json: &str, passcode: Option<&str>) -> AppResult<Vec<Note>> {
    Ok(parse_any_backup_bundle(raw_json, passcode, None)?.notes)
}

pub fn parse_json_bundle(raw_json: &str) -> AppResult<Vec<Note>> {
    let bundle: BackupBundle = serde_json::from_str(raw_json)?;
    let notes = bundle
        .notes
        .into_iter()
        .map(|b| {
            let id = if b.id.trim().is_empty() {
                Uuid::new_v4().to_string()
            } else {
                b.id
            };

            let mut tags: Vec<String> = b
                .tags
                .iter()
                .filter_map(|t| normalize_tag_name(t))
                .collect();
            tags.sort();
            tags.dedup();

            Note {
                id,
                title: b.title,
                content: b.content,
                note_type: NoteType::from_db(&b.note_type),
                code_lang: b.code_lang,
                pinned: b.pinned,
                starred: b.starred,
                archived: b.archived,
                trashed: b.trashed,
                locked: b.locked,
                protected: b.protected,
                dirty_sync: true,
                created_at: b.created_at,
                updated_at: b.updated_at,
                tags,
            }
        })
        .collect();

    Ok(notes)
}

/// Imports an arbitrary `.md` or `.txt` file from disk into a `Note`.
pub fn import_text_file(path: &Path) -> AppResult<Note> {
    let raw = fs::read_to_string(path)?;
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("md")
        .to_ascii_lowercase();
    let note_type = if ext == "txt" {
        NoteType::Plain
    } else {
        NoteType::Markdown
    };
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("Imported Note")
        .replace(['-', '_'], " ");

    let now = current_unix_ms();
    let mut note = Note::new(note_type, false, Vec::new(), now);
    if let Some(first_line) = raw.lines().next()
        && let Some(h1) = first_line.trim().strip_prefix("# ")
    {
        note.title = h1.trim().to_string();
        note.content = raw
            .lines()
            .skip(1)
            .collect::<Vec<_>>()
            .join("\n")
            .trim_start()
            .to_string();
    } else {
        note.title = stem;
        note.content = raw;
    }
    Ok(note)
}

/// Exports active notes (or a selected subset) as a compressed `.zip` archive organized by tag folder,
/// bundling all referenced attachment binaries under `assets/` and rewriting `attachment://<id>` links!
pub fn export_vault_zip_bytes(
    notes: &[Note],
    attachments: &[AttachmentMeta],
    store: Option<&AttachmentStore>,
    crypto: Option<&VaultSession>,
) -> AppResult<Vec<u8>> {
    let mut buf = Cursor::new(Vec::new());
    {
        let mut zip = ZipWriter::new(&mut buf);
        let opts =
            SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);

        let active_note_ids: Vec<&str> = notes
            .iter()
            .filter(|n| !n.trashed)
            .map(|n| n.id.as_str())
            .collect();

        // Map attachment ID -> archive relative path `assets/<id_prefix>-<safe_filename>`
        let mut asset_rel_map: std::collections::HashMap<String, String> =
            std::collections::HashMap::new();

        if let Some(att_store) = store {
            for att in attachments
                .iter()
                .filter(|a| active_note_ids.contains(&a.note_id.as_str()))
            {
                if let Ok(raw_bytes) = att_store.read_bytes(att, crypto) {
                    let safe_name: String = att
                        .filename
                        .chars()
                        .map(|c| {
                            if c.is_alphanumeric() || c == '.' || c == '-' || c == '_' {
                                c
                            } else {
                                '_'
                            }
                        })
                        .collect();
                    let short_id: String = att.id.chars().take(8).collect();
                    let zip_asset_path = format!("assets/{short_id}-{safe_name}");
                    zip.start_file(&zip_asset_path, opts)?;
                    zip.write_all(&raw_bytes)?;
                    asset_rel_map.insert(att.id.clone(), zip_asset_path);
                }
            }
        }

        for (idx, note) in notes.iter().filter(|n| !n.trashed).enumerate() {
            let (fname, mut body) = format_single_note_export(note);
            let folder = note
                .tags
                .first()
                .cloned()
                .unwrap_or_else(|| "untagged".to_string());
            let depth_ups = "../".repeat(folder.split('/').count());
            for (att_id, asset_path) in &asset_rel_map {
                let token = format!("attachment://{att_id}");
                if body.contains(&token) {
                    body = body.replace(&token, &format!("{depth_ups}{asset_path}"));
                }
            }
            let entry_path = format!("{folder}/{idx:03}-{fname}");
            zip.start_file(entry_path, opts)?;
            zip.write_all(body.as_bytes())?;
        }

        // Embed an official Standard Notes 004 manifest inside the ZIP!
        if let Ok(sn_manifest) = export_standard_notes_004(notes, None) {
            zip.start_file("standard-notes-004-backup.json", opts)?;
            zip.write_all(sn_manifest.as_bytes())?;
        }

        zip.finish()?;
    }
    Ok(buf.into_inner())
}

/// Runs automatic rolling local backup (`daily` or `weekly`) if due.
/// When `active_crypto` is `Some(...)`, the backup file is **encrypted on disk** using SN `004` item keys
/// so encrypted vaults NEVER leak plaintext into `~/.local/share/rnotes/backups/`!
pub fn maybe_run_scheduled_backup(
    schedule: &str,
    last_backup_ms: i64,
    max_snapshots: usize,
    notes: &[Note],
    extra_tags: &[String],
    smart_views: &[SmartView],
    active_crypto: Option<&VaultSession>,
) -> AppResult<Option<i64>> {
    let interval_ms = match schedule {
        "daily" => 86_400_000i64,
        "weekly" => 7 * 86_400_000i64,
        _ => return Ok(None),
    };
    let now = current_unix_ms();
    if now - last_backup_ms < interval_ms || notes.is_empty() {
        return Ok(None);
    }

    let dir = resolve_backups_dir()?;
    let stamp = Local
        .timestamp_millis_opt(now)
        .single()
        .map(|dt| dt.format("%Y%m%d-%H%M%S").to_string())
        .unwrap_or_else(|| now.to_string());
    let suffix = if active_crypto.is_some() {
        "encrypted"
    } else {
        "plain"
    };
    let file_path = dir.join(format!("rnotes-autobackup-{stamp}-{suffix}.json"));
    let json = export_standard_notes_004_full(notes, extra_tags, smart_views, None, active_crypto)?;
    fs::write(&file_path, json)?;

    // Prune older snapshots beyond `max_snapshots`
    if let Ok(entries) = fs::read_dir(&dir) {
        let mut files: Vec<_> = entries
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("json"))
            .collect();
        files.sort();
        let keep = max_snapshots.max(1);
        if files.len() > keep {
            let to_remove = files.len() - keep;
            for old in files.into_iter().take(to_remove) {
                let _ = fs::remove_file(old);
            }
        }
    }

    Ok(Some(now))
}

/// Formats a single note for `.md`, `.txt`, or `.csv` export, returning `(suggested_filename, body)`.
pub fn format_single_note_export(note: &Note) -> (String, String) {
    let ext = match note.note_type {
        NoteType::Plain => "txt",
        NoteType::Spreadsheet => "csv",
        _ => "md",
    };

    let base_slug: String = note
        .display_title()
        .chars()
        .map(|c| {
            if c.is_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect::<String>()
        .split('-')
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("-");

    let filename = if base_slug.is_empty() {
        format!("untitled.{ext}")
    } else {
        format!("{base_slug}.{ext}")
    };

    if note.note_type == NoteType::Spreadsheet {
        let sheet = SheetDoc::parse_or_default(&note.content);
        return (filename, format!("{}\n", sheet.to_csv()));
    }

    let raw_body = match note.note_type {
        NoteType::Super => SuperDoc::parse_or_migrate(&note.content).to_markdown(),
        NoteType::Tasks => TaskDoc::parse_or_migrate(&note.content).to_markdown(),
        NoteType::Code => format!("```{}\n{}\n```", note.code_lang, note.content),
        _ => note.content.clone(),
    };

    let trimmed_title = note.title.trim();
    let body = if ext == "md" {
        let mut out = String::new();
        if !trimmed_title.is_empty()
            && !raw_body
                .trim_start()
                .starts_with(&format!("# {trimmed_title}"))
        {
            out.push_str("# ");
            out.push_str(trimmed_title);
            out.push_str("\n\n");
        }
        out.push_str(&raw_body);
        if !out.ends_with('\n') {
            out.push('\n');
        }
        out
    } else {
        let mut out = String::new();
        if !trimmed_title.is_empty() {
            out.push_str(trimmed_title);
            out.push_str("\n\n");
        }
        out.push_str(&raw_body);
        if !out.ends_with('\n') {
            out.push('\n');
        }
        out
    };

    (filename, body)
}

/// Renders a standalone, clean *Listed*-style HTML blog article ready for sharing or publishing!
pub fn format_listed_html_article(note: &Note) -> (String, String) {
    let (md_name, md_body) = format_single_note_export(note);
    let html_name = md_name
        .rsplit_once('.')
        .map(|(stem, _)| format!("{stem}.html"))
        .unwrap_or_else(|| "article.html".into());

    let parser = Parser::new_ext(
        &md_body,
        Options::ENABLE_TABLES | Options::ENABLE_TASKLISTS | Options::ENABLE_STRIKETHROUGH,
    );
    let mut rendered_html = String::new();
    html::push_html(&mut rendered_html, parser);

    let title = html_escape(&note.display_title());
    let date_str = Local
        .timestamp_millis_opt(note.updated_at)
        .single()
        .map(|dt| dt.format("%B %-d, %Y").to_string())
        .unwrap_or_default();
    let tags_str = note.tag_summary();

    let doc = format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>{title} — Published with rnotes</title>
  <style>
    :root {{ color-scheme: light dark; }}
    body {{
      max-width: 700px;
      margin: 3.5rem auto;
      padding: 0 1.5rem;
      font-family: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", sans-serif;
      line-height: 1.7;
      color: #1f2328;
      background: #ffffff;
    }}
    @media (prefers-color-scheme: dark) {{
      body {{ color: #e6edf3; background: #16181d; }}
      pre, code {{ background: #21252d !important; border-color: #2d323c !important; }}
      blockquote {{ border-left-color: #4c8bf5; color: #9ba4b0; }}
    }}
    .meta {{ color: #6b7380; font-size: 0.9rem; margin-bottom: 2rem; }}
    pre {{ background: #f4f5f7; padding: 1rem; border-radius: 8px; overflow-x: auto; border: 1px solid #e1e4ea; }}
    code {{ font-family: ui-monospace, monospace; font-size: 0.9em; }}
    blockquote {{ margin-left: 0; padding-left: 1rem; border-left: 3px solid #086dd6; color: #57606a; }}
    table {{ border-collapse: collapse; width: 100%; margin: 1.2rem 0; }}
    th, td {{ border: 1px solid #2d323c44; padding: 0.5rem 0.75rem; text-align: left; }}
  </style>
</head>
<body>
  <article>
    <div class="meta">{date_str} &middot; {tags}</div>
    {rendered_html}
  </article>
</body>
</html>
"#,
        tags = html_escape(&tags_str)
    );

    (html_name, doc)
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exports_zip_archive_and_listed_html_cleanly() {
        let mut n = Note::new(
            NoteType::Markdown,
            true,
            vec!["rust".into()],
            1_700_000_000_000,
        );
        n.title = "Release Notes 2026!".into();
        n.content = "Everything runs **fast**.".into();

        let zip_bytes = export_vault_zip_bytes(&[n.clone()], &[], None, None).unwrap();
        assert!(zip_bytes.starts_with(b"PK"));

        let bundle_json = export_json_bundle(&[n.clone()], 1_700_000_000_000).unwrap();
        let restored = parse_any_backup_json(&bundle_json, None).unwrap();
        assert_eq!(restored.len(), 1);
        assert_eq!(restored[0].title, "Release Notes 2026!");

        let (html_name, html_doc) = format_listed_html_article(&n);
        assert_eq!(html_name, "release-notes-2026.html");
        assert!(html_doc.contains("<strong>fast</strong>"));
    }
}
