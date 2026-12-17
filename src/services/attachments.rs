use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::process::Command;

use image::{ImageFormat, RgbaImage};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::crypto::VaultSession;
use crate::domain::note::{AttachmentMeta, current_unix_ms};
use crate::error::{AppError, AppResult};
use crate::storage::paths::resolve_attachments_dir;

pub struct AttachmentStore {
    root_dir: PathBuf,
}

impl AttachmentStore {
    pub fn new_default() -> AppResult<Self> {
        Ok(Self {
            root_dir: resolve_attachments_dir()?,
        })
    }

    #[allow(dead_code)]
    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    #[allow(dead_code)]
    pub fn save_synced_encrypted_blob(
        &self,
        storage_key: &str,
        disk_bytes: &[u8],
    ) -> AppResult<()> {
        fs::write(self.root_dir.join(storage_key), disk_bytes)?;
        Ok(())
    }

    #[cfg(test)]
    pub fn new_in_dir(dir: PathBuf) -> AppResult<Self> {
        fs::create_dir_all(&dir)?;
        Ok(Self { root_dir: dir })
    }

    pub fn save_file_from_path(
        &self,
        note_id: &str,
        src_path: &Path,
        crypto: Option<&VaultSession>,
    ) -> AppResult<AttachmentMeta> {
        let bytes = fs::read(src_path)?;
        let filename = src_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("attachment.bin")
            .to_string();
        let mime_type = guess_mime(&filename);
        self.save_raw_bytes(note_id, &filename, &mime_type, &bytes, crypto)
    }

    /// Saves RGBA pixels from system clipboard (`arboard`) as a PNG attachment.
    pub fn save_clipboard_rgba(
        &self,
        note_id: &str,
        width: u32,
        height: u32,
        rgba_bytes: Vec<u8>,
        crypto: Option<&VaultSession>,
    ) -> AppResult<AttachmentMeta> {
        let img = RgbaImage::from_raw(width, height, rgba_bytes)
            .ok_or_else(|| AppError::Validation("Invalid clipboard image dimensions".into()))?;
        let mut png_buf = Cursor::new(Vec::new());
        img.write_to(&mut png_buf, ImageFormat::Png)
            .map_err(|e| AppError::Validation(format!("PNG encode error: {e}")))?;

        let now = current_unix_ms();
        let filename = format!("clipboard-{now}.png");
        self.save_raw_bytes(note_id, &filename, "image/png", png_buf.get_ref(), crypto)
    }

    pub fn save_raw_bytes(
        &self,
        note_id: &str,
        filename: &str,
        mime_type: &str,
        raw_bytes: &[u8],
        crypto: Option<&VaultSession>,
    ) -> AppResult<AttachmentMeta> {
        let mut hasher = Sha256::new();
        hasher.update(raw_bytes);
        let sha256 = format!("{:x}", hasher.finalize());

        let id = Uuid::new_v4().to_string();
        let storage_key = format!("{id}.blob");
        let dest = self.root_dir.join(&storage_key);

        let disk_payload = match crypto {
            Some(session) => session.encrypt_bytes(id.as_bytes(), raw_bytes)?,
            None => raw_bytes.to_vec(),
        };
        fs::write(dest, disk_payload)?;

        Ok(AttachmentMeta {
            id,
            note_id: note_id.to_string(),
            filename: filename.to_string(),
            mime_type: mime_type.to_string(),
            byte_size: raw_bytes.len() as u64,
            storage_key,
            sha256,
            created_at: current_unix_ms(),
        })
    }

    pub fn read_bytes(
        &self,
        meta: &AttachmentMeta,
        crypto: Option<&VaultSession>,
    ) -> AppResult<Vec<u8>> {
        let path = self.root_dir.join(&meta.storage_key);
        let raw = fs::read(path)?;
        match crypto {
            Some(session) if raw.len() >= 40 => {
                session.decrypt_bytes(meta.id.as_bytes(), &raw).or(Ok(raw))
            }
            _ => Ok(raw),
        }
    }

    /// Re-encrypts or decrypts all attachment blobs on disk when vault encryption state changes.
    pub fn rekey_blobs(
        &self,
        metas: &[AttachmentMeta],
        old_crypto: Option<&VaultSession>,
        new_crypto: Option<&VaultSession>,
    ) -> AppResult<()> {
        for m in metas {
            let Ok(plain) = self.read_bytes(m, old_crypto) else {
                continue;
            };
            let updated = match new_crypto {
                Some(session) => session.encrypt_bytes(m.id.as_bytes(), &plain)?,
                None => plain,
            };
            let _ = fs::write(self.root_dir.join(&m.storage_key), updated);
        }
        Ok(())
    }

    pub fn delete_blob(&self, storage_key: &str) {
        let _ = fs::remove_file(self.root_dir.join(storage_key));
    }

    /// Decodes an image attachment into `(width, height, rgba8_bytes)` for `slint::Image`.
    pub fn decode_rgba_preview(
        &self,
        meta: &AttachmentMeta,
        crypto: Option<&VaultSession>,
    ) -> Option<(u32, u32, Vec<u8>)> {
        if !meta.mime_type.starts_with("image/") {
            return None;
        }
        let bytes = self.read_bytes(meta, crypto).ok()?;
        let dyn_img = image::load_from_memory(&bytes).ok()?;
        // Thumbnail cap at 720px wide for smooth 60fps scrolling
        let resized = if dyn_img.width() > 720 {
            dyn_img.thumbnail(720, 720)
        } else {
            dyn_img
        };
        let rgba = resized.to_rgba8();
        Some((rgba.width(), rgba.height(), rgba.into_raw()))
    }

    /// Opens an attachment with the default Linux desktop handler (`xdg-open`).
    pub fn open_with_system(
        &self,
        meta: &AttachmentMeta,
        crypto: Option<&VaultSession>,
    ) -> AppResult<()> {
        let bytes = self.read_bytes(meta, crypto)?;
        let temp_dir = std::env::temp_dir().join("rnotes-open");
        fs::create_dir_all(&temp_dir)?;
        let safe_name: String = meta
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
        let target = temp_dir.join(safe_name);
        fs::write(&target, bytes)?;

        let _ = Command::new("xdg-open").arg(&target).spawn();
        Ok(())
    }
}

pub fn guess_mime(filename: &str) -> String {
    let ext = filename
        .rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "webp" => "image/webp",
        "pdf" => "application/pdf",
        "md" => "text/markdown",
        "txt" => "text/plain",
        "json" => "application/json",
        _ => "application/octet-stream",
    }
    .to_string()
}

pub fn format_byte_size(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KB", (bytes as f64) / 1024.0)
    } else {
        format!("{:.1} MB", (bytes as f64) / (1024.0 * 1024.0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::KdfParams;

    #[test]
    fn encrypted_attachment_blob_roundtrip_and_sha256_work() {
        let dir = std::env::temp_dir().join(format!("rnotes-att-test-{}", Uuid::new_v4()));
        let store = AttachmentStore::new_in_dir(dir.clone()).unwrap();
        let (session, _) =
            VaultSession::create_new("blob-pass", KdfParams::new_fast_for_test()).unwrap();

        let payload = b"confidential diagram bytes";
        let meta = store
            .save_raw_bytes("note-1", "arch.png", "image/png", payload, Some(&session))
            .unwrap();
        assert_eq!(meta.sha256.len(), 64);

        // Raw file on disk must NOT match plaintext
        let on_disk = fs::read(dir.join(&meta.storage_key)).unwrap();
        assert_ne!(on_disk, payload);

        // Decrypted read matches original bytes
        let decrypted = store.read_bytes(&meta, Some(&session)).unwrap();
        assert_eq!(decrypted, payload);

        store.delete_blob(&meta.storage_key);
        let _ = fs::remove_dir_all(dir);
    }
}
