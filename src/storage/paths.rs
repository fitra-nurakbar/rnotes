use std::fs;
use std::path::PathBuf;

use directories::ProjectDirs;

use crate::error::{AppError, AppResult};

fn project_dirs() -> AppResult<ProjectDirs> {
    ProjectDirs::from("org", "rnotes", "rnotes").ok_or(AppError::DataDirUnavailable)
}

/// Resolves `~/.local/share/rnotes/notes.db` following the Linux XDG Base Directory spec.
pub fn resolve_database_path() -> AppResult<PathBuf> {
    let proj_dirs = project_dirs()?;
    let data_dir = proj_dirs.data_local_dir();
    fs::create_dir_all(data_dir)?;
    Ok(data_dir.join("notes.db"))
}

/// Resolves `~/.local/share/rnotes/attachments/` for local/encrypted file & image blobs.
pub fn resolve_attachments_dir() -> AppResult<PathBuf> {
    let proj_dirs = project_dirs()?;
    let dir = proj_dirs.data_local_dir().join("attachments");
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

/// Resolves `~/.local/share/rnotes/backups/` for scheduled rolling vault snapshots.
pub fn resolve_backups_dir() -> AppResult<PathBuf> {
    let proj_dirs = project_dirs()?;
    let dir = proj_dirs.data_local_dir().join("backups");
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

/// Resolves `~/.config/rnotes/config.toml` following the Linux XDG Base Directory spec.
pub fn resolve_config_path() -> AppResult<PathBuf> {
    let proj_dirs = project_dirs()?;
    let cfg_dir = proj_dirs.config_dir();
    fs::create_dir_all(cfg_dir)?;
    Ok(cfg_dir.join("config.toml"))
}
