//! Location of the private directory that holds the daemon socket.

use std::env;
use std::fs::{self, DirBuilder};
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::PathBuf;

fn base_dir() -> Option<PathBuf> {
    let mut names = vec!["KPASS_RUNTIME_DIR", "XDG_RUNTIME_DIR"];
    // macOS has no XDG_RUNTIME_DIR; its TMPDIR is a per-user private directory.
    if cfg!(target_os = "macos") {
        names.push("TMPDIR");
    }
    names
        .into_iter()
        .filter_map(env::var_os)
        .find(|value| !value.is_empty())
        .map(PathBuf::from)
}

/// Creates the directory if needed and refuses one that other users could access.
pub fn runtime_dir() -> Result<PathBuf, String> {
    let base = base_dir().ok_or(
        "no private runtime directory: set XDG_RUNTIME_DIR or KPASS_RUNTIME_DIR".to_string(),
    )?;
    let dir = base.join("kpass");
    match DirBuilder::new().mode(0o700).create(&dir) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(format!("cannot create {}: {e}", dir.display())),
    }
    let meta = fs::symlink_metadata(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    // SAFETY: geteuid has no preconditions.
    let me = unsafe { libc::geteuid() };
    if !meta.is_dir() || meta.uid() != me || meta.mode() & 0o077 != 0 {
        return Err(format!(
            "{} must be a directory only you can access",
            dir.display()
        ));
    }
    Ok(dir)
}

pub fn socket_path() -> Result<PathBuf, String> {
    Ok(runtime_dir()?.join("daemon.sock"))
}
