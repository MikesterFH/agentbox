//! Where agentbox keeps things on the host. None of these is ever mounted into a sandbox.
use std::path::PathBuf;

pub fn home() -> PathBuf {
    PathBuf::from(std::env::var_os("HOME").unwrap_or_else(|| "/".into()))
}

/// Host config, secrets, CA and approvals: `$AGENTBOX_CONFIG_DIR` or `~/.config/agentbox`.
pub fn config_dir() -> PathBuf {
    std::env::var_os("AGENTBOX_CONFIG_DIR").map(PathBuf::from).unwrap_or_else(|| home().join(".config/agentbox"))
}

pub fn config_json() -> PathBuf {
    config_dir().join("config.json")
}

/// Per-project state: `~/.local/state/agentbox`.
pub fn state_root() -> PathBuf {
    home().join(".local/state/agentbox")
}

/// Sockets: in the runtime dir, not the state dir (unix socket paths are limited to 108 bytes).
/// shortcut: the /tmp fallback trusts that nobody pre-created it; hosts here have XDG_RUNTIME_DIR.
pub fn runtime_base() -> PathBuf {
    let base = std::env::var_os("XDG_RUNTIME_DIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(format!("/tmp/agentbox-{}", rustix::process::getuid().as_raw())));
    base.join("agentbox")
}

/// The runtime dir, created 0700.
pub fn runtime_dir() -> std::io::Result<PathBuf> {
    let b = runtime_base();
    crate::fsx::private_dir(&b)?;
    Ok(b)
}
