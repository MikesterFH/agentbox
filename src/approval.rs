//! A project's agentbox.nix applies only once approved: per file, as a hash of its evaluation, in
//! `<config>/allowed/` (never mounted). Every change asks again. Approvals never go through the API.
use std::path::{Path, PathBuf};

use anyhow::Result;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::paths;

/// The start was refused: the file at `dir` is not approved (API error `not_approved`).
#[derive(Debug)]
pub struct NotApproved(pub PathBuf);
impl std::fmt::Display for NotApproved {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "agentbox.nix in {} is not approved: run agentbox allow {}", self.0.display(), self.0.display())
    }
}
impl std::error::Error for NotApproved {}

fn canonical(v: &Value) -> Value {
    match v {
        Value::Object(o) => {
            let mut keys: Vec<_> = o.keys().collect();
            keys.sort();
            Value::Object(keys.into_iter().map(|k| (k.clone(), canonical(&o[k]))).collect())
        }
        Value::Array(a) => Value::Array(a.iter().map(canonical).collect()),
        x => x.clone(),
    }
}

pub fn hash(cfg: &Value) -> String {
    hex::encode(Sha256::digest(canonical(cfg).to_string()))
}

fn record_path(file: &Path) -> PathBuf {
    paths::config_dir().join("allowed").join(crate::config::project_id(file))
}

/// The approved evaluation of this file, if any.
pub fn approved(file: &Path) -> Option<Value> {
    let r: Value = serde_json::from_slice(&std::fs::read(record_path(file)).ok()?).ok()?;
    (r["file"] == json!(file) && r["hash"] == json!(hash(&r["config"]))).then(|| r["config"].clone())
}

pub fn is_approved(file: &Path, cfg: &Value) -> bool {
    approved(file).is_some_and(|a| hash(&a) == hash(cfg))
}

pub fn approve(file: &Path, cfg: &Value) -> Result<()> {
    let d = paths::config_dir().join("allowed");
    crate::fsx::private_dir(&paths::config_dir())?;
    crate::fsx::private_dir(&d)?;
    crate::fsx::write_atomic(&record_path(file), json!({"file": file, "hash": hash(cfg), "config": cfg}).to_string().as_bytes())?;
    Ok(())
}

fn hosts(cfg: &Value) -> Vec<String> {
    cfg.pointer("/network/hosts")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .map(|h| match h {
                    Value::String(s) => format!("{s} (read)"),
                    o => format!("{} ({})", o["host"].as_str().unwrap_or("?"), o["methods"].as_str().unwrap_or("read")),
                })
                .collect()
        })
        .unwrap_or_default()
}

fn mounts(cfg: &Value) -> Vec<String> {
    cfg.get("mounts")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .map(|m| match m {
                    Value::String(s) => format!("{s} (ro)"),
                    o => {
                        let mode = o["mode"].as_str().unwrap_or("ro");
                        let t = o["target"].as_str().map(|t| format!(" -> {t}")).unwrap_or_default();
                        let line = format!("{}{t} ({mode})", o["source"].as_str().unwrap_or("?"));
                        if mode == "rw" { format!("\x1b[1;31m{line}  <- WRITABLE\x1b[0m") } else { line }
                    }
                })
                .collect()
        })
        .unwrap_or_default()
}

fn names(cfg: &Value, k: &str) -> Vec<String> {
    match cfg.get(k) {
        Some(Value::Object(o)) => o.keys().cloned().collect(),
        Some(Value::Array(a)) => a.iter().map(|x| x.as_str().map(String::from).unwrap_or_else(|| x.to_string())).collect(),
        _ => vec![],
    }
}

/// What the file adds, and what changed against the approved state.
pub fn describe(file: &Path, cfg: &Value) -> String {
    let old = approved(file);
    let mut out = format!("{} adds to the sandbox:\n", file.display());
    let sections: [(&str, Vec<String>, Vec<String>); 4] = [
        ("hosts", hosts(cfg), old.as_ref().map(hosts).unwrap_or_default()),
        ("mounts", mounts(cfg), old.as_ref().map(mounts).unwrap_or_default()),
        ("integrations", names(cfg, "integrations"), old.as_ref().map(|o| names(o, "integrations")).unwrap_or_default()),
        ("packages", names(cfg, "packages"), old.as_ref().map(|o| names(o, "packages")).unwrap_or_default()),
    ];
    for (title, now, before) in sections {
        out += &format!("  {title}:{}\n", if now.is_empty() { " none" } else { "" });
        for n in &now {
            let mark = if old.is_some() && !before.contains(n) { "+ " } else { "  " };
            out += &format!("    {mark}{n}\n");
        }
        for b in before.iter().filter(|b| !now.contains(b)) {
            out += &format!("    - {b}\n");
        }
    }
    if let Some(m) = cfg.pointer("/network/mode").and_then(Value::as_str) {
        out += &format!("  mode: {m}\n");
    }
    if old.is_some() {
        out += "  (+ new since your last approval, - removed)\n";
    }
    out
}

/// Ask on the terminal; true when the answer is yes.
pub fn ask(question: &str) -> bool {
    use std::io::Write;
    eprint!("{question} [y/N] ");
    let _ = std::io::stderr().flush();
    let mut a = String::new();
    std::io::stdin().read_line(&mut a).is_ok() && matches!(a.trim(), "y" | "Y" | "yes")
}

pub fn interactive() -> bool {
    unsafe { libc::isatty(0) == 1 && libc::isatty(2) == 1 }
}

/// Check (and, on a terminal, ask for) the approval of `file`'s evaluation.
pub fn require(file: &Path, cfg: &Value, may_ask: bool) -> Result<()> {
    if is_approved(file, cfg) {
        return Ok(());
    }
    let dir = file.parent().unwrap_or(Path::new("/")).to_path_buf();
    if !may_ask {
        return Err(NotApproved(dir).into());
    }
    eprint!("agentbox: {}", describe(file, cfg));
    if ask("Allow this agentbox.nix?") {
        approve(file, cfg)?;
        Ok(())
    } else {
        Err(NotApproved(dir).into())
    }
}
