//! Real credentials and the proxy CA: host only, never mounted into a sandbox.
//!
//! Layout (unchanged from the Python version, the proxy reads it):
//! `<config>/secrets/<provider>`: the token as plain text;
//! `<config>/secrets/<integration>`: `{"value": ..., "binding": ...}` or `{"oauth": {...}, "binding": ...}`.
use std::collections::HashMap;
use std::path::PathBuf;

use anyhow::{bail, Result};
use serde_json::{json, Value};

use crate::{fsx, paths, provider, rules};

/// Logins that are not model providers.
pub const OTHER_LOGINS: &[&str] = &["github"];

/// Everything `agentbox login NAME` stores as a plain token.
pub fn logins() -> Vec<&'static str> {
    let mut v = provider::names();
    v.extend(OTHER_LOGINS);
    v
}

pub fn secrets_dir() -> PathBuf {
    paths::config_dir().join("secrets")
}

fn write(name: &str, text: &str) -> Result<()> {
    fsx::private_dir(&paths::config_dir())?;
    let d = secrets_dir();
    fsx::private_dir(&d)?;
    fsx::write_atomic(&d.join(name), text.as_bytes())?;
    Ok(())
}

pub fn store(name: &str, value: &str) -> Result<()> {
    if !logins().contains(&name) {
        bail!("unknown provider '{name}'; allowed: {}", logins().join(", "));
    }
    if value.trim().is_empty() {
        bail!("empty credential");
    }
    write(name, value.trim())
}

/// What a stored token is bound to: type, header, scheme and the hosts (normalised, unordered).
pub fn binding(i: &Value) -> Result<Value> {
    let n = rules::integration_from_json(i)?;
    let c = n.credential.ok_or_else(|| anyhow::anyhow!("integration {} has no credential", n.name))?;
    let mut hosts: Vec<(String, Vec<String>)> = n
        .hosts
        .iter()
        .map(|r| {
            let mut m = r.methods.clone().unwrap_or_default();
            m.sort();
            (r.host.to_ascii_lowercase(), m)
        })
        .collect();
    hosts.sort();
    let mut b = json!({"hosts": hosts.iter().map(|(h, m)| json!([h, m])).collect::<Vec<_>>(),
                       "type": c.typ, "header": c.header, "scheme": c.scheme});
    if let Some(r) = i.get("resource").and_then(Value::as_str).filter(|r| !r.is_empty()) {
        b["resource"] = json!(r); // oauth: a changed mcp.url must not receive the old login
    }
    Ok(b)
}

fn name_of(i: &Value) -> Result<String> {
    let n = i.get("name").and_then(Value::as_str).unwrap_or("").to_string();
    if logins().contains(&n.as_str()) {
        bail!("bad integration name '{n}'");
    }
    Ok(n)
}

/// Store a token bound to the integration's hosts, so a project file cannot redirect it.
pub fn store_integration(i: &Value, value: &str) -> Result<()> {
    let n = name_of(i)?;
    let b = binding(i)?; // validates the name
    if value.trim().is_empty() {
        bail!("empty credential");
    }
    write(&n, &json!({"value": value.trim(), "binding": b}).to_string())
}

pub const OAUTH_KEYS: &[&str] = &["token_endpoint", "client_id", "refresh_token", "access_token", "expires_at"];

/// The OAuth record, bound like a token; a rotated record is stored through here too.
pub fn store_oauth(i: &Value, rec: &Value) -> Result<()> {
    let n = name_of(i)?;
    let b = binding(i)?;
    if OAUTH_KEYS.iter().any(|k| rec.get(k).is_none()) {
        bail!("incomplete oauth record");
    }
    let o: serde_json::Map<String, Value> = OAUTH_KEYS.iter().map(|k| (k.to_string(), rec[*k].clone())).collect();
    write(&n, &json!({"oauth": o, "binding": b}).to_string())
}

fn read_record(name: &str) -> Option<Value> {
    serde_json::from_slice(&std::fs::read(secrets_dir().join(name)).ok()?).ok()
}

/// The OAuth record if its stored binding still matches the integration, else None.
pub fn read_oauth(i: &Value) -> Option<Value> {
    let rec = read_record(i.get("name")?.as_str()?)?;
    let o = rec.get("oauth")?;
    if rec.get("binding")? == &binding(i).ok()? && OAUTH_KEYS.iter().all(|k| o.get(k).is_some()) {
        return Some(o.clone());
    }
    None
}

#[derive(Debug, PartialEq, Clone, Copy)]
pub enum Status {
    Ok,
    Missing,
    /// hosts differ from the login's
    Changed,
    /// OAuth, no refresh token
    Expired,
}

pub fn now() -> f64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs_f64()
}

pub fn integration_status(i: &Value, now_: f64) -> Status {
    let n = i.get("name").and_then(Value::as_str).unwrap_or("");
    let Some(rec) = read_record(n) else { return Status::Missing };
    if !rec.is_object() {
        return Status::Missing;
    }
    if i.pointer("/credential/type").and_then(Value::as_str) == Some("oauth") {
        if rec.get("oauth").is_none() {
            return Status::Missing;
        }
        let Some(o) = read_oauth(i) else { return Status::Changed };
        let no_refresh = o["refresh_token"].is_null() || o["refresh_token"] == "";
        let exp = o["expires_at"].as_f64().unwrap_or(0.0);
        return if no_refresh && exp - now_ < 60.0 { Status::Expired } else { Status::Ok };
    }
    if !rec.get("value").is_some_and(Value::is_string) {
        return Status::Missing;
    }
    match binding(i) {
        Ok(b) if rec.get("binding") == Some(&b) => Status::Ok,
        _ => Status::Changed,
    }
}

/// Tokens whose stored binding still matches the integration, plus a warning for each that is not usable.
pub fn integration_secrets(integrations: &[Value]) -> (HashMap<String, String>, Vec<String>) {
    let mut got = HashMap::new();
    let mut warn = Vec::new();
    for i in integrations {
        if !i.get("credential").is_some_and(Value::is_object) {
            continue;
        }
        let n = i["name"].as_str().unwrap_or("").to_string();
        match integration_status(i, now()) {
            Status::Ok => {
                if i.pointer("/credential/type").and_then(Value::as_str) != Some("oauth") {
                    // the proxy refreshes oauth ones on use
                    if let Some(v) = read_record(&n).and_then(|r| r["value"].as_str().map(String::from)) {
                        got.insert(n, v);
                    }
                }
            }
            Status::Missing => warn.push(format!("integration {n} has no login; run agentbox login {n}")),
            Status::Expired => warn.push(format!("login of {n} expired; run agentbox login {n}")),
            Status::Changed => warn.push(format!("hosts of {n} changed since login; run agentbox login {n}")),
        }
    }
    (got, warn)
}

/// The stored plain logins (providers and github).
pub fn load_all() -> HashMap<String, String> {
    let d = secrets_dir();
    logins()
        .into_iter()
        .filter_map(|p| {
            let f = d.join(p);
            if !f.is_file() {
                return None;
            }
            std::fs::read_to_string(&f).ok().map(|v| (p.to_string(), v.trim().to_string()))
        })
        .collect()
}

/// The proxy CA's certificate path; generated once per host, key files 0600.
/// Same files as mitmproxy's: `mitmproxy-ca.pem` (key and cert) and `mitmproxy-ca-cert.pem`.
pub fn ensure_ca() -> Result<PathBuf> {
    fsx::private_dir(&paths::config_dir())?;
    let ca = paths::config_dir().join("ca");
    fsx::private_dir(&ca)?;
    let key_cert = ca.join("mitmproxy-ca.pem");
    let cert = ca.join("mitmproxy-ca-cert.pem");
    if !key_cert.exists() {
        let (key_pem, cert_pem) = crate::ca::generate()?;
        fsx::write_atomic(&key_cert, format!("{key_pem}{cert_pem}").as_bytes())?;
        fsx::write_atomic(&cert, cert_pem.as_bytes())?;
    } else if !cert.exists() {
        let all = std::fs::read_to_string(&key_cert)?;
        let c = &all[all.find("-----BEGIN CERTIFICATE-----").ok_or_else(|| anyhow::anyhow!("{} has no certificate", key_cert.display()))?..];
        fsx::write_atomic(&cert, c.as_bytes())?;
    }
    use std::os::unix::fs::PermissionsExt;
    for e in std::fs::read_dir(&ca)?.flatten() {
        let _ = std::fs::set_permissions(e.path(), std::fs::Permissions::from_mode(0o600));
    }
    Ok(cert)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn mode(p: &std::path::Path) -> u32 {
        std::fs::metadata(p).unwrap().permissions().mode() & 0o777
    }

    // the config dir comes from the environment: one test at a time
    fn with_cfg(f: impl FnOnce(&std::path::Path)) {
        let _l = crate::testlock();
        let t = tempfile::tempdir().unwrap();
        let cfg = t.path().join("cfg");
        std::env::set_var("AGENTBOX_CONFIG_DIR", &cfg);
        f(&cfg);
        std::env::remove_var("AGENTBOX_CONFIG_DIR");
    }

    fn ado() -> Value {
        json!({"name": "ado", "hosts": ["dev.azure.com"], "credential": {"type": "token", "header": "authorization", "scheme": "basic"}})
    }
    fn bound(k: &str, v: Value) -> Value {
        let mut a = ado();
        a[k] = v;
        a
    }

    #[test]
    fn store_is_private_and_replaces() {
        with_cfg(|cfg| {
            store("anthropic", "one").unwrap();
            store("anthropic", "  two\n").unwrap();
            assert_eq!(mode(&cfg.join("secrets/anthropic")), 0o600);
            assert_eq!(mode(&cfg.join("secrets")), 0o700);
            assert_eq!(mode(cfg), 0o700);
            assert_eq!(load_all(), [("anthropic".to_string(), "two".to_string())].into());
            let names: Vec<_> = std::fs::read_dir(cfg.join("secrets")).unwrap().map(|e| e.unwrap().file_name()).collect();
            assert_eq!(names, ["anthropic"]);
            std::fs::write(cfg.join("secrets/notes.txt"), "hi").unwrap();
            assert_eq!(load_all().len(), 1);
            assert!(store("openai", "x").unwrap_err().to_string().contains("anthropic, github-copilot"));
            assert!(store("anthropic", " \n").unwrap_err().to_string().contains("empty"));
        })
    }

    #[test]
    fn ca_idempotent_and_key_private() {
        with_cfg(|cfg| {
            let c = ensure_ca().unwrap();
            let first = std::fs::read(&c).unwrap();
            assert_eq!(ensure_ca().unwrap(), c);
            assert_eq!(std::fs::read(&c).unwrap(), first);
            assert!(!String::from_utf8_lossy(&first).contains("PRIVATE KEY"));
            assert_eq!(mode(&cfg.join("ca")), 0o700);
            for e in std::fs::read_dir(cfg.join("ca")).unwrap() {
                let p = e.unwrap().path();
                if String::from_utf8_lossy(&std::fs::read(&p).unwrap()).contains("PRIVATE KEY") {
                    assert_eq!(mode(&p), 0o600);
                }
            }
        })
    }

    #[test]
    fn integrations_bound() {
        with_cfg(|cfg| {
            assert!(store_integration(&bound("name", json!("../x")), "v").is_err());
            assert_eq!(integration_secrets(&[ado()]), (HashMap::new(), vec!["integration ado has no login; run agentbox login ado".to_string()]));
            store_integration(&ado(), "PAT").unwrap();
            assert_eq!(mode(&cfg.join("secrets/ado")), 0o600);
            let ok: HashMap<String, String> = [("ado".to_string(), "PAT".to_string())].into();
            assert_eq!(integration_secrets(&[ado()]), (ok.clone(), vec![]));
            let a = bound("hosts", json!(["dev.azure.com", {"host": "x.example", "methods": "read"}]));
            store_integration(&a, "PAT").unwrap();
            assert_eq!(integration_secrets(&[bound("hosts", json!(["x.example", "dev.azure.com"]))]).0, ok);
            store_integration(&ado(), "PAT").unwrap();
            for ch in [
                bound("hosts", json!(["attacker.example"])),
                bound("credential", json!({"type": "token", "header": "x-api-key", "scheme": "basic"})),
                bound("credential", json!({"type": "token", "header": "authorization", "scheme": "bearer"})),
            ] {
                assert_eq!(integration_secrets(&[ch]), (HashMap::new(), vec!["hosts of ado changed since login; run agentbox login ado".to_string()]));
            }
            assert_eq!(integration_secrets(&[bound("credential", Value::Null)]), (HashMap::new(), vec![]));
            let f = cfg.join("secrets/ado");
            let mut r: Value = serde_json::from_slice(&std::fs::read(&f).unwrap()).unwrap();
            r["value"] = Value::Null;
            std::fs::write(&f, r.to_string()).unwrap();
            assert!(integration_secrets(&[ado()]).0.is_empty());
            std::fs::write(&f, "[1]").unwrap();
            assert_eq!(integration_status(&ado(), 0.0), Status::Missing);
            store_integration(&bound("credential", json!({"type": "token", "scheme": "basic"})), "PAT").unwrap();
            assert_eq!(integration_secrets(&[bound("credential", json!({"type": "token", "header": "Authorization", "scheme": "basic"}))]).0, ok);
            assert!(integration_secrets(&[bound("credential", json!({"type": "oauth", "header": "authorization", "scheme": "basic"}))]).0.is_empty());
        })
    }

    #[test]
    fn oauth_binding_includes_resource() {
        with_cfg(|_| {
            let rec = json!({"token_endpoint": "https://a/t", "client_id": "c", "refresh_token": "R", "access_token": "A", "expires_at": 9e12});
            let mut i = bound("credential", json!({"type": "oauth", "header": "authorization"}));
            i["resource"] = json!("https://mcp.example/mcp");
            store_oauth(&i, &rec).unwrap();
            assert_eq!(integration_status(&i, 0.0), Status::Ok);
            i["resource"] = json!("https://evil.example/mcp");
            assert_eq!(integration_status(&i, 0.0), Status::Changed);
        })
    }
}
