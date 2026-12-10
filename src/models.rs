//! The models of the logged-in providers, fetched on the host (no sandbox).
use serde_json::{json, Value};

use crate::{start, secrets};

/// Used when the Anthropic API does not list models for the OAuth token.
pub const ANTHROPIC_ALIASES: &[&str] = &["opus", "sonnet", "haiku", "fable"];

fn base(var: &str, default: &str) -> String {
    std::env::var(var).ok().filter(|v| !v.is_empty()).unwrap_or_else(|| default.into())
}

fn ids(v: &Value) -> Vec<String> {
    v["data"].as_array().or(v["models"].as_array()).cloned().unwrap_or_default().iter().filter_map(|m| m["id"].as_str().map(String::from)).collect()
}

fn get(url: &str, headers: &[(&str, String)]) -> Result<Value, String> {
    let a = crate::litellm::agent(None, std::time::Duration::from_secs(10)).map_err(|e| e.to_string())?;
    let mut r = a.get(url);
    for (k, v) in headers {
        r = r.header(*k, v);
    }
    let mut resp = r.call().map_err(|e| match e {
        ureq::Error::StatusCode(c) => format!("HTTP {c}"),
        _ => "unreachable".into(),
    })?;
    resp.body_mut().read_json().map_err(|_| "not JSON".into())
}

/// Used when Copilot's /models refuses the PAT: the catalog of the pinned pi (offline, a placeholder
/// token is enough), from the sandbox PATH the harnesses come from.
pub fn pi_copilot_catalog() -> Result<Vec<String>, String> {
    let path = std::env::var("AGENTBOX_SANDBOX_PATH").or_else(|_| std::env::var("PATH")).unwrap_or_default();
    let home = tempfile::tempdir().map_err(|e| e.to_string())?;
    let out = std::process::Command::new("pi")
        .args(["--list-models", "github-copilot"])
        .env_clear()
        .env("PATH", path)
        .env("HOME", home.path())
        .env("COPILOT_GITHUB_TOKEN", crate::provider::get("github-copilot").unwrap().placeholder)
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|e| format!("pi: {e}"))?;
    let m: Vec<String> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| match l.split_whitespace().collect::<Vec<_>>()[..] {
            ["github-copilot", id, ..] => Some(id.to_string()),
            _ => None,
        })
        .collect();
    if m.is_empty() {
        return Err("pi listed no Copilot models".into());
    }
    Ok(m)
}

/// `{provider, models, error?, note?}` for one provider with a login.
pub fn for_provider(p: &str, key: &str) -> Value {
    let r = match p {
        "anthropic" => get(
            &format!("{}/v1/models", base("AGENTBOX_ANTHROPIC_API", "https://api.anthropic.com")),
            &[("Authorization", format!("Bearer {key}")), ("anthropic-version", "2023-06-01".into()), ("anthropic-beta", "oauth-2025-04-20".into())],
        )
        .map(|v| ids(&v)),
        "github-copilot" => get(
            &format!("{}/models", base("AGENTBOX_COPILOT_API", "https://api.githubcopilot.com")),
            &[("Authorization", format!("Bearer {key}")), ("Copilot-Integration-Id", "vscode-chat".into())],
        )
        .map(|v| ids(&v)),
        "litellm" => match start::load_host_config().ok().and_then(|c| c.litellm) {
            Some(l) => start::fetch_models(&l.url, key, l.ca_file.as_deref()).map_err(|e| e.to_string()),
            None => Err("no LiteLLM URL in the host config".into()),
        },
        _ => Err("no model list".into()),
    };
    match r {
        Ok(m) => json!({"provider": p, "models": m}),
        Err(e) if p == "anthropic" => json!({"provider": p, "models": ANTHROPIC_ALIASES, "note": format!("aliases; the model list failed: {e}")}),
        Err(e) if p == "github-copilot" => match pi_copilot_catalog() {
            Ok(m) => json!({"provider": p, "models": m, "note": format!("pi's catalog; the model list failed: {e}")}),
            Err(e2) => json!({"provider": p, "models": [], "error": format!("{e}; {e2}")}),
        },
        Err(e) => json!({"provider": p, "models": [], "error": e}),
    }
}

/// Every logged-in provider of `harness` (or of every enabled harness).
pub fn list(harness: Option<&str>) -> anyhow::Result<Vec<Value>> {
    let cfg = start::load_host_config()?;
    let names: Vec<String> = match harness {
        Some(h) => vec![h.to_string()],
        None => cfg.harnesses.clone(),
    };
    let mut providers: Vec<&'static str> = Vec::new();
    for n in &names {
        let h = crate::harness::get(n).ok_or_else(|| anyhow::anyhow!("unknown harness {n}"))?;
        for p in h.providers() {
            if !providers.contains(&p) {
                providers.push(p);
            }
        }
    }
    let have = secrets::load_all();
    Ok(providers.into_iter().filter_map(|p| have.get(p).map(|k| for_provider(p, k))).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn copilot_falls_back_to_pis_catalog() {
        let _l = crate::testlock();
        let d = tempfile::tempdir().unwrap();
        let pi = d.path().join("pi");
        std::fs::write(&pi, "#!/bin/sh\n[ \"$*\" = \"--list-models github-copilot\" ] || exit 1\n[ -n \"$COPILOT_GITHUB_TOKEN\" ] || exit 1\n\
printf 'provider        model    context\\ngithub-copilot  gpt-5    400K\\ngithub-copilot  claude-opus-5.5  1M\\n'\n").unwrap();
        std::fs::set_permissions(&pi, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
        std::env::set_var("AGENTBOX_SANDBOX_PATH", format!("{}:/usr/bin:/bin:/run/current-system/sw/bin", d.path().display()));
        std::env::set_var("AGENTBOX_COPILOT_API", "http://127.0.0.1:1"); // unreachable
        let v = for_provider("github-copilot", "pat");
        assert_eq!(v["models"], json!(["gpt-5", "claude-opus-5.5"]), "{v}");
        assert!(v["note"].as_str().unwrap().contains("pi's catalog"));
        std::env::set_var("AGENTBOX_SANDBOX_PATH", "/nonexistent");
        let v = for_provider("github-copilot", "pat");
        assert!(v["error"].as_str().unwrap().contains("pi"), "{v}");
        std::env::remove_var("AGENTBOX_SANDBOX_PATH");
        std::env::remove_var("AGENTBOX_COPILOT_API");
    }
}
