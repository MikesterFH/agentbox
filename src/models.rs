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
