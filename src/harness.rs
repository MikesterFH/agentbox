//! Harnesses: how each agent CLI is started. A harness owns its providers: the providers it
//! supports are exactly the branches of its `configure`, there is no second list anywhere.
//!
//! A session's `LaunchSpec` is composed in a fixed order: base (auto mode included) ->
//! configure for each logged-in provider -> model -> the Nix build's integrations.
//! Two parts that set the same thing differently are an error.
use std::collections::BTreeMap;

use anyhow::{bail, Result};
use serde_json::{json, Value};

use crate::provider::{self, PROVIDERS};

#[derive(Clone, Debug, Default, PartialEq)]
pub struct LaunchSpec {
    pub argv: Vec<String>,
    pub env: BTreeMap<String, String>,
    /// home-relative path -> content, written into the sandbox home before start
    pub home_files: BTreeMap<String, String>,
    /// env var -> JSON object, rendered into `env` by `finish` (opencode's OPENCODE_CONFIG_CONTENT)
    pub config: BTreeMap<String, Value>,
}

impl LaunchSpec {
    pub fn set_env(&mut self, k: &str, v: impl Into<String>) -> Result<()> {
        let v = v.into();
        match self.env.get(k) {
            Some(old) if *old != v => bail!("conflict: {k} is set twice ({old:?} and {v:?})"),
            _ => {
                self.env.insert(k.into(), v);
                Ok(())
            }
        }
    }

    pub fn add_file(&mut self, rel: &str, content: impl Into<String>) -> Result<()> {
        let c = content.into();
        match self.home_files.get(rel) {
            Some(old) if *old != c => bail!("conflict: home file {rel} is written twice"),
            _ => {
                self.home_files.insert(rel.into(), c);
                Ok(())
            }
        }
    }

    pub fn merge_config(&mut self, var: &str, v: Value) -> Result<()> {
        let slot = self.config.entry(var.into()).or_insert_with(|| json!({}));
        merge(slot, v, var)
    }

    /// Render the config objects into env vars.
    pub fn finish(mut self) -> Result<Self> {
        for (k, v) in std::mem::take(&mut self.config) {
            self.set_env(&k, serde_json::to_string(&v)?)?;
        }
        Ok(self)
    }
}

fn merge(into: &mut Value, v: Value, at: &str) -> Result<()> {
    match (into, v) {
        (Value::Object(a), Value::Object(b)) => {
            for (k, bv) in b {
                match a.get_mut(&k) {
                    Some(av) => merge(av, bv, &format!("{at}.{k}"))?,
                    None => {
                        a.insert(k, bv);
                    }
                }
            }
            Ok(())
        }
        (a, b) if *a == b => Ok(()),
        _ => bail!("conflict: {at} is set twice"),
    }
}

/// What the providers of a session need from the host: LiteLLM's URL and models.
#[derive(Clone, Debug, Default)]
pub struct Ctx {
    pub litellm_url: Option<String>,
    pub litellm_models: Vec<String>,
}

/// A harness's part of the Nix build: its MCP/plugin args and env (harness/<name>.json).
#[derive(Clone, Debug, Default, serde::Deserialize)]
pub struct BuildPart {
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub skipped: Vec<String>,
}

pub trait Harness: Sync {
    fn name(&self) -> &'static str;
    /// argv, env and files every session of this harness has, auto mode included.
    fn base(&self) -> LaunchSpec;
    /// Set up one provider. `Ok(false)`: this harness does not support it.
    fn configure(&self, provider: &str, ctx: &Ctx, spec: &mut LaunchSpec) -> Result<bool>;
    /// Start with this model (provider already validated).
    fn model(&self, provider: &str, id: &str, spec: &mut LaunchSpec) -> Result<()>;
    /// Home paths `mcp add` / `plugin install` inside the sandbox write to (file or dir), removed at start.
    fn neutralise(&self) -> &'static [&'static str];
    /// JSON files that also hold harness state: only these keys are dropped.
    fn neutralise_keys(&self) -> &'static [(&'static str, &'static [&'static str])];

    /// The build's integrations: its args after the command, its env.
    fn integrations(&self, b: &BuildPart, spec: &mut LaunchSpec) -> Result<()> {
        spec.argv.extend(b.args.iter().cloned());
        for (k, v) in &b.env {
            spec.set_env(k, v.clone())?;
        }
        Ok(())
    }

    /// The providers this harness supports: the branches of its `configure`.
    fn providers(&self) -> Vec<&'static str> {
        let ctx = Ctx { litellm_url: Some("http://probe".into()), litellm_models: vec![] };
        PROVIDERS
            .iter()
            .map(|p| p.name)
            .filter(|p| self.configure(p, &ctx, &mut LaunchSpec::default()).unwrap_or(false))
            .collect()
    }
}

/// Compose the spec: base -> configure each provider -> model -> integrations.
pub fn compose(
    h: &dyn Harness,
    providers: &[&str],
    ctx: &Ctx,
    model: Option<(&str, &str)>,
    build: Option<&BuildPart>,
) -> Result<LaunchSpec> {
    let mut spec = h.base();
    for p in providers {
        if !h.configure(p, ctx, &mut spec)? {
            bail!("harness {} does not support provider {p}", h.name());
        }
    }
    if let Some((p, id)) = model {
        h.model(p, id, &mut spec)?;
    }
    if let Some(b) = build {
        h.integrations(b, &mut spec)?;
    }
    spec.finish()
}

fn ph(p: &str) -> &'static str {
    provider::get(p).expect("known provider").placeholder
}

fn litellm_base(ctx: &Ctx) -> Result<String> {
    match &ctx.litellm_url {
        Some(u) => Ok(u.trim_end_matches('/').to_string() + "/v1"),
        None => bail!("litellm has no URL in the host config"),
    }
}

pub struct ClaudeCode;
pub struct Copilot;
pub struct Pi;
pub struct Opencode;

impl Harness for ClaudeCode {
    fn name(&self) -> &'static str {
        "claude-code"
    }
    fn base(&self) -> LaunchSpec {
        let mut s = LaunchSpec { argv: vec!["claude".into(), "--dangerously-skip-permissions".into()], ..Default::default() };
        s.env.insert("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC".into(), "1".into());
        s
    }
    fn configure(&self, provider: &str, _: &Ctx, spec: &mut LaunchSpec) -> Result<bool> {
        match provider {
            "anthropic" => spec.set_env("CLAUDE_CODE_OAUTH_TOKEN", ph("anthropic"))?,
            _ => return Ok(false),
        }
        Ok(true)
    }
    fn model(&self, _: &str, id: &str, spec: &mut LaunchSpec) -> Result<()> {
        spec.argv.extend(["--model".into(), id.into()]);
        Ok(())
    }
    fn neutralise(&self) -> &'static [&'static str] {
        &[".claude/plugins"]
    }
    fn neutralise_keys(&self) -> &'static [(&'static str, &'static [&'static str])] {
        &[(".claude/settings.json", &["enabledPlugins", "extraKnownMarketplaces"]), (".claude.json", &["mcpServers"])]
    }
}

impl Harness for Copilot {
    fn name(&self) -> &'static str {
        "copilot"
    }
    fn base(&self) -> LaunchSpec {
        LaunchSpec { argv: vec!["copilot".into(), "--allow-all-tools".into()], ..Default::default() }
    }
    fn configure(&self, provider: &str, _: &Ctx, spec: &mut LaunchSpec) -> Result<bool> {
        match provider {
            "github-copilot" => spec.set_env("COPILOT_GITHUB_TOKEN", ph("github-copilot"))?,
            _ => return Ok(false),
        }
        Ok(true)
    }
    fn model(&self, _: &str, id: &str, spec: &mut LaunchSpec) -> Result<()> {
        spec.argv.extend(["--model".into(), id.into()]);
        Ok(())
    }
    fn neutralise(&self) -> &'static [&'static str] {
        &[".copilot/mcp-config.json", ".copilot/installed-plugins", ".cache/copilot/marketplaces"]
    }
    fn neutralise_keys(&self) -> &'static [(&'static str, &'static [&'static str])] {
        &[(".copilot/config.json", &["installedPlugins"]), (".copilot/settings.json", &["enabledPlugins"])]
    }
}

impl Harness for Pi {
    fn name(&self) -> &'static str {
        "pi"
    }
    fn base(&self) -> LaunchSpec {
        // pi has no permission prompts: auto mode is its only mode.
        LaunchSpec { argv: vec!["pi".into()], ..Default::default() }
    }
    fn configure(&self, provider: &str, ctx: &Ctx, spec: &mut LaunchSpec) -> Result<bool> {
        match provider {
            // pi picks a provider whose credential is present.
            "github-copilot" => spec.set_env("COPILOT_GITHUB_TOKEN", ph("github-copilot"))?,
            "litellm" => {
                let models: Vec<Value> = ctx.litellm_models.iter().map(|m| json!({"id": m})).collect();
                let f = json!({"providers": {"litellm": {
                    "baseUrl": litellm_base(ctx)?, "api": "openai-completions", "apiKey": ph("litellm"), "models": models}}});
                spec.add_file(".pi/agent/models.json", f.to_string())?;
            }
            _ => return Ok(false),
        }
        Ok(true)
    }
    fn model(&self, provider: &str, id: &str, spec: &mut LaunchSpec) -> Result<()> {
        spec.argv.extend(["--model".into(), format!("{provider}/{id}")]);
        Ok(())
    }
    fn neutralise(&self) -> &'static [&'static str] {
        &[".pi/agent/mcp.json", ".pi/agent/npm", ".pi/agent/git", ".pi/agent/extensions"]
    }
    fn neutralise_keys(&self) -> &'static [(&'static str, &'static [&'static str])] {
        &[(".pi/agent/settings.json", &["packages"])]
    }
}

const OC: &str = "OPENCODE_CONFIG_CONTENT";

impl Harness for Opencode {
    fn name(&self) -> &'static str {
        "opencode"
    }
    fn base(&self) -> LaunchSpec {
        let mut s = LaunchSpec { argv: vec!["opencode".into()], ..Default::default() };
        s.env.insert("OPENCODE_DISABLE_AUTOUPDATE".into(), "1".into());
        s.config.insert(OC.into(), json!({"permission": "allow"}));
        s
    }
    fn configure(&self, provider: &str, ctx: &Ctx, spec: &mut LaunchSpec) -> Result<bool> {
        match provider {
            // opencode loads its Copilot provider as a plugin, which reads auth.json.
            "github-copilot" => {
                let gh = ph("github-copilot");
                spec.add_file(
                    ".local/share/opencode/auth.json",
                    json!({"github-copilot": {"type": "oauth", "refresh": gh, "access": gh, "expires": 0}}).to_string(),
                )?;
            }
            "litellm" => {
                let models: serde_json::Map<String, Value> = ctx.litellm_models.iter().map(|m| (m.clone(), json!({}))).collect();
                spec.merge_config(OC, json!({"provider": {"litellm": {"npm": "@ai-sdk/openai-compatible", "name": "LiteLLM",
                    "options": {"baseURL": litellm_base(ctx)?, "apiKey": ph("litellm")}, "models": models}}}))?;
            }
            _ => return Ok(false),
        }
        Ok(true)
    }
    fn model(&self, provider: &str, id: &str, spec: &mut LaunchSpec) -> Result<()> {
        // The TUI of the pinned version has no --model flag.
        spec.merge_config(OC, json!({"model": format!("{provider}/{id}")}))
    }
    /// OPENCODE_CONFIG_CONTENT layers over the (neutralised) global config, so it carries the
    /// build's MCP config too.
    fn integrations(&self, b: &BuildPart, spec: &mut LaunchSpec) -> Result<()> {
        spec.argv.extend(b.args.iter().cloned());
        for (k, v) in &b.env {
            spec.set_env(k, v.clone())?;
        }
        if let Some(f) = b.env.get("OPENCODE_CONFIG") {
            let v: Value = serde_json::from_slice(&std::fs::read(f)?)?;
            spec.merge_config(OC, v)?;
        }
        Ok(())
    }
    fn neutralise(&self) -> &'static [&'static str] {
        // the whole dir: opencode also loads opencode.jsonc, config.json and plugin(s)/ from it (the seed is written after)
        &[".config/opencode", ".cache/opencode/npm"]
    }
    fn neutralise_keys(&self) -> &'static [(&'static str, &'static [&'static str])] {
        &[]
    }
}

/// All harnesses, in the order they are listed.
pub static HARNESSES: &[&dyn Harness] = &[&ClaudeCode, &Copilot, &Pi, &Opencode];

pub fn get(name: &str) -> Option<&'static dyn Harness> {
    HARNESSES.iter().copied().find(|h| h.name() == name)
}

pub fn names() -> Vec<&'static str> {
    HARNESSES.iter().map(|h| h.name()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx() -> Ctx {
        Ctx { litellm_url: Some("https://ll.example/".into()), litellm_models: vec!["m1".into()] }
    }

    #[test]
    fn names_and_providers_come_from_code() {
        assert_eq!(names(), ["claude-code", "copilot", "pi", "opencode"]);
        assert_eq!(get("claude-code").unwrap().providers(), ["anthropic"]);
        assert_eq!(get("copilot").unwrap().providers(), ["github-copilot"]);
        assert_eq!(get("pi").unwrap().providers(), ["github-copilot", "litellm"]);
        assert_eq!(get("opencode").unwrap().providers(), ["github-copilot", "litellm"]);
    }

    #[test]
    fn env_holds_only_placeholders() {
        for h in HARNESSES {
            let s = compose(*h, &h.providers(), &ctx(), None, None).unwrap();
            for (k, v) in &s.env {
                if k.contains("TOKEN") || k.contains("KEY") {
                    assert!(PROVIDERS.iter().any(|p| p.placeholder == v), "{} {k}", h.name());
                }
            }
        }
    }

    #[test]
    fn claude_code_env() {
        let s = compose(&ClaudeCode, &["anthropic"], &ctx(), None, None).unwrap();
        assert_eq!(s.env["CLAUDE_CODE_OAUTH_TOKEN"], "sk-ant-oat01-agentbox-placeholder");
        assert_eq!(s.env["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"], "1");
    }

    #[test]
    fn opencode_auth_file_holds_placeholder_only() {
        let s = compose(&Opencode, &["github-copilot"], &ctx(), None, None).unwrap();
        let auth: Value = serde_json::from_str(&s.home_files[".local/share/opencode/auth.json"]).unwrap();
        assert_eq!(auth["github-copilot"]["refresh"], "github_pat_agentboxplaceholder");
    }

    #[test]
    fn litellm_per_harness() {
        let pi = compose(&Pi, &["litellm"], &ctx(), None, None).unwrap();
        let m: Value = serde_json::from_str(&pi.home_files[".pi/agent/models.json"]).unwrap();
        assert_eq!(m["providers"]["litellm"]["baseUrl"], "https://ll.example/v1");
        assert_eq!(m["providers"]["litellm"]["models"], json!([{"id": "m1"}]));
        assert!(!pi.env.contains_key("COPILOT_GITHUB_TOKEN"));
        let oc = compose(&Opencode, &["litellm"], &ctx(), None, None).unwrap();
        let c: Value = serde_json::from_str(&oc.env[OC]).unwrap();
        assert_eq!(c["provider"]["litellm"]["options"]["apiKey"], "sk-agentbox-litellm-placeholder");
        assert_eq!(c["provider"]["litellm"]["models"], json!({"m1": {}}));
    }

    #[test]
    fn unsupported_provider_is_an_error() {
        assert!(compose(&ClaudeCode, &["litellm"], &ctx(), None, None).is_err());
    }

    #[test]
    fn conflicting_parts_are_an_error() {
        let b = BuildPart { env: [("CLAUDE_CODE_OAUTH_TOKEN".to_string(), "x".to_string())].into(), ..Default::default() };
        assert!(compose(&ClaudeCode, &["anthropic"], &ctx(), None, Some(&b)).is_err());
        let same = BuildPart { env: [("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC".to_string(), "1".to_string())].into(), ..Default::default() };
        assert!(compose(&ClaudeCode, &["anthropic"], &ctx(), None, Some(&same)).is_ok());
    }

    #[test]
    fn build_args_follow_the_command() {
        let b = BuildPart { args: vec!["--mcp-config".into(), "/nix/store/x.json".into()], ..Default::default() };
        let s = compose(&ClaudeCode, &["anthropic"], &ctx(), None, Some(&b)).unwrap();
        assert_eq!(s.argv, ["claude", "--dangerously-skip-permissions", "--mcp-config", "/nix/store/x.json"]);
    }

    #[test]
    fn auto_mode_and_model_per_harness() {
        let ctx = Ctx { litellm_url: Some("http://l".into()), litellm_models: vec!["m1".into()] };
        let oc = |s: &LaunchSpec| serde_json::from_str::<Value>(&s.env[OC]).unwrap();
        // (harness, provider, model) -> argv, and for opencode its config
        let s = compose(&ClaudeCode, &["anthropic"], &ctx, Some(("anthropic", "opus")), None).unwrap();
        assert_eq!(s.argv, ["claude", "--dangerously-skip-permissions", "--model", "opus"]);
        let s = compose(&Copilot, &["github-copilot"], &ctx, Some(("github-copilot", "gpt-5")), None).unwrap();
        assert_eq!(s.argv, ["copilot", "--allow-all-tools", "--model", "gpt-5"]);
        let s = compose(&Pi, &["github-copilot", "litellm"], &ctx, Some(("litellm", "m1")), None).unwrap();
        assert_eq!(s.argv, ["pi", "--model", "litellm/m1"]); // no prompts: auto mode is pi's only mode
        let s = compose(&Opencode, &["github-copilot"], &ctx, Some(("github-copilot", "gpt-5")), None).unwrap();
        assert_eq!(s.argv, ["opencode"]);
        assert_eq!(oc(&s)["permission"], "allow");
        assert_eq!(oc(&s)["model"], "github-copilot/gpt-5");
        // without --model: the harness default
        let s = compose(&Copilot, &["github-copilot"], &ctx, None, None).unwrap();
        assert_eq!(s.argv, ["copilot", "--allow-all-tools"]);
    }
}
