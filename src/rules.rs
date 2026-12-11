//! Policy core: which requests leave the sandbox, and with which credential.
//! Pure functions, no I/O, so the rules are tested on their own.
use std::collections::HashMap;
use std::sync::Mutex;

use anyhow::{bail, Result};
use base64::Engine;
use serde_json::Value;

use crate::provider::{self, HostMatch, READ};

pub const REGISTRY_HOSTS: &[&str] = &[
    "registry.npmjs.org", "pypi.org", "files.pythonhosted.org", "crates.io", "index.crates.io", "static.crates.io",
    "github.com", "codeload.github.com", "objects.githubusercontent.com",
];
pub const CRED_HEADERS: &[&str] = &["authorization", "x-api-key"];
pub const MINT_PREFIX: &str = "agentbox-copilot-";

pub fn valid_name(n: &str) -> bool {
    let b = n.as_bytes();
    !b.is_empty()
        && b.len() <= 63
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

#[derive(Clone, Debug, PartialEq)]
pub struct HostRule {
    /// exact, or "*.example.com" for any subdomain (not the apex)
    pub host: String,
    /// None = any
    pub methods: Option<Vec<String>>,
}

impl HostRule {
    pub fn matches(&self, host: &str) -> bool {
        let (h, p) = (host.to_ascii_lowercase(), self.host.to_ascii_lowercase());
        match p.strip_prefix('*') {
            Some(suffix) if p.starts_with("*.") => h.ends_with(suffix) && h.len() > suffix.len(),
            _ => h == p,
        }
    }
}

fn read() -> Option<Vec<String>> {
    Some(READ.iter().map(|s| s.to_string()).collect())
}

pub fn host_rule(entry: &Value) -> Result<HostRule> {
    match entry {
        Value::String(s) => Ok(HostRule { host: s.clone(), methods: read() }),
        Value::Object(o) => {
            let host = o.get("host").and_then(Value::as_str).ok_or_else(|| anyhow::anyhow!("host entry without host"))?;
            let any = o.get("methods").and_then(Value::as_str).unwrap_or("read") == "any";
            Ok(HostRule { host: host.into(), methods: if any { None } else { read() } })
        }
        _ => bail!("bad host entry"),
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Credential {
    pub typ: String,
    pub header: String,
    pub scheme: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Integration {
    pub name: String,
    pub hosts: Vec<HostRule>,
    pub credential: Option<Credential>,
}

pub fn integration_from_json(i: &Value) -> Result<Integration> {
    let name = i.get("name").and_then(Value::as_str).unwrap_or("");
    if !valid_name(name) || provider::get(name).is_some() {
        bail!("bad integration name '{name}'");
    }
    let cred = match i.get("credential") {
        Some(Value::Object(c)) => Some(Credential {
            typ: c.get("type").and_then(Value::as_str).unwrap_or("").into(),
            header: c.get("header").and_then(Value::as_str).unwrap_or("authorization").to_ascii_lowercase(),
            scheme: c.get("scheme").and_then(Value::as_str).map(String::from),
        }),
        _ => None,
    };
    let hosts = i.get("hosts").and_then(Value::as_array).cloned().unwrap_or_default();
    Ok(Integration { name: name.into(), hosts: hosts.iter().map(host_rule).collect::<Result<_>>()?, credential: cred })
}

/// Git and the GitHub API for the session's `origin` (fixed at session start).
#[derive(Clone, Debug, PartialEq, Default)]
pub struct GitPolicy {
    /// "owner/repo", lowercased; None: no GitHub origin, nothing may be pushed
    pub origin: Option<String>,
    pub default_branch: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Default)]
pub struct Policy {
    pub providers: Vec<String>,
    pub mode: String,
    /// The host's LiteLLM gateway (from host config only); any method, like a provider.
    pub litellm_host: Option<String>,
    pub integrations: Vec<Integration>,
    pub hosts: Vec<HostRule>,
    /// Some when a GitHub login is stored: git over HTTPS and the GitHub API get the PAT.
    pub git: Option<GitPolicy>,
}

impl Policy {
    pub fn new(providers: &[&str], mode: &str) -> Self {
        Policy { providers: providers.iter().map(|s| s.to_string()).collect(), mode: mode.into(), ..Default::default() }
    }
}

pub fn policy_from_json(d: &Value) -> Result<Policy> {
    let arr = |k: &str| d.get(k).and_then(Value::as_array).cloned().unwrap_or_default();
    let git = d.get("git").filter(|g| g.is_object()).map(|g| GitPolicy {
        origin: g.get("origin").and_then(Value::as_str).map(|s| s.to_ascii_lowercase()),
        default_branch: g.get("default_branch").and_then(Value::as_str).map(String::from),
    });
    Ok(Policy {
        providers: arr("providers").iter().filter_map(Value::as_str).map(String::from).collect(),
        mode: d.get("mode").and_then(Value::as_str).unwrap_or("strict").into(),
        litellm_host: d.get("litellm_host").and_then(Value::as_str).map(String::from),
        integrations: arr("integrations").iter().map(integration_from_json).collect::<Result<_>>()?,
        hosts: arr("hosts").iter().map(host_rule).collect::<Result<_>>()?,
        git,
    })
}

#[derive(Clone, Debug)]
pub struct Request {
    pub host: String,
    pub method: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    /// read only where the rules need it (`gitrules::needs_body`)
    pub body: Option<Vec<u8>>,
}

#[derive(Clone, Debug)]
pub struct Verdict {
    pub allow: bool,
    pub reason: String,
    pub headers: Vec<(String, String)>,
}

/// The real secrets: static ones, plus OAuth tokens fetched when asked for.
pub trait Secrets: Sync {
    fn get(&self, name: &str) -> Option<String>;
    /// GitHub lookups with the PAT (the git rules); None: no GitHub login, anything needing one is blocked.
    fn github(&self) -> Option<&dyn crate::gitrules::GithubApi> {
        None
    }
}

impl Secrets for HashMap<String, String> {
    fn get(&self, name: &str) -> Option<String> {
        HashMap::get(self, name).cloned()
    }
}

/// Copilot session tokens: the sandbox gets a minted placeholder, the proxy keeps the real one.
#[derive(Default)]
pub struct Minted(Mutex<HashMap<String, String>>);

impl Minted {
    pub fn mint(&self, real: &str) -> String {
        let p = format!("{MINT_PREFIX}{}", crate::fsx::token_hex(8));
        self.0.lock().unwrap().insert(p.clone(), real.into());
        p
    }
    pub fn get(&self, p: &str) -> Option<String> {
        self.0.lock().unwrap().get(p).cloned()
    }
}

/// Who a host belongs to.
#[derive(Clone, Debug, PartialEq)]
pub enum Owner {
    Provider(String),
    Integration(String),
    /// git and the GitHub API with the GitHub login
    Github,
    /// a credential-less host
    None,
}

/// (owner, allowed methods; None = any) or None if the host is not allowed.
pub fn route(policy: &Policy, host: &str) -> Option<(Owner, Option<Vec<String>>)> {
    if policy.git.is_some() && (HostMatch::Exact("github.com").matches(host) || HostMatch::Exact("api.github.com").matches(host)) {
        return Some((Owner::Github, None)); // methods and paths: the git rules decide
    }
    route_providers(policy, host)
}

/// The route without the GitHub login (also Copilot's own requests to api.github.com).
fn route_providers(policy: &Policy, host: &str) -> Option<(Owner, Option<Vec<String>>)> {
    let ms = |m: &Option<&'static [&'static str]>| m.map(|m| m.iter().map(|s| s.to_string()).collect());
    for p in &policy.providers {
        if let Some(pr) = provider::get(p) {
            for (hm, methods) in pr.hosts {
                if hm.matches(host) {
                    return Some((Owner::Provider(p.clone()), ms(methods)));
                }
            }
        }
    }
    // shortcut: matches the host name only, not the port; fine while one LiteLLM runs per host name.
    if policy.providers.iter().any(|p| p == "litellm")
        && policy.litellm_host.as_deref().is_some_and(|h| h.eq_ignore_ascii_case(host))
    {
        return Some((Owner::Provider("litellm".into()), None));
    }
    for i in &policy.integrations {
        for r in &i.hosts {
            if r.matches(host) {
                return Some((Owner::Integration(i.name.clone()), r.methods.clone()));
            }
        }
    }
    for r in &policy.hosts {
        if r.matches(host) {
            return Some((Owner::None, r.methods.clone()));
        }
    }
    if policy.mode == "registries" && REGISTRY_HOSTS.contains(&host) {
        return Some((Owner::None, read()));
    }
    None
}

pub fn host_allowed(policy: &Policy, host: &str) -> bool {
    route(policy, host).is_some()
}

/// The value with its placeholder replaced, or None if it carries a foreign credential.
/// The placeholder must be the whole credential (optionally after Bearer/token).
fn swap(value: &str, name: &str, secrets: &dyn Secrets, minted: &Minted, is_provider: bool) -> Option<String> {
    let v = value.trim();
    let (scheme, token) = match v.split_once(char::is_whitespace) {
        Some((s, rest)) if s.eq_ignore_ascii_case("bearer") || s.eq_ignore_ascii_case("token") => (Some(s), rest.trim()),
        Some(_) => return None,
        None => (None, v),
    };
    if token.is_empty() || token.contains(char::is_whitespace) {
        return None;
    }
    let ph = if is_provider { provider::placeholder_of(name) } else { provider::placeholder(name) };
    let real = if token == ph {
        secrets.get(name)
    } else if name == "github-copilot" {
        minted.get(token)
    } else {
        None
    }?;
    Some(match scheme {
        Some(s) => format!("{s} {real}"),
        None => real,
    })
}

pub fn b64(s: &str) -> String {
    base64::engine::general_purpose::STANDARD.encode(s)
}

/// `Basic base64(user:placeholder)` -> `Basic base64(user:real)`.
pub fn swap_basic(value: &str, name: &str, placeholder: &str, secrets: &dyn Secrets) -> Option<String> {
    let v = value.trim();
    let (s, rest) = v.split_once(char::is_whitespace)?;
    let enc = rest.trim();
    if !s.eq_ignore_ascii_case("basic") || enc.is_empty() || enc.contains(char::is_whitespace) {
        return None;
    }
    let raw = base64::engine::general_purpose::STANDARD.decode(enc).ok()?;
    let text = String::from_utf8(raw).ok()?;
    let (user, pw) = text.split_once(':').unwrap_or((&text, ""));
    if pw != placeholder {
        return None;
    }
    let real = secrets.get(name)?;
    Some(format!("Basic {}", b64(&format!("{user}:{real}"))))
}

fn copilot_credential(policy: &Policy, req: &Request, minted: &Minted) -> bool {
    policy.providers.iter().any(|p| p == "github-copilot")
        && req.headers.iter().any(|(k, v)| {
            let lk = k.to_ascii_lowercase();
            CRED_HEADERS.contains(&lk.as_str())
                && v.split_whitespace().last().is_some_and(|t| t == provider::placeholder_of("github-copilot") || minted.get(t).is_some())
        })
}

pub fn decide(policy: &Policy, req: &Request, secrets: &dyn Secrets, minted: &Minted) -> Verdict {
    let block = |reason: String| Verdict { allow: false, reason, headers: req.headers.clone() };
    let Some((mut owner, mut methods)) = route(policy, &req.host) else {
        return block(format!("host {} not allowed", req.host));
    };
    if owner == Owner::Github && copilot_credential(policy, req, minted) {
        // Copilot's token exchange on api.github.com carries its own placeholder: the provider's rules
        match route_providers(policy, &req.host) {
            Some((o, m)) => (owner, methods) = (o, m),
            None => return block(format!("host {} not allowed", req.host)),
        }
    }
    if let Some(m) = &methods {
        if !m.iter().any(|x| x.eq_ignore_ascii_case(&req.method)) {
            return block(format!("method {} not allowed on {}", req.method, req.host));
        }
    }
    if owner == Owner::Github {
        return crate::gitrules::decide_github(policy, req, secrets);
    }
    let (name, is_provider) = match &owner {
        Owner::Provider(p) => (Some(p.as_str()), true),
        Owner::Integration(i) => (Some(i.as_str()), false),
        _ => (None, false),
    };
    let cred = match &owner {
        Owner::Integration(n) => policy.integrations.iter().find(|i| &i.name == n).and_then(|i| i.credential.clone()),
        _ => None,
    };
    let mut out = Vec::new();
    for (k, value) in &req.headers {
        let lk = k.to_ascii_lowercase();
        if !is_provider && lk == "cookie" {
            continue; // a session cookie on a registry or integration host would authenticate an attacker's account
        }
        let mut value = value.clone();
        if CRED_HEADERS.contains(&lk.as_str()) || cred.as_ref().is_some_and(|c| c.header == lk) {
            let swapped = match (&cred, name) {
                (Some(c), Some(n)) if c.header == lk && c.scheme.as_deref() == Some("basic") => {
                    swap_basic(&value, n, &provider::placeholder(n), secrets)
                }
                (Some(c), Some(n)) if c.header == lk => swap(&value, n, secrets, minted, false),
                (_, Some(n)) if is_provider => swap(&value, n, secrets, minted, true),
                _ => None, // credential-less host, or a header this integration does not own
            };
            match swapped {
                Some(s) => value = s,
                None => return block(format!("credential in {lk} is not a placeholder")),
            }
        }
        out.push((k.clone(), value));
    }
    Verdict { allow: true, reason: "allowed".into(), headers: out }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn secrets() -> HashMap<String, String> {
        [("anthropic", "sk-ant-oat01-REAL"), ("github-copilot", "github_pat_REAL")].iter().map(|(a, b)| (a.to_string(), b.to_string())).collect()
    }
    fn req(host: &str, method: &str, headers: &[(&str, &str)], path: &str) -> Request {
        Request {
            host: host.into(),
            method: method.into(),
            path: path.into(),
            headers: headers.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect(),
            body: None,
        }
    }
    fn hdr(v: &Verdict, n: &str) -> Vec<String> {
        v.headers.iter().filter(|(k, _)| k.eq_ignore_ascii_case(n)).map(|(_, v)| v.clone()).collect()
    }
    fn d(p: &Policy, r: Request) -> Verdict {
        decide(p, &r, &secrets(), &Minted::default())
    }
    fn claude() -> Policy {
        Policy::new(&["anthropic"], "registries")
    }
    fn copilot() -> Policy {
        Policy::new(&["github-copilot"], "registries")
    }
    const PA: &str = "sk-ant-oat01-agentbox-placeholder";
    const PG: &str = "github_pat_agentboxplaceholder";

    #[test]
    fn hosts_modes_methods() {
        let v = d(&claude(), req("example.com", "GET", &[], "/"));
        assert!(!v.allow && v.reason.starts_with("host"));
        assert!(d(&claude(), req("registry.npmjs.org", "GET", &[], "/")).allow);
        let v = d(&Policy::new(&["anthropic"], "strict"), req("registry.npmjs.org", "GET", &[], "/"));
        assert!(!v.allow && v.reason.starts_with("host"));
        let v = d(&claude(), req("registry.npmjs.org", "PUT", &[], "/"));
        assert!(!v.allow && v.reason.starts_with("method"));
        let v = d(&copilot(), req("api.github.com", "POST", &[], "/gists"));
        assert!(!v.allow && v.reason.starts_with("method"));
    }

    #[test]
    fn placeholder_swaps() {
        let v = d(&claude(), req("api.anthropic.com", "POST", &[("Authorization", &format!("Bearer {PA}"))], "/"));
        assert!(v.allow && hdr(&v, "authorization") == ["Bearer sk-ant-oat01-REAL"]);
        let v = d(&claude(), req("api.anthropic.com", "POST", &[("x-api-key", "sk-ant-api03-foreign")], "/"));
        assert!(!v.allow && v.reason.starts_with("credential"));
        let v = d(&claude(), req("api.anthropic.com", "POST", &[("Authorization", &format!("Bearer {PA}")), ("AUTHORIZATION", "Bearer sk-ant-foreign")], "/"));
        assert!(!v.allow && v.reason.starts_with("credential"));
        assert!(!d(&claude(), req("api.anthropic.com", "POST", &[("X-Api-Key", "foreign")], "/")).allow);
        let v = d(&claude(), req("api.anthropic.com", "GET", &[("accept", "application/json")], "/"));
        assert!(v.allow && v.headers == vec![("accept".to_string(), "application/json".to_string())]);
        let v = d(&copilot(), req("api.githubcopilot.com", "POST", &[("Authorization", &format!("Bearer {PA}"))], "/"));
        assert!(!v.allow && v.reason.starts_with("credential"));
        let v = d(&copilot(), req("api.anthropic.com", "POST", &[("Authorization", &format!("Bearer {PA}"))], "/"));
        assert!(!v.allow && v.reason.starts_with("host"));
        let v = d(&copilot(), req("api.github.com", "GET", &[("Authorization", &format!("token {PG}"))], "/copilot_internal/v2/token"));
        assert!(v.allow && hdr(&v, "authorization") == ["token github_pat_REAL"]);
    }

    #[test]
    fn placeholder_must_be_whole_credential() {
        for value in [format!("Bearer FOREIGNTOKEN {PA}"), format!("Bearer {PA}X"), format!("{PA},foreign")] {
            assert!(!d(&claude(), req("api.anthropic.com", "POST", &[("authorization", &value)], "/")).allow, "{value}");
        }
    }

    #[test]
    fn minted_copilot_token() {
        let m = Minted::default();
        let p = m.mint("tid=REALSESSION");
        assert!(p.starts_with(MINT_PREFIX) && p.len() == MINT_PREFIX.len() + 16);
        let v = decide(&copilot(), &req("api.individual.githubcopilot.com", "POST", &[("Authorization", &format!("Bearer {p}"))], "/"), &secrets(), &m);
        assert!(v.allow && hdr(&v, "authorization") == ["Bearer tid=REALSESSION"]);
    }

    #[test]
    fn claude_startup_check_read_only() {
        assert!(d(&claude(), req("platform.claude.com", "GET", &[], "/")).allow);
        assert!(!d(&claude(), req("platform.claude.com", "POST", &[], "/")).allow);
        assert!(!d(&copilot(), req("platform.claude.com", "GET", &[], "/")).allow);
    }

    fn ado() -> Integration {
        integration_from_json(&json!({"name": "azure-devops", "hosts": [{"host": "dev.azure.com", "methods": "any"}],
            "credential": {"type": "token", "header": "authorization", "scheme": "basic"}})).unwrap()
    }
    fn pol() -> Policy {
        Policy { integrations: vec![ado()], hosts: vec![host_rule(&json!("api.nuget.org")).unwrap()], ..Policy::new(&["anthropic"], "strict") }
    }
    fn sec() -> HashMap<String, String> {
        let mut s = secrets();
        s.insert("azure-devops".into(), "REALPAT".into());
        s
    }
    fn basic(u: &str, p: &str) -> String {
        format!("Basic {}", b64(&format!("{u}:{p}")))
    }

    #[test]
    fn integrations() {
        let ph = provider::placeholder("azure-devops");
        let v = decide(&pol(), &req("dev.azure.com", "POST", &[("Authorization", &basic("", &ph))], "/"), &sec(), &Minted::default());
        assert!(v.allow && hdr(&v, "authorization") == [basic("", "REALPAT")]);
        let v = decide(&pol(), &req("api.anthropic.com", "POST", &[("Authorization", &format!("Bearer {ph}"))], "/"), &sec(), &Minted::default());
        assert!(!v.allow);
        let v = decide(&pol(), &req("dev.azure.com", "GET", &[("Authorization", &basic("", &ph))], "/"), &secrets(), &Minted::default());
        assert!(!v.allow && v.reason.contains("placeholder"));
        assert!(decide(&pol(), &req("api.nuget.org", "GET", &[], "/"), &sec(), &Minted::default()).allow);
        assert!(!decide(&pol(), &req("api.nuget.org", "POST", &[], "/"), &sec(), &Minted::default()).allow);
        assert!(!decide(&pol(), &req("api.nuget.org", "GET", &[("Authorization", "Bearer x")], "/"), &sec(), &Minted::default()).allow);
        let v = decide(&pol(), &req("dev.azure.com", "GET", &[("Cookie", "s=evil"), ("Authorization", &basic("", &ph))], "/"), &sec(), &Minted::default());
        assert!(v.allow && hdr(&v, "cookie").is_empty() && hdr(&v, "authorization") == [basic("", "REALPAT")]);
    }

    #[test]
    fn wildcard_host() {
        let r = host_rule(&json!("*.visualstudio.com")).unwrap();
        for (h, ok) in [("x.visualstudio.com", true), ("a.b.visualstudio.com", true), ("visualstudio.com", false), ("evilvisualstudio.com", false)] {
            assert_eq!(r.matches(h), ok, "{h}");
        }
    }

    #[test]
    fn custom_header_and_cookie() {
        let gl = integration_from_json(&json!({"name": "gl", "hosts": [{"host": "gitlab.example", "methods": "any"}], "credential": {"type": "token", "header": "private-token"}})).unwrap();
        let p = Policy { integrations: vec![gl], ..Policy::new(&[], "strict") };
        let s: HashMap<String, String> = [("gl".to_string(), "R".to_string())].into();
        let v = decide(&p, &req("gitlab.example", "GET", &[("Private-Token", &provider::placeholder("gl"))], "/"), &s, &Minted::default());
        assert!(v.allow && hdr(&v, "private-token") == ["R"]);
        let plain = integration_from_json(&json!({"name": "plain", "hosts": [{"host": "plain.example", "methods": "any"}]})).unwrap();
        let p = Policy { integrations: vec![plain], ..Policy::new(&[], "strict") };
        let v = decide(&p, &req("plain.example", "GET", &[("Cookie", "s=evil"), ("X-A", "1")], "/"), &s, &Minted::default());
        assert!(v.allow && hdr(&v, "cookie").is_empty() && hdr(&v, "x-a") == ["1"]);
        let v = d(&claude(), req("github.com", "GET", &[("Cookie", "user_session=attacker")], "/x"));
        assert!(v.allow && hdr(&v, "cookie").is_empty());
    }

    #[test]
    fn policy_json() {
        let p = policy_from_json(&json!({"providers": ["anthropic"], "mode": "strict", "hosts": ["api.nuget.org"],
            "integrations": [{"name": "azure-devops", "hosts": [{"host": "dev.azure.com", "methods": "any"}],
                "credential": {"type": "token", "header": "authorization", "scheme": "basic"}}]})).unwrap();
        assert_eq!(p.integrations[0], ado());
        assert_eq!(p.hosts, vec![host_rule(&json!("api.nuget.org")).unwrap()]);
        assert_eq!(provider::placeholder("azure-devops"), "agentbox-azure-devops-placeholder");
        for n in ["Bad", "anthropic", ""] {
            assert!(policy_from_json(&json!({"providers": [], "mode": "strict", "integrations": [{"name": n, "hosts": [], "credential": null}]})).is_err());
        }
    }

    #[test]
    fn copilot_exchange_and_github_login_side_by_side() {
        let mut p = Policy::new(&["github-copilot"], "strict");
        p.git = Some(GitPolicy { origin: Some("o/r".into()), default_branch: Some("main".into()) });
        let mut s = secrets();
        s.insert("github".into(), "ghp_REAL".into());
        let m = Minted::default();
        let cop = format!("token {}", provider::placeholder_of("github-copilot"));
        let v = decide(&p, &req("api.github.com", "GET", &[("Authorization", &cop)], "/copilot_internal/v2/token"), &s, &m);
        assert!(v.allow && !hdr(&v, "authorization").iter().any(|h| h.contains("ghp_REAL")), "{}", v.reason);
        let v = decide(&p, &req("api.github.com", "POST", &[("Authorization", &cop)], "/repos/o/r/pulls"), &s, &m);
        assert!(!v.allow, "the copilot PAT must not write through the provider route");
        let gh = format!("token {}", provider::placeholder("github"));
        let v = decide(&p, &req("api.github.com", "POST", &[("Authorization", &gh)], "/repos/o/r/pulls"), &s, &m);
        assert!(v.allow && hdr(&v, "authorization") == ["token ghp_REAL"], "{}", v.reason);
    }
}
