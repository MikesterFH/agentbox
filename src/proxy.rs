//! `agentbox proxy`: the MITM proxy behind contract v1 (see contract.rs). Every request passes
//! `rules::decide`; nothing is tunnelled raw (third_party/hudsucker.patch).
use std::collections::HashMap;
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use anyhow::{anyhow, bail, Context, Result};
use http_body_util::BodyExt;
use hudsucker::certificate_authority::RcgenAuthority;
use hudsucker::hyper::{header, Method, Request, Response, StatusCode};
use hudsucker::{Body, HttpContext, HttpHandler, RequestOrResponse};
use serde_json::Value;

use crate::rules::{self, Minted, Policy, Secrets};
use crate::{contract, oauth, secrets};

/// Static secrets, plus OAuth access tokens fetched (and refreshed) only when a placeholder is swapped.
pub struct ProxySecrets {
    pub fixed: HashMap<String, String>,
    pub oauth: HashMap<String, Value>,
    pub log: Log,
    pub gh: Option<GithubClient>,
    warned: Mutex<HashMap<String, String>>,
}

/// The GitHub API with the PAT, from the proxy (host side), trusting the upstream bundle.
pub struct GithubClient {
    pub agent: ureq::Agent,
    pub token: String,
    /// `https://api.github.com`; a test points it at a stub
    pub base: String,
}

impl GithubClient {
    fn get(&self, path: &str) -> Result<Value, String> {
        let mut r = self
            .agent
            .get(&format!("{}{path}", self.base))
            .header("Authorization", &format!("Bearer {}", self.token))
            .header("Accept", "application/vnd.github+json")
            .header("User-Agent", "agentbox")
            .call()
            .map_err(|e| format!("GitHub API: {}", short(&e)))?;
        r.body_mut().read_json().map_err(|_| "GitHub API: not JSON".to_string())
    }

    pub fn default_branch(&self, repo: &str) -> Result<String, String> {
        self.get(&format!("/repos/{repo}"))?["default_branch"].as_str().map(String::from).ok_or("no default_branch".into())
    }
}

fn short(e: &ureq::Error) -> String {
    match e {
        ureq::Error::StatusCode(c) => format!("HTTP {c}"),
        _ => "unreachable".into(),
    }
}

impl crate::gitrules::GithubApi for GithubClient {
    fn compare(&self, repo: &str, base: &str, head: &str) -> Result<String, String> {
        self.get(&format!("/repos/{repo}/compare/{base}...{head}"))?["status"].as_str().map(String::from).ok_or("no status".into())
    }
    fn node_repo(&self, id: &str) -> Result<String, String> {
        let q = "query($id: ID!) { node(id: $id) { ... on Repository { nameWithOwner } ... on PullRequest { repository { nameWithOwner } } ... on Issue { repository { nameWithOwner } } } }";
        let mut r = self
            .agent
            .post(&format!("{}/graphql", self.base))
            .header("Authorization", &format!("Bearer {}", self.token))
            .header("User-Agent", "agentbox")
            .send_json(serde_json::json!({"query": q, "variables": {"id": id}}))
            .map_err(|e| format!("GitHub API: {}", short(&e)))?;
        let v: Value = r.body_mut().read_json().map_err(|_| "GitHub API: not JSON".to_string())?;
        let n = &v["data"]["node"];
        n["nameWithOwner"].as_str().or(n["repository"]["nameWithOwner"].as_str()).map(|s| s.to_ascii_lowercase()).ok_or("node not found".into())
    }
}

impl ProxySecrets {
    pub fn new(fixed: HashMap<String, String>, oauth_integrations: Vec<Value>, log: Log, gh: Option<GithubClient>) -> Self {
        let oauth = oauth_integrations.into_iter().map(|i| (i["name"].as_str().unwrap_or("").to_string(), i)).collect();
        ProxySecrets { fixed, oauth, log, gh, warned: Mutex::new(HashMap::new()) }
    }
}

impl Secrets for ProxySecrets {
    fn github(&self) -> Option<&dyn crate::gitrules::GithubApi> {
        self.gh.as_ref().map(|g| g as &dyn crate::gitrules::GithubApi)
    }
    fn get(&self, name: &str) -> Option<String> {
        if let Some(i) = self.oauth.get(name) {
            // fail closed: the request is blocked; OAuthError messages never hold a token
            return match oauth::access_token(i, secrets::now()) {
                Ok(t) => Some(t),
                Err(e) => {
                    let mut w = self.warned.lock().unwrap();
                    if w.get(name) != Some(&e.msg) {
                        w.insert(name.into(), e.msg.clone());
                        self.log.line(&format!("WARN {}", e.msg));
                    }
                    None
                }
            };
        }
        self.fixed.get(name).cloned()
    }
}

#[derive(Clone)]
pub struct Log(Arc<Mutex<Option<std::fs::File>>>);

impl Log {
    pub fn open(p: &std::path::Path) -> Result<Log> {
        let f = std::fs::OpenOptions::new().append(true).create(true).open(p).with_context(|| p.display().to_string())?;
        Ok(Log(Arc::new(Mutex::new(Some(f)))))
    }
    pub fn none() -> Log {
        Log(Arc::new(Mutex::new(None)))
    }
    pub fn line(&self, l: &str) {
        if let Some(f) = self.0.lock().unwrap().as_mut() {
            let _ = writeln!(f, "{l}");
        }
    }
}

pub struct State {
    pub policy: Policy,
    pub secrets: ProxySecrets,
    pub minted: Minted,
}

#[derive(Clone)]
pub struct Handler {
    st: Arc<State>,
    /// set per request: the response is Copilot's token exchange
    token_exchange: bool,
}

impl Handler {
    pub fn new(st: Arc<State>) -> Self {
        Handler { st, token_exchange: false }
    }
}

fn blocked(status: StatusCode, reason: &str) -> Response<Body> {
    Response::builder()
        .status(status)
        .header("x-agentbox", "blocked")
        .header(header::CONTENT_TYPE, "text/plain")
        .body(Body::from(format!("agentbox: {reason}\n")))
        .unwrap()
}

fn host_only(authority: &str) -> String {
    crate::session::host_of(&format!("x://{authority}")).unwrap_or_default()
}

impl Handler {
    fn block(&self, method: &str, host: &str, path: &str, reason: &str) -> RequestOrResponse {
        self.st.secrets.log.line(&format!("BLOCK {method} {host}{} ({reason})", path.split('?').next().unwrap_or("")));
        blocked(StatusCode::FORBIDDEN, reason).into()
    }

    async fn request(&mut self, req: Request<Body>) -> RequestOrResponse {
        self.token_exchange = false;
        let method = req.method().as_str().to_string();
        if req.method() == Method::CONNECT {
            // Decide before any upstream connection or DNS lookup is made for the tunnel.
            let host = req.uri().authority().map(|a| host_only(a.as_str())).unwrap_or_default();
            if !rules::host_allowed(&self.st.policy, &host) {
                return self.block("CONNECT", &host, "", &format!("host {host} not allowed"));
            }
            return req.into();
        }
        let host = req.uri().host().unwrap_or("").to_ascii_lowercase();
        let path = req.uri().path_and_query().map(|p| p.as_str().to_string()).unwrap_or_else(|| "/".into());
        // Decide on the host we connect to; a Host header that disagrees is a spoof.
        if let Some(h) = req.headers().get(header::HOST) {
            let hh = host_only(h.to_str().unwrap_or("\u{0}"));
            if hh != host {
                return self.block(&method, &host, &path, &format!("host header {hh} does not match {host}"));
            }
        }
        let mut headers = Vec::new();
        for (k, v) in req.headers() {
            match v.to_str() {
                Ok(s) => headers.push((k.as_str().to_string(), s.to_string())),
                Err(_) => return self.block(&method, &host, &path, &format!("header {k} is not text")),
            }
        }
        let (parts, body) = req.into_parts();
        let mut kept = None;
        let body = match crate::gitrules::needs_body(&self.st.policy, &host, &method, &path) {
            None => body,
            Some(max) => match http_body_util::Limited::new(body, max).collect().await {
                Ok(c) => {
                    let b = c.to_bytes();
                    kept = Some(b.to_vec());
                    Body::from(b)
                }
                Err(_) => return self.block(&method, &host, &path, &format!("request body over {} MiB or unreadable", max >> 20)),
            },
        };
        let req = Request::from_parts(parts, body);
        let r = rules::Request { host: host.clone(), method: method.clone(), path: path.clone(), headers, body: kept };
        let st = self.st.clone();
        // A blocking task: an OAuth refresh (HTTP, a lock other proxies share) must not stall other flows.
        let v = match tokio::task::spawn_blocking(move || rules::decide(&st.policy, &r, &st.secrets, &st.minted)).await {
            Ok(v) => v,
            Err(_) => return self.block(&method, &host, &path, "internal error"),
        };
        if !v.allow {
            return self.block(&method, &host, &path, &v.reason);
        }
        let note = if v.reason == "allowed" { String::new() } else { format!(" ({})", v.reason) };
        let (mut parts, body) = req.into_parts();
        parts.headers.clear();
        for (k, val) in &v.headers {
            match (header::HeaderName::from_bytes(k.as_bytes()), header::HeaderValue::from_str(val)) {
                (Ok(k), Ok(val)) => {
                    parts.headers.append(k, val);
                }
                _ => return self.block(&method, &host, &path, "invalid header"),
            }
        }
        self.token_exchange = host == "api.github.com" && path.contains("copilot_internal");
        self.st.secrets.log.line(&format!("ALLOW {method} {host}{}{note}", path.split('?').next().unwrap_or("")));
        Request::from_parts(parts, body).into()
    }

    /// Copilot's token exchange: the session token stays here, the sandbox gets a placeholder.
    async fn response(&mut self, res: Response<Body>) -> Response<Body> {
        if !self.token_exchange || res.status() != StatusCode::OK {
            return res;
        }
        let unreadable = || blocked(StatusCode::BAD_GATEWAY, "unreadable token exchange");
        // fail closed: never pass an unparsed token response into the sandbox
        let Ok(res) = hudsucker::decode_response(res) else { return unreadable() };
        let (mut parts, body) = res.into_parts();
        let Ok(bytes) = body.collect().await.map(|c| c.to_bytes()) else { return unreadable() };
        let Ok(mut v) = serde_json::from_slice::<Value>(&bytes) else { return unreadable() };
        if let Some(t) = v.get("token").and_then(Value::as_str) {
            v["token"] = Value::String(self.st.minted.mint(t));
        } else if v.get("token").is_some() {
            return unreadable();
        }
        let out = v.to_string();
        parts.headers.remove(header::CONTENT_ENCODING);
        parts.headers.remove(header::TRANSFER_ENCODING);
        parts.headers.insert(header::CONTENT_LENGTH, out.len().into());
        Response::from_parts(parts, Body::from(out))
    }
}

impl HttpHandler for Handler {
    async fn handle_request(&mut self, _ctx: &HttpContext, req: Request<Body>) -> RequestOrResponse {
        self.request(req).await
    }
    async fn handle_response(&mut self, _ctx: &HttpContext, res: Response<Body>) -> Response<Body> {
        self.response(res).await
    }
    async fn handle_error(&mut self, _ctx: &HttpContext, _err: hudsucker::hyper_util::client::legacy::Error) -> Response<Body> {
        blocked(StatusCode::BAD_GATEWAY, "upstream unreachable")
    }
}

/// rustls client config trusting the PEM bundle (the upstream CA from the contract).
pub fn client_config(bundle_pem: &[u8]) -> Result<rustls::ClientConfig> {
    use rustls::pki_types::{pem::PemObject, CertificateDer};
    let mut roots = rustls::RootCertStore::empty();
    for c in CertificateDer::pem_slice_iter(bundle_pem).flatten() {
        let _ = roots.add(c);
    }
    if roots.is_empty() {
        bail!("no CA certificate in the upstream bundle");
    }
    Ok(rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth())
}

fn var(n: &str) -> Result<String> {
    std::env::var(n).map_err(|_| anyhow!("{n} is not set (the proxy is started by agentbox)"))
}

fn ureq_roots(pem: &[u8]) -> ureq::tls::RootCerts {
    let certs: Vec<_> = ureq::tls::parse_pem(pem)
        .filter_map(|i| match i {
            Ok(ureq::tls::PemItem::Certificate(c)) => Some(c.to_owned()),
            _ => None,
        })
        .collect();
    ureq::tls::RootCerts::new_with_certs(&certs)
}

pub fn main() -> Result<i32> {
    let ver = var("AGENTBOX_CONTRACT")?;
    if ver != contract::CONTRACT_VERSION {
        bail!("proxy contract {ver} is not supported (this proxy speaks {})", contract::CONTRACT_VERSION);
    }
    let raw: Value = serde_json::from_str(&var("AGENTBOX_POLICY")?).context("AGENTBOX_POLICY")?;
    let policy = rules::policy_from_json(&raw)?;
    let log = Log::open(&PathBuf::from(var("AGENTBOX_LOG")?))?;
    let ints = raw["integrations"].as_array().cloned().unwrap_or_default();
    let mut fixed = secrets::load_all();
    fixed.extend(secrets::integration_secrets(&ints).0);
    let oauth_ints: Vec<Value> = ints.into_iter().filter(|i| i["credential"]["type"] == "oauth").collect();
    let ca_pem = std::fs::read_to_string(PathBuf::from(var("AGENTBOX_CA_DIR")?).join("mitmproxy-ca.pem")).context("the proxy CA")?;
    let issuer = crate::ca::load(&ca_pem)?;
    // the session passes a full bundle (public CAs plus a company CA) only when it has an extra CA
    let upstream = match std::env::var_os("AGENTBOX_UPSTREAM_CA").filter(|v| !v.is_empty()) {
        Some(f) => std::fs::read(&f).context("AGENTBOX_UPSTREAM_CA")?,
        None => crate::session::public_cas()?.into_bytes(),
    };
    let tls = client_config(&upstream)?;
    let mut policy = policy;
    let gh = match (&policy.git, fixed.get("github")) {
        (Some(_), Some(tok)) => Some(GithubClient {
            agent: ureq::Agent::config_builder()
                .tls_config(ureq::tls::TlsConfig::builder().root_certs(ureq_roots(&upstream)).build())
                .timeout_global(Some(std::time::Duration::from_secs(15)))
                .max_redirects(0)
                .build()
                .new_agent(),
            token: tok.clone(),
            base: std::env::var("AGENTBOX_GITHUB_API").unwrap_or_else(|_| "https://api.github.com".into()),
        }),
        _ => None,
    };
    // The default branch is fixed for the session; unknown, every branch is protected.
    if let (Some(g), Some(c)) = (policy.git.as_mut(), &gh) {
        if let (Some(o), None) = (g.origin.clone(), &g.default_branch) {
            match c.default_branch(&o) {
                Ok(b) => g.default_branch = Some(b),
                Err(e) => log.line(&format!("WARN default branch of {o} unknown ({e}): every branch protected")),
            }
        }
    }
    let st = Arc::new(State { policy, secrets: ProxySecrets::new(fixed, oauth_ints, log, gh), minted: Minted::default() });
    let listen: std::net::SocketAddr = var("AGENTBOX_LISTEN")?.parse().context("AGENTBOX_LISTEN")?;
    let ready = std::env::var_os("AGENTBOX_READY").map(PathBuf::from);
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    rt.block_on(serve(st, issuer, tls, listen, ready))?;
    Ok(0)
}

pub async fn serve(
    st: Arc<State>,
    issuer: rcgen::Issuer<'static, rcgen::KeyPair>,
    tls: rustls::ClientConfig,
    listen: std::net::SocketAddr,
    ready: Option<PathBuf>,
) -> Result<()> {
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let ca = RcgenAuthority::new(issuer, 1000, provider);
    let https = hyper_rustls::HttpsConnectorBuilder::new().with_tls_config(tls.clone()).https_or_http().enable_http1().build();
    let listener = tokio::net::TcpListener::bind(listen).await?;
    let proxy = hudsucker::Proxy::builder()
        .with_listener(listener)
        .with_ca(ca)
        .with_http_connector(https)
        .with_http_handler(Handler::new(st))
        .with_websocket_connector(hudsucker::tokio_tungstenite::Connector::Rustls(Arc::new(tls)))
        .with_graceful_shutdown(async {
            let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).unwrap();
            let mut int = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt()).unwrap();
            tokio::select! { _ = term.recv() => {}, _ = int.recv() => {} }
        })
        .build()?;
    // Tells the session that this process (not another one on the port) is serving.
    if let Some(r) = ready {
        std::fs::write(r, std::process::id().to_string())?;
    }
    proxy.start().await?;
    Ok(())
}
