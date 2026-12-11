//! OAuth for MCP integrations (RFC 9728, 8414, 7591, PKCE): the host logs in and refreshes; the
//! sandbox sees a placeholder. Errors never carry a token or a response body.
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use base64::Engine;
use rustix::fs::FlockOperation;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::{fsx, paths, secrets};

pub const LOGIN_TIMEOUT: Duration = Duration::from_secs(300);
const CONN_TIMEOUT: Duration = Duration::from_secs(10); // an idle connection to the redirect listener
const HTTP_TIMEOUT: Duration = Duration::from_secs(10);
pub const RETRY_AFTER: f64 = 30.0; // seconds before a transient refresh failure is retried

#[derive(Debug, Clone)]
pub struct OAuthError {
    pub msg: String,
    pub permanent: bool,
}
impl std::fmt::Display for OAuthError {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(&self.msg)
    }
}
impl std::error::Error for OAuthError {}

fn err(m: impl Into<String>) -> OAuthError {
    OAuthError { msg: m.into(), permanent: false }
}

type R<T> = Result<T, OAuthError>;

/// name -> (retry not before, message, permanent, the refresh token that failed); a re-login brings a different one
static FAILED: Mutex<Option<HashMap<String, (f64, String, bool, String)>>> = Mutex::new(None);

fn host_of(url: &str) -> (String, String) {
    let (scheme, rest) = url.split_once("://").unwrap_or(("", url));
    (scheme.to_ascii_lowercase(), crate::session::host_of(&format!("x://{rest}")).unwrap_or_default())
}

pub fn check_url(url: &str, what: &str) -> R<String> {
    let (scheme, host) = host_of(url);
    if scheme == "https" || (scheme == "http" && (host == "127.0.0.1" || host == "localhost")) {
        return Ok(url.into());
    }
    Err(err(format!("{what} must be https: {scheme}://{host}")))
}

fn agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .max_redirects(0)
        .http_status_as_error(false)
        .timeout_global(Some(HTTP_TIMEOUT))
        .build()
        .new_agent()
}

/// (status, headers lowercased, body)
fn call(url: &str, what: &str, data: Option<(&Value, bool)>, accept_401: bool) -> R<(u16, HashMap<String, String>, Vec<u8>)> {
    check_url(url, what)?;
    let a = agent();
    let resp = match data {
        None => a.get(url).header("Accept", "application/json").call(),
        Some((d, true)) => a.post(url).header("Accept", "application/json").header("Content-Type", "application/json").send(d.to_string()),
        Some((d, false)) => {
            let form: Vec<(String, String)> = d
                .as_object()
                .unwrap()
                .iter()
                .filter(|(_, v)| !v.is_null())
                .map(|(k, v)| (k.clone(), v.as_str().map(String::from).unwrap_or_else(|| v.to_string())))
                .collect();
            a.post(url).header("Accept", "application/json").send_form(form.iter().map(|(k, v)| (k.as_str(), v.as_str())))
        }
    };
    let mut resp = resp.map_err(|_| err(format!("{what}: unreachable")))?;
    let status = resp.status().as_u16();
    let headers: HashMap<String, String> =
        resp.headers().iter().map(|(k, v)| (k.as_str().to_ascii_lowercase(), v.to_str().unwrap_or("").to_string())).collect();
    let body = resp.body_mut().with_config().limit(1 << 20).read_to_vec().unwrap_or_default();
    if status == 401 && accept_401 {
        return Ok((401, headers, vec![]));
    }
    if status >= 400 || (300..400).contains(&status) {
        let code: String = serde_json::from_slice::<Value>(&body[..body.len().min(4096)])
            .ok()
            .and_then(|v| v.get("error").and_then(Value::as_str).map(String::from))
            .unwrap_or_default()
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
            .take(40)
            .collect();
        let dead = (status == 400 && code == "invalid_grant") || (status == 401 && code == "invalid_client");
        return Err(OAuthError { msg: format!("{what}: HTTP {status} {code}").trim_end().into(), permanent: dead });
    }
    Ok((status, headers, body))
}

fn json_obj(url: &str, what: &str, data: Option<(&Value, bool)>) -> R<serde_json::Map<String, Value>> {
    let (_, _, b) = call(url, what, data, false)?;
    let v: Value = serde_json::from_slice(&b).map_err(|_| err(format!("{what}: not JSON")))?;
    v.as_object().cloned().ok_or_else(|| err(format!("{what}: not a JSON object")))
}

fn expires_at(t: &serde_json::Map<String, Value>, now: f64) -> R<f64> {
    let bad = || err("token endpoint returned an invalid expires_in");
    let e = match t.get("expires_in") {
        None => 3600.0,
        Some(Value::Number(n)) => n.as_f64().ok_or_else(bad)?,
        Some(Value::String(s)) => s.trim().parse::<f64>().map_err(|_| bad())?,
        Some(_) => return Err(bad()),
    };
    if !e.is_finite() {
        return Err(bad());
    }
    Ok(now + e)
}

fn endpoint(meta: &serde_json::Map<String, Value>, key: &str) -> R<String> {
    check_url(meta.get(key).and_then(Value::as_str).unwrap_or(""), key)
}

fn origin(url: &str) -> String {
    let (scheme, rest) = url.split_once("://").unwrap_or(("", url));
    let netloc = rest.split(['/', '?', '#']).next().unwrap_or("");
    format!("{scheme}://{netloc}")
}

fn path_of(url: &str) -> String {
    let rest = url.split_once("://").map(|x| x.1).unwrap_or(url);
    match rest.find('/') {
        Some(i) => rest[i..].split(['?', '#']).next().unwrap_or("").to_string(),
        None => String::new(),
    }
}

fn quoted_param(h: &str, name: &str) -> Option<String> {
    let i = h.find(&format!("{name}="))? + name.len() + 1;
    let rest = &h[i..];
    if let Some(r) = rest.strip_prefix('"') {
        Some(r.split('"').next()?.to_string())
    } else {
        Some(rest.split([',', ' ', '\t']).next()?.to_string())
    }
}

/// (authorization server metadata, scope to request) of the resource, validated per RFC 9728 and 8414.
pub fn discover(resource_url: &str) -> R<(serde_json::Map<String, Value>, Option<String>)> {
    check_url(resource_url, "resource")?;
    let (_, headers, _) = call(resource_url, "resource", None, true)?;
    let h = headers.get("www-authenticate").cloned().unwrap_or_default();
    let m = quoted_param(&h, "resource_metadata").filter(|s| !s.is_empty());
    let sc = if h.contains("scope=\"") { quoted_param(&h, "scope") } else { None };
    let o = origin(resource_url);
    let prm_url = m.clone().unwrap_or_else(|| format!("{o}/.well-known/oauth-protected-resource"));
    let prm = json_obj(&prm_url, "protected resource metadata", None)?;
    let mut ok = vec![resource_url.trim_end_matches('/').to_string()];
    if m.is_none() {
        ok.push(o.clone()); // RFC 9728 3.3: the origin for the well-known fallback
    }
    let res = prm.get("resource").map(|v| v.as_str().map(String::from).unwrap_or_else(|| v.to_string())).unwrap_or_default();
    if !ok.contains(&res.trim_end_matches('/').to_string()) {
        return Err(err("protected resource metadata names a different resource than the one asked for"));
    }
    let server = prm
        .get("authorization_servers")
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .and_then(Value::as_str)
        .ok_or_else(|| err("protected resource names no authorization server"))?
        .to_string();
    check_url(&server, "authorization server")?;
    let meta_url = format!("{}/.well-known/oauth-authorization-server{}", origin(&server), path_of(&server).trim_end_matches('/'));
    let meta = json_obj(&meta_url, "authorization server metadata", None)?;
    let issuer = meta.get("issuer").and_then(Value::as_str).unwrap_or("");
    if issuer.trim_end_matches('/') != server.trim_end_matches('/') {
        return Err(err("authorization server metadata issuer does not match the authorization server"));
    }
    let scopes = prm.get("scopes_supported").and_then(Value::as_array).filter(|a| !a.is_empty());
    let scope = match sc.filter(|s| !s.is_empty()) {
        Some(s) => Some(s),
        None => scopes.map(|a| a.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(" ")),
    };
    Ok((meta, scope))
}

fn rand_urlsafe(n: usize) -> String {
    let mut b = vec![0u8; n];
    getrandom::fill(&mut b).unwrap();
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

fn pct_decode(s: &str) -> String {
    let b = s.replace('+', " ").into_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(v) = u8::from_str_radix(std::str::from_utf8(&b[i + 1..i + 3]).unwrap_or("zz"), 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn pct_encode(s: &str) -> String {
    s.bytes()
        .map(|c| if c.is_ascii_alphanumeric() || b"-._~".contains(&c) { (c as char).to_string() } else { format!("%{c:02X}") })
        .collect()
}

fn query(pairs: &[(&str, &str)]) -> String {
    pairs.iter().map(|(k, v)| format!("{}={}", pct_encode(k), pct_encode(v))).collect::<Vec<_>>().join("&")
}

/// Wait for the redirect with our state; a request with another state or path is answered and ignored.
pub fn wait_callback(server: &TcpListener, state: &str, timeout: Duration) -> R<String> {
    server.set_nonblocking(true).map_err(|_| err("login listener failed"))?;
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        let (mut conn, _) = match server.accept() {
            Ok(c) => c,
            Err(_) => {
                std::thread::sleep(Duration::from_millis(50));
                continue;
            }
        };
        let _ = conn.set_nonblocking(false);
        let left = deadline.saturating_duration_since(Instant::now()).min(CONN_TIMEOUT).max(Duration::from_millis(50));
        let _ = conn.set_read_timeout(Some(left));
        let mut line = String::new();
        if BufReader::new(&conn).read_line(&mut line).is_err() {
            continue;
        }
        let target = line.split_whitespace().nth(1).unwrap_or("");
        let (path, q) = target.split_once('?').unwrap_or((target, ""));
        let mut params: HashMap<String, Vec<String>> = HashMap::new();
        for kv in q.split('&').filter(|s| !s.is_empty()) {
            let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
            params.entry(pct_decode(k)).or_default().push(pct_decode(v));
        }
        let ours = path == "/callback" && params.get("state").map(|s| s.as_slice()) == Some(&[state.to_string()][..]);
        let mut got = None;
        if ours && params.get("code").map(|c| c.len()) == Some(1) && !params.contains_key("error") {
            got = Some(Ok(params["code"][0].clone()));
        } else if ours && params.contains_key("error") {
            let e: String = params["error"][0].chars().filter(|c| c.is_ascii_alphanumeric() || "_.-".contains(*c)).take(64).collect();
            got = Some(Err(err(format!("the authorization server refused the login: {}", if e.is_empty() { "error".into() } else { e }))));
        }
        let ok = got.is_some();
        let body: &[u8] = if ok { b"agentbox: you can close this tab.\n" } else { b"agentbox: rejected.\n" };
        let _ = write!(conn, "HTTP/1.0 {}\r\nContent-Length: {}\r\n\r\n", if ok { "200 OK" } else { "400 Bad Request" }, body.len());
        let _ = conn.write_all(body);
        if let Some(r) = got {
            return r;
        }
    }
    Err(err("login timed out"))
}

pub fn login(name: &str, resource_url: &str, open_browser: &dyn Fn(&str), now: f64) -> R<Value> {
    let (meta, scope) = discover(resource_url)?;
    let auth_ep = endpoint(&meta, "authorization_endpoint")?;
    let token_ep = endpoint(&meta, "token_endpoint")?;
    let reg_ep = endpoint(&meta, "registration_endpoint")?;
    let server = TcpListener::bind("127.0.0.1:0").map_err(|_| err("login listener failed"))?;
    let redirect = format!("http://127.0.0.1:{}/callback", server.local_addr().unwrap().port());
    let reg = json!({"client_name": format!("agentbox {name}"), "redirect_uris": [redirect], "grant_types": ["authorization_code", "refresh_token"],
                     "response_types": ["code"], "token_endpoint_auth_method": "none"});
    let client_id = json_obj(&reg_ep, "client registration", Some((&reg, true)))?
        .get("client_id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .ok_or_else(|| err("client registration returned no client_id"))?;
    let verifier = rand_urlsafe(48);
    let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let state = rand_urlsafe(24);
    let mut q = vec![
        ("response_type", "code"),
        ("client_id", client_id.as_str()),
        ("redirect_uri", redirect.as_str()),
        ("state", state.as_str()),
        ("code_challenge", challenge.as_str()),
        ("code_challenge_method", "S256"),
        ("resource", resource_url),
    ];
    if let Some(s) = &scope {
        q.push(("scope", s.as_str()));
    }
    let url = format!("{auth_ep}{}{}", if auth_ep.contains('?') { "&" } else { "?" }, query(&q));
    println!("agentbox: open this URL to log in to {name}:\n  {url}");
    open_browser(&url);
    let code = wait_callback(&server, &state, LOGIN_TIMEOUT)?;
    drop(server);
    let t = json_obj(
        &token_ep,
        "token endpoint",
        Some((&json!({"grant_type": "authorization_code", "code": code, "redirect_uri": redirect, "client_id": client_id,
                       "code_verifier": verifier, "resource": resource_url}), false)),
    )?;
    let access = t.get("access_token").and_then(Value::as_str).filter(|s| !s.is_empty()).ok_or_else(|| err("token endpoint returned no access token"))?;
    // No refresh token is allowed: the login then simply expires with the access token.
    Ok(json!({"token_endpoint": token_ep, "client_id": client_id, "refresh_token": t.get("refresh_token").cloned().unwrap_or(Value::Null),
              "access_token": access, "expires_at": expires_at(&t, now)?}))
}

/// An exclusive lock shared by every agentbox process on this host, next to the record.
fn flock(name: &str) -> R<std::fs::File> {
    let d = secrets::secrets_dir();
    let f = (|| -> std::io::Result<std::fs::File> {
        fsx::private_dir(&paths::config_dir())?;
        fsx::private_dir(&d)?;
        let fd = rustix::fs::open(
            &d.join(format!("{name}.lock")),
            rustix::fs::OFlags::CREATE | rustix::fs::OFlags::RDWR | rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::from_raw_mode(0o600),
        )?;
        Ok(std::fs::File::from(fd))
    })()
    .map_err(|_| err(format!("no valid login for {name}")))?;
    fsx::flock(&f, FlockOperation::LockExclusive).map_err(|_| err(format!("no valid login for {name}")))?;
    Ok(f)
}

/// The integration's access token, refreshed (and the rotated record stored) when under 60 s remain.
pub fn access_token(i: &Value, now: f64) -> R<String> {
    let name = i["name"].as_str().unwrap_or("").to_string();
    let _lock = flock(&name)?;
    // binding checked before any refresh; re-read: another process may have rotated
    let rec = secrets::read_oauth(i).ok_or_else(|| err(format!("no valid login for {name}")))?;
    if rec["expires_at"].as_f64().unwrap_or(0.0) - now >= 60.0 {
        return Ok(rec["access_token"].as_str().unwrap_or("").into());
    }
    let expired = format!("login of {name} expired; run agentbox login {name}");
    let refresh = rec["refresh_token"].as_str().unwrap_or("").to_string();
    if refresh.is_empty() {
        return Err(OAuthError { msg: expired, permanent: true });
    }
    {
        let f = FAILED.lock().unwrap();
        if let Some((retry, msg, permanent, bad)) = f.as_ref().and_then(|m| m.get(&name)) {
            if *bad == refresh && (*permanent || now < *retry) {
                return Err(OAuthError { msg: msg.clone(), permanent: *permanent });
            }
        }
    }
    let te = rec["token_endpoint"].as_str().unwrap_or("").to_string();
    let mut form = json!({"grant_type": "refresh_token", "refresh_token": refresh, "client_id": rec["client_id"]});
    if let Some(r) = i.get("resource").and_then(Value::as_str).filter(|r| !r.is_empty()) {
        form["resource"] = json!(r);
    }
    let r = check_url(&te, "token endpoint").and_then(|te| json_obj(&te, "token refresh", Some((&form, false)))).and_then(|t| {
        let a = t.get("access_token").and_then(Value::as_str).filter(|s| !s.is_empty()).ok_or_else(|| err("token refresh returned no access token"))?;
        Ok((a.to_string(), t.get("refresh_token").and_then(Value::as_str).filter(|s| !s.is_empty()).map(String::from), expires_at(&t, now)?))
    });
    let (access, new_refresh, exp) = match r {
        Ok(x) => x,
        Err(e) => {
            let msg = if e.permanent { expired } else { e.msg };
            FAILED.lock().unwrap().get_or_insert_with(HashMap::new).insert(name.clone(), (now + RETRY_AFTER, msg.clone(), e.permanent, refresh));
            return Err(OAuthError { msg, permanent: e.permanent });
        }
    };
    if let Some(m) = FAILED.lock().unwrap().as_mut() {
        m.remove(&name);
    }
    let mut rec = rec.clone();
    rec["access_token"] = json!(access);
    rec["refresh_token"] = json!(new_refresh.unwrap_or(refresh));
    rec["expires_at"] = json!(exp);
    secrets::store_oauth(i, &rec).map_err(|_| err(format!("could not store the refreshed login of {name}")))?;
    Ok(access)
}

/// Store a new login under the refresh lock, so a concurrent refresh cannot overwrite it.
pub fn store_login(i: &Value, rec: &Value) -> anyhow::Result<()> {
    let _l = flock(i["name"].as_str().unwrap_or(""))?;
    secrets::store_oauth(i, rec)
}
