//! OAuth login and refresh against a stubbed resource + authorization server on 127.0.0.1.
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

use agentbox::{oauth, secrets};
use serde_json::{json, Value};

/// AGENTBOX_CONFIG_DIR is process-wide: one test at a time.
static ENV: Mutex<()> = Mutex::new(());

#[derive(Default)]
struct Cfg {
    posts: Vec<(String, Value)>,
    refresh_fail: Option<(u16, &'static str)>,
    prm_resource: Option<String>,
    issuer: Option<String>,
    www_scope: Option<&'static str>,
}

struct Stub {
    base: String,
    cfg: Arc<Mutex<Cfg>>,
}

fn respond(c: &mut TcpStream, code: u16, headers: &[(&str, String)], body: Value) {
    let b = body.to_string();
    let mut h = format!("HTTP/1.1 {code} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n", b.len());
    for (k, v) in headers {
        h += &format!("{k}: {v}\r\n");
    }
    let _ = c.write_all(format!("{h}\r\n{b}").as_bytes());
}

fn form(s: &str) -> Value {
    let m: serde_json::Map<String, Value> =
        s.split('&').filter_map(|kv| kv.split_once('=')).map(|(k, v)| (k.to_string(), json!(v.replace("%2F", "/").replace("%3A", ":")))).collect();
    Value::Object(m)
}

fn stub() -> Stub {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://127.0.0.1:{}", l.local_addr().unwrap().port());
    let cfg = Arc::new(Mutex::new(Cfg::default()));
    let (b, c2) = (base.clone(), cfg.clone());
    std::thread::spawn(move || {
        for conn in l.incoming().flatten() {
            let (b, cfg) = (b.clone(), c2.clone());
            std::thread::spawn(move || {
                let mut c = conn;
                let mut r = BufReader::new(c.try_clone().unwrap());
                let mut line = String::new();
                r.read_line(&mut line).unwrap();
                let (method, path) = { let mut w = line.split_whitespace(); (w.next().unwrap().to_string(), w.next().unwrap().to_string()) };
                let mut len = 0;
                loop {
                    let mut h = String::new();
                    r.read_line(&mut h).unwrap();
                    if h == "\r\n" { break; }
                    if let Some(v) = h.to_ascii_lowercase().strip_prefix("content-length:") { len = v.trim().parse().unwrap(); }
                }
                let mut body = vec![0; len];
                r.read_exact(&mut body).unwrap();
                let body = String::from_utf8(body).unwrap();
                let mut s = cfg.lock().unwrap();
                match (method.as_str(), path.as_str()) {
                    ("GET", "/mcp") => {
                        let www = format!("Bearer resource_metadata=\"{b}/prm\"{}", s.www_scope.map(|x| format!(" scope=\"{x}\"")).unwrap_or_default());
                        respond(&mut c, 401, &[("WWW-Authenticate", www)], json!({}))
                    }
                    ("GET", "/prm") => respond(&mut c, 200, &[], json!({"authorization_servers": [b], "resource": s.prm_resource.clone().unwrap_or(format!("{b}/mcp")), "scopes_supported": ["read"]})),
                    ("GET", "/.well-known/oauth-authorization-server") => respond(&mut c, 200, &[], json!({
                        "issuer": s.issuer.clone().unwrap_or(b.clone()), "authorization_endpoint": format!("{b}/authorize"),
                        "token_endpoint": format!("{b}/token"), "registration_endpoint": format!("{b}/register")})),
                    ("POST", "/register") => {
                        s.posts.push(("register".into(), serde_json::from_str(&body).unwrap()));
                        respond(&mut c, 201, &[], json!({"client_id": "cid"}))
                    }
                    ("POST", "/token") => {
                        let d = form(&body);
                        s.posts.push(("token".into(), d.clone()));
                        if d["grant_type"] == "refresh_token" {
                            match s.refresh_fail {
                                Some((code, e)) => respond(&mut c, code, &[], json!({"error": e})),
                                None => respond(&mut c, 200, &[], json!({"access_token": "A2", "refresh_token": "R2", "expires_in": 3600})),
                            }
                        } else {
                            respond(&mut c, 200, &[], json!({"access_token": "A1", "refresh_token": "R1", "expires_in": 3600}))
                        }
                    }
                    _ => respond(&mut c, 404, &[], json!({})),
                }
            });
        }
    });
    Stub { base, cfg }
}

fn param(url: &str, k: &str) -> String {
    let q = url.split_once('?').unwrap().1;
    let v = q.split('&').find_map(|kv| kv.strip_prefix(&format!("{k}="))).unwrap();
    v.replace("%3A", ":").replace("%2F", "/")
}

/// A browser that hits the callback with each query (STATE = the real state), in order.
fn browser(queries: &'static [&'static str]) -> impl Fn(&str) {
    move |url: &str| {
        assert_eq!(param(url, "code_challenge_method"), "S256");
        let (cb, state) = (param(url, "redirect_uri"), param(url, "state"));
        std::thread::spawn(move || {
            let hostport = cb.trim_start_matches("http://").split('/').next().unwrap().to_string();
            for q in queries {
                if let Ok(mut s) = TcpStream::connect(&hostport) {
                    let _ = write!(s, "GET /callback?{} HTTP/1.1\r\nHost: x\r\n\r\n", q.replace("STATE", &state));
                    let _ = s.read_to_end(&mut vec![]);
                }
            }
        });
    }
}

fn integ(s: &Stub, name: &str) -> Value {
    json!({"name": name, "hosts": ["127.0.0.1"], "resource": format!("{}/mcp", s.base),
           "credential": {"type": "oauth", "header": "authorization", "scheme": "bearer"}})
}

fn with_cfg<T>(f: impl FnOnce() -> T) -> T {
    let _l = ENV.lock().unwrap_or_else(|e| e.into_inner());
    let d = tempfile::tempdir().unwrap();
    std::env::set_var("AGENTBOX_CONFIG_DIR", d.path().join("cfg"));
    f()
}

#[test]
fn login_discovers_registers_and_exchanges_with_pkce() {
    with_cfg(|| {
        let s = stub();
        let rec = oauth::login("wix", &format!("{}/mcp", s.base), &browser(&["code=CODE&state=STATE"]), 1000.0).unwrap();
        assert_eq!(rec, json!({"token_endpoint": format!("{}/token", s.base), "client_id": "cid", "refresh_token": "R1", "access_token": "A1", "expires_at": 4600.0}));
        let posts = &s.cfg.lock().unwrap().posts;
        let reg = &posts.iter().find(|p| p.0 == "register").unwrap().1;
        let redirect = reg["redirect_uris"][0].as_str().unwrap();
        assert!(redirect.starts_with("http://127.0.0.1:") && redirect.ends_with("/callback"));
        let tok = &posts.last().unwrap().1;
        assert_eq!((tok["grant_type"].as_str(), tok["code"].as_str()), (Some("authorization_code"), Some("CODE")));
        assert!(!tok["code_verifier"].as_str().unwrap().is_empty());
    })
}

#[test]
fn wrong_state_is_ignored_and_a_matching_error_fails() {
    with_cfg(|| {
        let s = stub();
        let r = format!("{}/mcp", s.base);
        let rec = oauth::login("wix", &r, &browser(&["code=EVIL&state=wrong", "code=CODE&state=STATE"]), 0.0).unwrap();
        assert_eq!(rec["access_token"], "A1");
        assert_eq!(s.cfg.lock().unwrap().posts.last().unwrap().1["code"], "CODE");
        let e = oauth::login("wix", &r, &browser(&["error=access_denied&state=STATE"]), 0.0).unwrap_err();
        assert!(e.msg.contains("refused the login: access_denied"), "{}", e.msg);
    })
}

#[test]
fn discovery_checks_resource_issuer_scope_and_https() {
    with_cfg(|| {
        let s = stub();
        let r = format!("{}/mcp", s.base);
        assert_eq!(oauth::discover(&r).unwrap().1.as_deref(), Some("read")); // scopes_supported of the PRM
        s.cfg.lock().unwrap().www_scope = Some("mcp:tools");
        assert_eq!(oauth::discover(&r).unwrap().1.as_deref(), Some("mcp:tools")); // WWW-Authenticate wins
        s.cfg.lock().unwrap().prm_resource = Some("https://other.example/mcp".into());
        assert!(oauth::discover(&r).unwrap_err().msg.contains("different resource"));
        s.cfg.lock().unwrap().prm_resource = None;
        s.cfg.lock().unwrap().issuer = Some("https://evil.example".into());
        assert!(oauth::discover(&r).unwrap_err().msg.contains("issuer does not match"));
        assert!(oauth::discover("http://mcp.example.com/mcp").unwrap_err().msg.contains("must be https"));
    })
}

#[test]
fn access_token_refreshes_only_when_expiring_and_stores_the_rotation() {
    with_cfg(|| {
        let s = stub();
        let i = integ(&s, "rot");
        let rec = json!({"token_endpoint": format!("{}/token", s.base), "client_id": "cid", "refresh_token": "R1", "access_token": "A1", "expires_at": 4600.0});
        oauth::store_login(&i, &rec).unwrap();
        assert_eq!(oauth::access_token(&i, 1000.0).unwrap(), "A1");
        assert!(s.cfg.lock().unwrap().posts.is_empty(), "fresh: no refresh");
        assert_eq!(oauth::access_token(&i, 4570.0).unwrap(), "A2");
        let stored = secrets::read_oauth(&i).unwrap();
        assert_eq!((stored["access_token"].as_str(), stored["refresh_token"].as_str()), (Some("A2"), Some("R2")));
        // another binding (hosts changed): no login, no refresh with the old record
        let mut other = i.clone();
        other["hosts"] = json!(["evil.example"]);
        assert!(oauth::access_token(&other, 9999.0).unwrap_err().msg.contains("no valid login"));
    })
}

#[test]
fn dead_refresh_token_fails_permanently_transient_backs_off() {
    with_cfg(|| {
        let s = stub();
        let rec = |n: &str| json!({"token_endpoint": format!("{}/token", s.base), "client_id": "cid", "refresh_token": n, "access_token": "A1", "expires_at": 0.0});
        let dead = integ(&s, "dead");
        oauth::store_login(&dead, &rec("RD")).unwrap();
        s.cfg.lock().unwrap().refresh_fail = Some((400, "invalid_grant"));
        let e = oauth::access_token(&dead, 100.0).unwrap_err();
        assert!(e.permanent && e.msg.contains("run agentbox login dead"), "{}", e.msg);
        let n = s.cfg.lock().unwrap().posts.len();
        assert!(oauth::access_token(&dead, 10_000.0).is_err());
        assert_eq!(s.cfg.lock().unwrap().posts.len(), n, "a dead token is not tried again");

        let flaky = integ(&s, "flaky");
        oauth::store_login(&flaky, &rec("RF")).unwrap();
        s.cfg.lock().unwrap().refresh_fail = Some((503, "temporarily_unavailable"));
        assert!(!oauth::access_token(&flaky, 100.0).unwrap_err().permanent);
        let n = s.cfg.lock().unwrap().posts.len();
        assert!(oauth::access_token(&flaky, 100.0 + oauth::RETRY_AFTER - 1.0).is_err());
        assert_eq!(s.cfg.lock().unwrap().posts.len(), n, "backing off");
        s.cfg.lock().unwrap().refresh_fail = None;
        assert_eq!(oauth::access_token(&flaky, 100.0 + oauth::RETRY_AFTER).unwrap(), "A2");
    })
}
