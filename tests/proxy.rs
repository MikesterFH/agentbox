//! `agentbox proxy` end to end: a client through the proxy to local upstreams.
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::json;

const PH: &str = "sk-agentbox-litellm-placeholder";

/// A plain HTTP upstream: answers 200 with the request head it got; counts connections.
struct Upstream {
    port: u16,
    conns: Arc<AtomicUsize>,
}

fn upstream() -> Upstream {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(vec![]));
    let conns = Arc::new(AtomicUsize::new(0));
    let (s, c) = (seen.clone(), conns.clone());
    std::thread::spawn(move || {
        for conn in l.incoming().flatten() {
            c.fetch_add(1, Ordering::SeqCst);
            let s = s.clone();
            std::thread::spawn(move || serve_http(conn, &s));
        }
    });
    Upstream { port, conns }
}

fn serve_http<S: Read + Write>(conn: S, seen: &Mutex<Vec<String>>) {
    let mut r = BufReader::new(conn);
    loop {
        let mut head = String::new();
        loop {
            let mut l = String::new();
            if r.read_line(&mut l).unwrap_or(0) == 0 {
                return;
            }
            if l == "\r\n" {
                break;
            }
            head.push_str(&l);
        }
        seen.lock().unwrap().push(head.clone());
        let body = head.clone();
        let _ = write!(r.get_mut(), "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len());
    }
}

struct Proxy {
    child: Child,
    port: u16,
    dir: tempfile::TempDir,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Proxy {
    fn log(&self) -> String {
        std::fs::read_to_string(self.dir.path().join("proxy.log")).unwrap_or_default()
    }
    fn ca_cert(&self) -> PathBuf {
        self.dir.path().join("config/ca/mitmproxy-ca-cert.pem")
    }
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

fn proxy(policy: serde_json::Value, upstream_ca: Option<&str>) -> Proxy {
    proxy_with(policy, upstream_ca, true)
}

fn proxy_with(policy: serde_json::Value, upstream_ca: Option<&str>, set_upstream: bool) -> Proxy {
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("config");
    std::fs::create_dir_all(cfg.join("secrets")).unwrap();
    std::fs::write(cfg.join("secrets/litellm"), "sk-REAL-litellm\n").unwrap();
    // the CA, as a session makes it
    let (k, c) = agentbox::ca::generate().unwrap();
    std::fs::create_dir_all(cfg.join("ca")).unwrap();
    std::fs::write(cfg.join("ca/mitmproxy-ca.pem"), format!("{k}{c}")).unwrap();
    std::fs::write(cfg.join("ca/mitmproxy-ca-cert.pem"), &c).unwrap();
    let up = dir.path().join("upstream.pem");
    std::fs::write(&up, upstream_ca.unwrap_or(&c)).unwrap();
    let port = free_port();
    let ready = dir.path().join("ready");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_agentbox"));
    if set_upstream {
        cmd.env("AGENTBOX_UPSTREAM_CA", &up);
    }
    let child = cmd
        .arg("proxy")
        .env("AGENTBOX_CONTRACT", "1")
        .env("AGENTBOX_POLICY", policy.to_string())
        .env("AGENTBOX_LISTEN", format!("127.0.0.1:{port}"))
        .env("AGENTBOX_LOG", dir.path().join("proxy.log"))
        .env("AGENTBOX_READY", &ready)
        .env("AGENTBOX_CA_DIR", cfg.join("ca"))
        .env("AGENTBOX_CONFIG_DIR", &cfg)
        .env("HOME", dir.path())
        .spawn()
        .unwrap();
    let t = Instant::now();
    while !ready.exists() {
        assert!(t.elapsed() < Duration::from_secs(10), "proxy not ready");
        std::thread::sleep(Duration::from_millis(20));
    }
    Proxy { child, port, dir }
}

fn policy() -> serde_json::Value {
    json!({"providers": ["litellm"], "mode": "registries", "litellm_host": "localhost", "hosts": [], "integrations": []})
}

/// A request in absolute form (plain HTTP through the proxy); returns (status line, body).
fn http(p: &Proxy, raw: &str) -> (String, String) {
    let mut s = TcpStream::connect(("127.0.0.1", p.port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.write_all(raw.as_bytes()).unwrap();
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    let status = out.lines().next().unwrap_or("").to_string();
    let body = out.split_once("\r\n\r\n").map(|x| x.1.to_string()).unwrap_or_default();
    (status, body)
}

#[test]
fn placeholder_swapped_only_on_the_allowed_host() {
    let u = upstream();
    let p = proxy(policy(), None);
    let (st, body) = http(
        &p,
        &format!("GET http://localhost:{0}/v1/models?x=1 HTTP/1.1\r\nHost: localhost:{0}\r\nAuthorization: Bearer {PH}\r\nConnection: close\r\n\r\n", u.port),
    );
    assert!(st.contains("200"), "{st} {body}");
    assert!(body.contains("Bearer sk-REAL-litellm") && !body.contains(PH), "{body}");
    assert!(p.log().contains("ALLOW GET localhost/v1/models\n"), "{}", p.log()); // no query in the log
    assert!(!p.log().contains("sk-REAL"));
}

#[test]
fn other_host_blocked_and_never_contacted() {
    let u = upstream();
    let p = proxy(policy(), None);
    let (st, body) = http(&p, &format!("GET http://127.0.0.1:{0}/ HTTP/1.1\r\nHost: 127.0.0.1:{0}\r\nConnection: close\r\n\r\n", u.port));
    assert!(st.contains("403") && body.contains("not allowed"), "{st} {body}");
    assert_eq!(u.conns.load(Ordering::SeqCst), 0);
    assert!(p.log().contains("BLOCK GET 127.0.0.1/"));
}

#[test]
fn host_header_spoof_blocked() {
    let u = upstream();
    let p = proxy(policy(), None);
    let (st, body) = http(&p, &format!("GET http://localhost:{0}/ HTTP/1.1\r\nHost: evil.example\r\nConnection: close\r\n\r\n", u.port));
    assert!(st.contains("403") && body.contains("does not match"), "{st} {body}");
    assert_eq!(u.conns.load(Ordering::SeqCst), 0);
}

fn connect(p: &Proxy, authority: &str) -> (TcpStream, String) {
    let mut s = TcpStream::connect(("127.0.0.1", p.port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    write!(s, "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n").unwrap();
    let mut r = BufReader::new(s.try_clone().unwrap());
    let mut status = String::new();
    r.read_line(&mut status).unwrap();
    loop {
        let mut l = String::new();
        if r.read_line(&mut l).unwrap_or(0) == 0 || l == "\r\n" {
            break;
        }
    }
    (s, status)
}

#[test]
fn connect_to_other_host_refused() {
    let u = upstream();
    let p = proxy(policy(), None);
    let (_s, st) = connect(&p, &format!("127.0.0.1:{}", u.port));
    assert!(st.contains("403"), "{st}");
    assert_eq!(u.conns.load(Ordering::SeqCst), 0);
}

#[test]
fn raw_tcp_in_an_allowed_tunnel_never_reaches_upstream() {
    let u = upstream();
    let p = proxy(policy(), None);
    let (mut s, st) = connect(&p, &format!("localhost:{}", u.port));
    assert!(st.contains("200"), "{st}");
    let _ = s.write_all(b"SSH-2.0-exfil\r\nsecret data\r\n");
    let mut buf = [0u8; 64];
    let n = s.read(&mut buf).unwrap_or(0);
    assert_eq!(n, 0, "the tunnel must close");
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(u.conns.load(Ordering::SeqCst), 0, "raw bytes were tunnelled");
}

// --- TLS: the proxy terminates TLS with its CA, and checks the upstream against AGENTBOX_UPSTREAM_CA ---

fn tls_upstream() -> (u16, String, Arc<Mutex<Vec<String>>>) {
    let mut p = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    p.is_ca = rcgen::IsCa::NoCa;
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = p.self_signed(&key).unwrap();
    let pem = cert.pem();
    let cfg = tokio_rustls::rustls::ServerConfig::builder_with_provider(Arc::new(tokio_rustls::rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.der().clone()], tokio_rustls::rustls::pki_types::PrivateKeyDer::try_from(key.serialize_der()).unwrap())
        .unwrap();
    let cfg = Arc::new(cfg);
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(vec![]));
    let s2 = seen.clone();
    std::thread::spawn(move || {
        for conn in l.incoming().flatten() {
            let cfg = cfg.clone();
            let s = s2.clone();
            std::thread::spawn(move || {
                let c = tokio_rustls::rustls::ServerConnection::new(cfg).unwrap();
                serve_http(tokio_rustls::rustls::StreamOwned::new(c, conn), &s);
            });
        }
    });
    (port, pem, seen)
}

fn tls_client(p: &Proxy, port: u16) -> tokio_rustls::rustls::StreamOwned<tokio_rustls::rustls::ClientConnection, TcpStream> {
    use tokio_rustls::rustls::pki_types::{pem::PemObject, CertificateDer, ServerName};
    let (s, st) = connect(p, &format!("localhost:{port}"));
    assert!(st.contains("200"), "{st}");
    let mut roots = tokio_rustls::rustls::RootCertStore::empty();
    roots.add(CertificateDer::from_pem_file(p.ca_cert()).unwrap()).unwrap();
    let cfg = tokio_rustls::rustls::ClientConfig::builder_with_provider(Arc::new(tokio_rustls::rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let c = tokio_rustls::rustls::ClientConnection::new(Arc::new(cfg), ServerName::try_from("localhost").unwrap()).unwrap();
    tokio_rustls::rustls::StreamOwned::new(c, s)
}

fn read_all(t: &mut impl Read) -> String {
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match t.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => out.extend_from_slice(&buf[..n]),
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[test]
fn https_through_the_mitm_swaps_the_placeholder() {
    let (port, pem, seen) = tls_upstream();
    let p = proxy(policy(), Some(&pem));
    let mut t = tls_client(&p, port);
    write!(t, "GET /v1/models HTTP/1.1\r\nHost: localhost:{port}\r\nx-api-key: {PH}\r\nConnection: close\r\n\r\n").unwrap();
    let out = read_all(&mut t);
    assert!(out.starts_with("HTTP/1.1 200"), "{out}");
    let got = seen.lock().unwrap().join("");
    assert!(got.contains("sk-REAL-litellm") && !got.contains(PH), "{got}");
}

#[test]
fn upstream_not_trusted_by_the_bundle_fails_closed() {
    let (port, _pem, seen) = tls_upstream();
    let p = proxy(policy(), None); // bundle holds only the agentbox CA
    let mut t = tls_client(&p, port);
    write!(t, "GET / HTTP/1.1\r\nHost: localhost:{port}\r\nx-api-key: {PH}\r\nConnection: close\r\n\r\n").unwrap();
    let out = read_all(&mut t);
    assert!(out.starts_with("HTTP/1.1 502"), "{out}");
    assert!(seen.lock().unwrap().is_empty());
}

#[test]
fn wrong_contract_refused() {
    let o = Command::new(env!("CARGO_BIN_EXE_agentbox")).arg("proxy").env("AGENTBOX_CONTRACT", "9").output().unwrap();
    assert_eq!(o.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&o.stderr).contains("proxy contract 9 is not supported"));
}


#[test]
fn without_an_upstream_bundle_the_public_cas_are_used() {
    // no extra CA: the session sets no AGENTBOX_UPSTREAM_CA; the proxy must still start
    let (port, _pem, seen) = tls_upstream();
    let p = proxy_with(policy(), None, false);
    let mut t = tls_client(&p, port);
    write!(t, "GET / HTTP/1.1\r\nHost: localhost:{port}\r\nConnection: close\r\n\r\n").unwrap();
    assert!(read_all(&mut t).starts_with("HTTP/1.1 502")); // a self-signed stub is not public
    assert!(seen.lock().unwrap().is_empty());
}

/// One connection, handled by `f` after the request head was read (the head goes to the channel).
fn upstream_once(f: impl FnOnce(&mut TcpStream, &str) + Send + 'static) -> (u16, std::sync::mpsc::Receiver<String>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let (mut c, _) = l.accept().unwrap();
        let mut head = Vec::new();
        let mut b = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") && c.read(&mut b).unwrap_or(0) == 1 {
            head.push(b[0]);
        }
        let head = String::from_utf8_lossy(&head).into_owned();
        tx.send(head.clone()).unwrap();
        f(&mut c, &head);
    });
    (port, rx)
}

/// Read until `needle` shows up; panics after `within`.
fn read_until(s: &mut TcpStream, needle: &str, within: Duration) -> String {
    s.set_read_timeout(Some(within)).unwrap();
    let mut out = Vec::new();
    let mut buf = [0u8; 1024];
    while !String::from_utf8_lossy(&out).contains(needle) {
        match s.read(&mut buf) {
            Ok(n) if n > 0 => out.extend_from_slice(&buf[..n]),
            other => panic!("{needle:?} not within {within:?} ({other:?}); got {:?}", String::from_utf8_lossy(&out)),
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[test]
fn server_sent_events_stream_through_unbuffered() {
    let (port, head) = upstream_once(|c, _| {
        c.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n").unwrap();
        c.write_all(b"d\r\ndata: first\n\n\r\n").unwrap();
        c.flush().unwrap();
        std::thread::sleep(Duration::from_secs(3)); // the client must have the first event by now
        c.write_all(b"e\r\ndata: second\n\n\r\n0\r\n\r\n").unwrap();
    });
    let p = proxy(policy(), None);
    let mut s = TcpStream::connect(("127.0.0.1", p.port)).unwrap();
    write!(s, "POST http://localhost:{port}/v1/chat/completions HTTP/1.1\r\nHost: localhost:{port}\r\nAuthorization: Bearer {PH}\r\nContent-Length: 2\r\n\r\n{{}}").unwrap();
    let t = Instant::now();
    read_until(&mut s, "data: first", Duration::from_secs(2));
    assert!(t.elapsed() < Duration::from_secs(2));
    read_until(&mut s, "data: second", Duration::from_secs(5));
    assert!(head.recv().unwrap().contains("sk-REAL-litellm"));
}

#[test]
fn websocket_frames_pass_both_ways() {
    let (port, head) = upstream_once(|c, head| {
        use base64::Engine;
        use sha1::Digest;
        let key = head.lines().find_map(|l| l.strip_prefix("sec-websocket-key: ").or(l.strip_prefix("Sec-WebSocket-Key: "))).unwrap().trim();
        let accept = base64::engine::general_purpose::STANDARD.encode(sha1::Sha1::digest(format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11")));
        write!(c, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n").unwrap();
        let mut r = [0u8; 2 + 4 + 5];
        c.read_exact(&mut r).unwrap(); // masked "hello" from the proxy
        let payload: Vec<u8> = r[6..].iter().enumerate().map(|(i, b)| b ^ r[2 + i % 4]).collect();
        let mut f = vec![0x81, payload.len() as u8];
        f.extend(payload);
        c.write_all(&f).unwrap();
        std::thread::sleep(Duration::from_secs(2));
    });
    let p = proxy(policy(), None);
    let mut s = TcpStream::connect(("127.0.0.1", p.port)).unwrap();
    write!(s, "GET http://localhost:{port}/ws HTTP/1.1\r\nHost: localhost:{port}\r\nAuthorization: Bearer {PH}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n").unwrap();
    assert!(read_until(&mut s, "\r\n\r\n", Duration::from_secs(5)).starts_with("HTTP/1.1 101"));
    s.write_all(&[0x81, 0x85, 1, 2, 3, 4, b'h' ^ 1, b'e' ^ 2, b'l' ^ 3, b'l' ^ 4, b'o' ^ 1]).unwrap();
    read_until(&mut s, "hello", Duration::from_secs(5));
    assert!(head.recv().unwrap().contains("sk-REAL-litellm"), "placeholder swapped on the upgrade request");
}
