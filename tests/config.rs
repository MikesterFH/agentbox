//! Host config, session resolution, agentbox.nix evaluation, LiteLLM's model list.
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::process::Command;
use std::sync::Mutex;

use agentbox::config::{load_config, project_state, resolve, reserved_check, HostConfig, Litellm};
use agentbox::{litellm, nixeval};

/// HOME and AGENTBOX_CONFIG_DIR are process-wide.
static ENV: Mutex<()> = Mutex::new(());

fn home() -> (std::sync::MutexGuard<'static, ()>, tempfile::TempDir) {
    let l = ENV.lock().unwrap_or_else(|e| e.into_inner());
    let t = tempfile::tempdir().unwrap();
    std::env::set_var("HOME", t.path());
    std::env::set_var("AGENTBOX_CONFIG_DIR", t.path().join(".config/agentbox"));
    std::env::remove_var("XDG_STATE_HOME");
    (l, t)
}

fn has_nix() -> bool {
    Command::new("nix-instantiate").arg("--version").output().is_ok()
}

#[test]
fn defaults_without_config_and_values_from_it() {
    let (_l, t) = home();
    let c = load_config(&t.path().join("missing.json")).unwrap();
    assert_eq!((c.default_harness.as_str(), c.default_backend.as_str(), c.default_mode.as_str()), ("claude-code", "microvm", "registries"));
    assert!(c.litellm.is_none() && c.home_seed.is_none());
    let f = t.path().join("c.json");
    fs::write(&f, r#"{"harnesses":["pi"],"defaultHarness":"pi","defaultBackend":"bwrap","projects":{"x":{}},
        "litellm":{"url":"https://ll.corp/v1/","caFile":"/ca.pem"},"homeSeed":"/seed"}"#).unwrap();
    let c = load_config(&f).unwrap();
    assert_eq!(c.harnesses, ["pi"]);
    assert_eq!(c.litellm, Some(Litellm { url: "https://ll.corp".into(), ca_file: Some("/ca.pem".into()) })); // trailing /v1 dropped
    assert_eq!(c.home_seed.as_deref(), Some(std::path::Path::new("/seed")));
}

#[test]
fn resolve_names_allowed_values_and_keys_state_per_project_and_harness() {
    let (_l, t) = home();
    let p = t.path().join("proj");
    fs::create_dir(&p).unwrap();
    let cfg = HostConfig::default();
    for (h, b, m, allowed) in [
        (Some("vim"), None, None, "allowed: claude-code, copilot, pi, opencode"),
        (None, Some("docker"), None, "allowed: microvm, bwrap, seatbelt"),
        (None, None, Some("open"), "allowed: registries, strict"),
    ] {
        let e = resolve(&cfg, &p, h, b, m).err().unwrap().to_string();
        assert!(e.contains(allowed), "{e}");
    }
    let only_pi = HostConfig { harnesses: vec!["pi".into()], ..HostConfig::default() };
    assert!(resolve(&only_pi, &p, Some("claude-code"), None, None).err().unwrap().to_string().contains("not enabled on this host; enabled: pi"));
    // the real path is the key
    std::os::unix::fs::symlink(&p, t.path().join("link")).unwrap();
    let s = resolve(&cfg, &t.path().join("link"), Some("pi"), None, None).unwrap();
    assert_eq!(s.project, p.canonicalize().unwrap());
    assert_eq!(s.state_dir, project_state(&s.project).join("pi"));
    assert_ne!(resolve(&cfg, &p, Some("copilot"), None, None).unwrap().state_dir, s.state_dir);
    // the config dir is never mounted: no project above it
    assert!(resolve(&cfg, t.path(), None, None, None).err().unwrap().to_string().contains("must never be mounted"));
}

#[test]
fn projects_where_the_sandbox_mounts_its_own_are_refused() {
    for p in ["/", "/nix/store/x", "/proc/self", "/home/agent", "/work/x", "/run/agentbox/p"] {
        assert!(reserved_check(std::path::Path::new(p)).is_err(), "{p}");
    }
    for p in ["/tmp/x", "/home/alice/work", "/workspace"] {
        assert!(reserved_check(std::path::Path::new(p)).is_ok(), "{p}");
    }
}

#[test]
fn nearest_agentbox_nix_regular_and_own_only() {
    let (_l, t) = home();
    let p = t.path().join("proj/sub");
    fs::create_dir_all(&p).unwrap();
    assert!(nixeval::read_nearest(&p).unwrap().is_none());
    fs::write(t.path().join("proj/agentbox.nix"), "{ ... }: { }").unwrap();
    let (f, _) = nixeval::read_nearest(&p).unwrap().unwrap();
    assert_eq!(f, t.path().join("proj/agentbox.nix")); // a subdir uses the ancestor's
    // the nearest one is a symlink: refused, never skipped for a valid ancestor
    std::os::unix::fs::symlink("/etc/passwd", p.join("agentbox.nix")).unwrap();
    assert!(nixeval::read_nearest(&p).unwrap_err().to_string().contains("not a symlink"));
    fs::remove_file(p.join("agentbox.nix")).unwrap();
    fs::create_dir(p.join("agentbox.nix")).unwrap();
    assert!(nixeval::read_nearest(&p).unwrap_err().to_string().contains("regular file"));
    fs::remove_dir(p.join("agentbox.nix")).unwrap();
    rustix::fs::mknodat(rustix::fs::CWD, &p.join("agentbox.nix"), rustix::fs::FileType::Fifo, rustix::fs::Mode::from_raw_mode(0o600), 0).unwrap();
    assert!(nixeval::read_nearest(&p).unwrap_err().to_string().contains("regular file"), "a FIFO is not read (it would block)");
}

#[test]
fn evaluation_is_restricted_data_only() {
    if !has_nix() {
        eprintln!("skipped: no nix");
        return;
    }
    let ev = |s: &str| nixeval::eval_bytes(s.as_bytes()).map_err(|e| e.to_string());
    assert_eq!(ev("{ ... }: { network.hosts = [ \"a.example\" ]; }").unwrap()["network"]["hosts"][0], "a.example");
    assert!(ev("{ ... }: { x = builtins.readFile /etc/passwd; }").is_err(), "host files are out of reach");
    assert!(ev("{ ... }: { x = import <nixpkgs> {}; }").is_err());
    let e = ev("{ ... }: {").unwrap_err();
    assert!(e.contains("agentbox.nix"), "a syntax error names the file: {e}");
    assert!(ev("{ ... }: [ ]").is_err(), "not an attrset");
    assert!(ev("{ ... }: { f = x: x; }").is_err(), "functions are not data");
    // the project template is all comments: it evaluates to nothing (config.nix gets pkgs: built, not evaluated here)
    assert_eq!(ev(&fs::read_to_string("templates/agentbox.nix").unwrap()).unwrap(), serde_json::json!({}));
}

#[test]
fn litellm_models_fetched_with_the_real_key() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let h = std::thread::spawn(move || {
        let (mut c, _) = l.accept().unwrap();
        let mut head = String::new();
        let mut r = BufReader::new(c.try_clone().unwrap());
        loop {
            let mut line = String::new();
            r.read_line(&mut line).unwrap();
            if line == "\r\n" { break; }
            head += &line;
        }
        let b = r#"{"data":[{"id":"gpt-4o"},{"id":"qwen"}]}"#;
        write!(c, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{b}", b.len()).unwrap();
        let _ = c.read(&mut [0; 1]);
        head
    });
    assert_eq!(litellm::fetch_models(&format!("http://127.0.0.1:{port}/"), "sk-REAL", None).unwrap(), ["gpt-4o", "qwen"]);
    let head = h.join().unwrap();
    assert!(head.starts_with("GET /v1/models ") && head.contains("Bearer sk-REAL"), "{head}");
    assert!(litellm::fetch_models("http://127.0.0.1:1", "k", None).is_err());
}
