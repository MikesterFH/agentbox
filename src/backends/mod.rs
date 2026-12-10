//! Sandbox backends. All give the agent the same environment.
pub mod bwrap;
pub mod microvm;
pub mod seatbelt;

use std::collections::BTreeMap;

use crate::harness::LaunchSpec;

/// Environment inside any sandbox: the harness's own (placeholders only) and the build's, then what
/// agentbox sets, which wins: the proxy on 127.0.0.1, the CA, the home.
/// home/ca/port differ only where the sandbox sees host paths and the host's loopback (seatbelt).
pub fn sandbox_env(spec: &LaunchSpec, home: &str, ca: &str, port: u16) -> BTreeMap<String, String> {
    let proxy = format!("http://127.0.0.1:{port}");
    let mut env = spec.env.clone();
    let term = std::env::var("TERM").unwrap_or_else(|_| "xterm-256color".into());
    for (k, v) in [
        ("HOME", home.to_string()),
        ("TERM", term),
        ("HTTPS_PROXY", proxy.clone()),
        ("HTTP_PROXY", proxy.clone()),
        ("https_proxy", proxy.clone()),
        ("http_proxy", proxy),
        ("NODE_USE_ENV_PROXY", "1".into()),
        ("NODE_EXTRA_CA_CERTS", ca.into()),
        ("SSL_CERT_FILE", ca.into()),
        ("GIT_SSL_CAINFO", ca.into()),
    ] {
        env.insert(k.into(), v);
    }
    env
}

/// PATH inside: the session build's tools, else only Nix store entries.
pub fn sandbox_path(build: Option<&crate::nixeval::Build>) -> String {
    if let Some(b) = build {
        return b.out.join("bin").display().to_string();
    }
    let p = std::env::var("AGENTBOX_SANDBOX_PATH").ok().filter(|p| !p.is_empty()).unwrap_or_else(|| std::env::var("PATH").unwrap_or_default());
    p.split(':').filter(|d| d.starts_with("/nix/store/")).collect::<Vec<_>>().join(":")
}
