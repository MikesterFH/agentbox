//! The versioned contract between a session (supervisor) and its proxy process.
//!
//! The proxy is started once per session and learns everything through its environment:
//!
//! | variable              | content                                                                 |
//! |-----------------------|-------------------------------------------------------------------------|
//! | `AGENTBOX_CONTRACT`   | contract version (`CONTRACT_VERSION`); a proxy refuses another one       |
//! | `AGENTBOX_POLICY`     | policy JSON: providers, mode, litellm_host, hosts, integrations, git     |
//! | `AGENTBOX_LISTEN`     | `127.0.0.1:<port>` to listen on                                          |
//! | `AGENTBOX_LOG`        | `proxy.log`: one line per decision                                      |
//! | `AGENTBOX_READY`      | written with the proxy's pid once it serves                              |
//! | `AGENTBOX_CA_DIR`     | the CA dir (`mitmproxy-ca.pem`: key and cert)                            |
//! | `AGENTBOX_CONFIG_DIR` | the config dir; secrets are read from `<it>/secrets` (OAuth records are the only thing the proxy writes) |
//! | `AGENTBOX_UPSTREAM_CA`| optional: the whole PEM bundle to trust upstream (public CAs plus a company CA); unset: the public CAs |
use std::path::PathBuf;
use std::process::Command;

use serde_json::Value;

pub const CONTRACT_VERSION: &str = "1";

#[derive(Clone, Debug)]
pub struct ProxySpec {
    pub port: u16,
    pub policy: Value,
    pub log: PathBuf,
    pub ready: PathBuf,
    pub ca_dir: PathBuf,
    pub upstream_ca: Option<PathBuf>,
}

impl ProxySpec {
    /// The proxy process: `agentbox proxy` from the same binary.
    pub fn command(&self) -> Command {
        let exe = std::env::var_os("AGENTBOX_PROXY_EXE")
            .map(PathBuf::from)
            .unwrap_or_else(|| std::env::current_exe().unwrap_or_else(|_| "agentbox".into()));
        let mut c = Command::new(exe);
        c.arg("proxy");
        self.env(&mut c);
        c
    }

    pub fn env(&self, c: &mut Command) {
        c.env("AGENTBOX_CONTRACT", CONTRACT_VERSION)
            .env("AGENTBOX_POLICY", self.policy.to_string())
            .env("AGENTBOX_LISTEN", format!("127.0.0.1:{}", self.port))
            .env("AGENTBOX_LOG", &self.log)
            .env("AGENTBOX_READY", &self.ready)
            .env("AGENTBOX_CA_DIR", &self.ca_dir)
            .env("AGENTBOX_CONFIG_DIR", crate::paths::config_dir());
        match &self.upstream_ca {
            Some(p) => c.env("AGENTBOX_UPSTREAM_CA", p),
            None => c.env_remove("AGENTBOX_UPSTREAM_CA"),
        };
    }
}
