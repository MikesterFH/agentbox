//! Model providers: what holds regardless of the harness. Hosts and methods for the proxy,
//! the placeholder the sandbox sees, how the login is stored.

pub const READ: &[&str] = &["GET", "HEAD"];

/// How a provider host is matched.
#[derive(Clone, Copy, Debug)]
pub enum HostMatch {
    Exact(&'static str),
    /// the domain itself or any subdomain
    ApexOrSub(&'static str),
}

impl HostMatch {
    pub fn matches(&self, host: &str) -> bool {
        let h = host.to_ascii_lowercase();
        match self {
            HostMatch::Exact(e) => h == *e,
            HostMatch::ApexOrSub(d) => h == *d || (h.len() > d.len() + 1 && h.ends_with(d) && h.as_bytes()[h.len() - d.len() - 1] == b'.'),
        }
    }
}

pub struct Provider {
    pub name: &'static str,
    pub placeholder: &'static str,
    /// (host, allowed methods; None = any). LiteLLM's host comes from the host config.
    pub hosts: &'static [(HostMatch, Option<&'static [&'static str]>)],
}

pub const PROVIDERS: &[Provider] = &[
    Provider {
        name: "anthropic",
        placeholder: "sk-ant-oat01-agentbox-placeholder",
        // platform.claude.com: Claude Code's startup connectivity check (read-only).
        hosts: &[(HostMatch::Exact("api.anthropic.com"), None), (HostMatch::Exact("platform.claude.com"), Some(READ))],
    },
    Provider {
        name: "github-copilot",
        placeholder: "github_pat_agentboxplaceholder",
        hosts: &[(HostMatch::Exact("api.github.com"), Some(READ)), (HostMatch::ApexOrSub("githubcopilot.com"), None)],
    },
    Provider { name: "litellm", placeholder: "sk-agentbox-litellm-placeholder", hosts: &[] },
];

pub fn get(name: &str) -> Option<&'static Provider> {
    PROVIDERS.iter().find(|p| p.name == name)
}

pub fn names() -> Vec<&'static str> {
    PROVIDERS.iter().map(|p| p.name).collect()
}

pub fn placeholder_of(name: &str) -> String {
    get(name).map(|p| p.placeholder.to_string()).unwrap_or_else(|| placeholder(name))
}

/// The placeholder an integration's token appears as in the sandbox.
pub fn placeholder(name: &str) -> String {
    format!("agentbox-{name}-placeholder")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apex_or_sub() {
        let m = HostMatch::ApexOrSub("githubcopilot.com");
        assert!(m.matches("githubcopilot.com") && m.matches("api.individual.githubcopilot.com"));
        assert!(!m.matches("evilgithubcopilot.com") && !m.matches("githubcopilot.com.evil"));
    }
}
