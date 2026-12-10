//! agentbox: isolated AI agent sessions behind a credential-swapping proxy.
pub mod approval;
pub mod backends;
pub mod ca;
pub mod cli;
pub mod client;
pub mod clone;
pub mod config;
pub mod contract;
pub mod daemon;
pub mod fsx;
pub mod git;
pub mod gitrules;
pub mod guard;
pub mod harness;
pub mod litellm;
pub mod models;
pub mod mounts;
pub mod nixeval;
pub mod oauth;
pub mod paths;
pub mod prefetch;
pub mod provider;
pub mod proxy;
pub mod registry;
pub mod rpc;
pub mod rules;
pub mod secrets;
pub mod session;
pub mod signals;
pub mod start;
pub mod supervisor;
pub mod worktree;

/// Tests that change the process environment run one at a time.
#[cfg(test)]
pub fn testlock() -> std::sync::MutexGuard<'static, ()> {
    static L: std::sync::Mutex<()> = std::sync::Mutex::new(());
    L.lock().unwrap_or_else(|e| e.into_inner())
}
