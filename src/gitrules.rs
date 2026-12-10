//! Git over HTTPS and the GitHub API, for the session's `origin` only (see `rules::GitPolicy`).
use crate::rules::{Policy, Request, Secrets, Verdict};

pub fn decide_github(_policy: &Policy, req: &Request, _secrets: &dyn Secrets) -> Verdict {
    Verdict { allow: false, reason: format!("{} {} not allowed", req.method, req.host), headers: req.headers.clone() }
}
