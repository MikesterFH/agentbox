//! Git over HTTPS and the GitHub API with the GitHub login, for the session's `origin`
//! (fixed at session start, see `rules::GitPolicy`).
//!
//! - fetch: any GitHub repo; push: `origin` only. On the default branch no delete and no
//!   non-fast-forward: the pushed pack is read (commits and their parents); where the walk leaves
//!   the pack, the Compare API says whether `old` is an ancestor. Anything undecidable is blocked.
//! - API: reads as before; writes only PRs (create, edit) and comments on `origin`, over REST or
//!   GraphQL (mutation IDs resolved to their repo with the PAT).
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::Read;

use serde_json::Value;
use sha1::{Digest, Sha1};

use crate::provider;
use crate::rules::{self, GitPolicy, Policy, Request, Secrets, Verdict};

pub const ZERO: &str = "0000000000000000000000000000000000000000";
/// A receive-pack body bigger than this is refused (it is buffered to read the pack).
pub const MAX_PUSH: usize = 512 << 20;
pub const MAX_GRAPHQL: usize = 1 << 20;

/// Lookups the rules need from GitHub, made with the PAT on the host.
pub trait GithubApi: Sync {
    /// `status` of `GET /repos/{repo}/compare/{base}...{head}` ("ahead", "identical", ...).
    fn compare(&self, repo: &str, base: &str, head: &str) -> Result<String, String>;
    /// `owner/repo` (lowercase) a GraphQL node (Repository, PullRequest, Issue) belongs to.
    fn node_repo(&self, id: &str) -> Result<String, String>;
}

pub fn placeholder() -> String {
    provider::placeholder("github")
}

/// The request needs its body to be decided.
pub fn needs_body(policy: &Policy, host: &str, method: &str, path: &str) -> Option<usize> {
    policy.git.as_ref()?;
    let p = path.split('?').next().unwrap_or("");
    match (host, method) {
        ("github.com", "POST") if p.ends_with("/git-receive-pack") => Some(MAX_PUSH),
        ("api.github.com", "POST") if p == "/graphql" => Some(MAX_GRAPHQL),
        _ => None,
    }
}

fn valid_part(s: &str) -> bool {
    !s.is_empty() && s != "." && s != ".." && s.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
}

/// `(owner/repo lowercased, rest)` of `/<owner>/<repo>[.git]/<rest>` on github.com.
fn git_repo(path: &str) -> Option<(String, String)> {
    let p = path.split('?').next()?;
    let mut it = p.strip_prefix('/')?.splitn(3, '/');
    let (o, r, rest) = (it.next()?, it.next()?, it.next()?);
    let r = r.strip_suffix(".git").unwrap_or(r);
    (valid_part(o) && valid_part(r)).then(|| (format!("{o}/{r}").to_ascii_lowercase(), rest.to_string()))
}

fn query_param<'a>(path: &'a str, k: &str) -> Option<&'a str> {
    path.split_once('?')?.1.split('&').find_map(|kv| kv.strip_prefix(k)?.strip_prefix('='))
}

/// Headers with the GitHub placeholder swapped for the PAT; cookies dropped. Err: a foreign credential.
fn swap_headers(req: &Request, secrets: &dyn Secrets) -> Result<Vec<(String, String)>, String> {
    let ph = placeholder();
    let mut out = Vec::new();
    for (k, v) in &req.headers {
        let lk = k.to_ascii_lowercase();
        if lk == "cookie" {
            continue;
        }
        if rules::CRED_HEADERS.contains(&lk.as_str()) {
            let t = v.trim();
            let swapped = if t.len() > 6 && t[..6].eq_ignore_ascii_case("basic ") {
                rules::swap_basic(t, "github", &ph, secrets)
            } else {
                match t.split_once(char::is_whitespace) {
                    Some((s, tok)) if (s.eq_ignore_ascii_case("bearer") || s.eq_ignore_ascii_case("token")) && tok.trim() == ph => {
                        secrets.get("github").map(|r| format!("{s} {r}"))
                    }
                    None if t == ph => secrets.get("github"),
                    _ => None,
                }
            };
            match swapped {
                Some(s) => out.push((k.clone(), s)),
                None => return Err(format!("credential in {lk} is not the github placeholder")),
            }
        } else {
            out.push((k.clone(), v.clone()));
        }
    }
    Ok(out)
}

pub fn decide_github(policy: &Policy, req: &Request, secrets: &dyn Secrets) -> Verdict {
    let block = |reason: String| Verdict { allow: false, reason, headers: req.headers.clone() };
    let git = policy.git.clone().unwrap_or_default();
    let reason = match req.host.as_str() {
        "github.com" => decide_git(&git, req, secrets),
        "api.github.com" => decide_api(&git, req, secrets),
        h => Err(format!("host {h} not allowed")),
    };
    match reason {
        Err(r) => block(r),
        Ok(r) => match swap_headers(req, secrets) {
            Ok(headers) => Verdict { allow: true, reason: r, headers },
            Err(e) => block(e),
        },
    }
}

fn is_read(m: &str) -> bool {
    m == "GET" || m == "HEAD"
}

fn decide_git(git: &GitPolicy, req: &Request, secrets: &dyn Secrets) -> Result<String, String> {
    let Some((repo, rest)) = git_repo(&req.path) else {
        return if is_read(&req.method) { Ok("allowed".into()) } else { Err(format!("{} on github.com not allowed", req.method)) };
    };
    let push = match (req.method.as_str(), rest.as_str()) {
        ("GET", "info/refs") => match query_param(&req.path, "service") {
            Some("git-upload-pack") => false,
            Some("git-receive-pack") => true,
            _ => return Err("git: unknown service".into()),
        },
        ("POST", "git-upload-pack") => false,
        ("POST", "git-receive-pack") => true,
        (m, _) if is_read(m) => return Ok("allowed".into()),
        (m, _) => return Err(format!("{m} on github.com not allowed")),
    };
    if !push {
        return Ok(format!("fetch {repo}"));
    }
    if git.origin.as_deref() != Some(repo.as_str()) {
        let o = git.origin.as_deref().unwrap_or("none");
        return Err(format!("push to {repo} blocked: only origin ({o}) may be pushed to"));
    }
    if req.method == "GET" {
        return Ok(format!("push {repo}: ref discovery"));
    }
    let body = req.body.as_deref().ok_or("push: body not read")?;
    let (cmds, pack) = parse_commands(body).map_err(|e| format!("push to {repo} blocked: {e}"))?;
    let refs: Vec<String> = cmds.iter().map(|c| c.refname.clone()).collect();
    for c in &cmds {
        check_ref(git, &repo, c, pack, secrets).map_err(|e| format!("push to {repo} {} blocked: {e}", refs.join(" ")))?;
    }
    Ok(format!("push {repo} {}", refs.join(" ")))
}

#[derive(Debug, Clone, PartialEq)]
pub struct Cmd {
    pub old: String,
    pub new: String,
    pub refname: String,
}

fn hex40(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// The pkt-line commands at the start of a receive-pack body, and the pack after them.
pub fn parse_commands(body: &[u8]) -> Result<(Vec<Cmd>, &[u8]), String> {
    let mut i = 0;
    let mut cmds = Vec::new();
    let mut opts = false;
    let pkt = |i: &mut usize| -> Result<Option<&[u8]>, String> {
        let h = body.get(*i..*i + 4).ok_or("truncated pkt-line")?;
        let n = usize::from_str_radix(std::str::from_utf8(h).map_err(|_| "bad pkt-line")?, 16).map_err(|_| "bad pkt-line")?;
        if n == 0 {
            *i += 4;
            return Ok(None);
        }
        if n < 4 {
            return Err("bad pkt-line".into());
        }
        let d = body.get(*i + 4..*i + n).ok_or("truncated pkt-line")?;
        *i += n;
        Ok(Some(d))
    };
    while let Some(d) = pkt(&mut i)? {
        let line = d.strip_suffix(b"\n").unwrap_or(d);
        let (line, caps) = match line.iter().position(|b| *b == 0) {
            Some(p) => (&line[..p], Some(&line[p + 1..])),
            None => (line, None),
        };
        if let Some(c) = caps {
            let c = String::from_utf8_lossy(c);
            opts = c.split(' ').any(|x| x == "push-options");
            if c.split(' ').any(|x| x.starts_with("object-format=") && x != "object-format=sha1") {
                return Err("only sha1 repositories are supported".into());
            }
        }
        let line = std::str::from_utf8(line).map_err(|_| "bad command")?;
        if line.starts_with("shallow ") {
            continue;
        }
        let mut f = line.splitn(3, ' ');
        let (old, new, r) = (f.next().unwrap_or(""), f.next().unwrap_or(""), f.next().unwrap_or(""));
        if !hex40(old) || !hex40(new) || r.is_empty() {
            return Err("bad command".into());
        }
        cmds.push(Cmd { old: old.into(), new: new.into(), refname: r.into() });
    }
    if opts {
        while pkt(&mut i)?.is_some() {}
    }
    if cmds.is_empty() {
        return Err("no commands".into());
    }
    Ok((cmds, &body[i..]))
}

fn check_ref(git: &GitPolicy, repo: &str, c: &Cmd, pack: &[u8], secrets: &dyn Secrets) -> Result<(), String> {
    // default branch unknown (the lookup failed): every branch is protected
    let protected = match &git.default_branch {
        Some(b) => c.refname == format!("refs/heads/{b}"),
        None => c.refname.starts_with("refs/heads/"),
    };
    if !protected || c.old == ZERO {
        return Ok(());
    }
    if c.new == ZERO {
        return Err("deleting the default branch".into());
    }
    if c.old == c.new {
        return Ok(());
    }
    let api = secrets.github().ok_or("no GitHub login to check the push")?;
    if fast_forward(repo, &c.old, &c.new, pack, api)? {
        Ok(())
    } else {
        Err("not a fast-forward of the default branch".into())
    }
}

/// `old` is an ancestor of `new`: walk the pack's commits from `new`; where the walk leaves the
/// pack (a commit GitHub has), ask the Compare API.
pub fn fast_forward(repo: &str, old: &str, new: &str, pack: &[u8], api: &dyn GithubApi) -> Result<bool, String> {
    let commits = if pack.is_empty() { HashMap::new() } else { pack_commits(pack)? };
    let mut seen = HashSet::new();
    let mut q = VecDeque::from([new.to_string()]);
    let mut boundary = Vec::new();
    while let Some(c) = q.pop_front() {
        if c == old {
            return Ok(true);
        }
        if !seen.insert(c.clone()) {
            continue;
        }
        match commits.get(&c) {
            Some(parents) => q.extend(parents.iter().cloned()),
            None => boundary.push(c),
        }
    }
    for b in boundary {
        match api.compare(repo, old, &b) {
            Ok(s) if s == "ahead" || s == "identical" => return Ok(true),
            Ok(_) => {}
            Err(e) => return Err(format!("compare failed: {e}")),
        }
    }
    Ok(false)
}

fn sha1_hex(kind: &str, data: &[u8]) -> String {
    let mut h = Sha1::new();
    h.update(format!("{kind} {}\0", data.len()).as_bytes());
    h.update(data);
    hex::encode(h.finalize())
}

fn parents_of(commit: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    for line in commit.split(|b| *b == b'\n') {
        if line.is_empty() {
            break;
        }
        if let Some(p) = line.strip_prefix(b"parent ") {
            out.push(String::from_utf8_lossy(p).into_owned());
        }
    }
    out
}

fn inflate(data: &[u8], size: usize) -> Result<(Vec<u8>, usize), String> {
    let mut d = flate2::read::ZlibDecoder::new(data);
    let mut out = Vec::with_capacity(size.min(1 << 24));
    d.by_ref().take(size as u64 + 1).read_to_end(&mut out).map_err(|_| "bad pack: inflate")?;
    if out.len() != size {
        return Err("bad pack: object size".into());
    }
    Ok((out, d.total_in() as usize))
}

fn apply_delta(base: &[u8], delta: &[u8]) -> Result<Vec<u8>, String> {
    let bad = || "bad pack: delta".to_string();
    let mut i = 0;
    let varint = |i: &mut usize| -> Result<usize, String> {
        let (mut v, mut s) = (0usize, 0);
        loop {
            let b = *delta.get(*i).ok_or_else(bad)?;
            *i += 1;
            v |= ((b & 0x7f) as usize) << s;
            s += 7;
            if b & 0x80 == 0 || s > 56 {
                return Ok(v);
            }
        }
    };
    if varint(&mut i)? != base.len() {
        return Err(bad());
    }
    let size = varint(&mut i)?;
    let mut out = Vec::with_capacity(size.min(1 << 24));
    while i < delta.len() {
        let op = delta[i];
        i += 1;
        if op & 0x80 != 0 {
            let (mut off, mut len) = (0usize, 0usize);
            for k in 0..4 {
                if op & (1 << k) != 0 {
                    off |= (*delta.get(i).ok_or_else(bad)? as usize) << (8 * k);
                    i += 1;
                }
            }
            for k in 0..3 {
                if op & (0x10 << k) != 0 {
                    len |= (*delta.get(i).ok_or_else(bad)? as usize) << (8 * k);
                    i += 1;
                }
            }
            if len == 0 {
                len = 0x10000;
            }
            out.extend_from_slice(base.get(off..off + len).ok_or_else(bad)?);
        } else if op != 0 {
            out.extend_from_slice(delta.get(i..i + op as usize).ok_or_else(bad)?);
            i += op as usize;
        } else {
            return Err(bad());
        }
    }
    if out.len() != size {
        return Err(bad());
    }
    Ok(out)
}

/// sha -> parents of every commit in a pack (v2/v3), deltas resolved against commits in the pack.
/// shortcut: holds the inflated commits in memory; fine for any realistic push.
pub fn pack_commits(pack: &[u8]) -> Result<HashMap<String, Vec<String>>, String> {
    if pack.len() < 12 || &pack[..4] != b"PACK" || !matches!(pack[7], 2 | 3) {
        return Err("bad pack".into());
    }
    let n = u32::from_be_bytes(pack[8..12].try_into().unwrap()) as usize;
    let mut i = 12;
    // offset -> (type, data) for commits only; offset -> type for everything
    let mut data_at: HashMap<usize, Vec<u8>> = HashMap::new();
    let mut type_at: HashMap<usize, u8> = HashMap::new();
    let mut by_sha: HashMap<String, usize> = HashMap::new();
    let mut pending: Vec<(usize, [u8; 20], Vec<u8>)> = Vec::new(); // REF_DELTA with an unresolved base
    let mut commits = HashMap::new();
    let mut add_commit = |off: usize, data: Vec<u8>, data_at: &mut HashMap<usize, Vec<u8>>, by_sha: &mut HashMap<String, usize>| {
        let sha = sha1_hex("commit", &data);
        commits.insert(sha.clone(), parents_of(&data));
        by_sha.insert(sha, off);
        data_at.insert(off, data);
    };
    for _ in 0..n {
        let start = i;
        let mut b = *pack.get(i).ok_or("bad pack")?;
        i += 1;
        let kind = (b >> 4) & 7;
        let mut size = (b & 0x0f) as usize;
        let mut s = 4;
        while b & 0x80 != 0 {
            b = *pack.get(i).ok_or("bad pack")?;
            i += 1;
            size |= ((b & 0x7f) as usize) << s;
            s += 7;
            if s > 60 {
                return Err("bad pack".into());
            }
        }
        match kind {
            1..=4 => {
                let (d, used) = inflate(&pack[i..], size)?;
                i += used;
                type_at.insert(start, kind);
                if kind == 1 {
                    add_commit(start, d, &mut data_at, &mut by_sha);
                }
            }
            6 => {
                let mut b = *pack.get(i).ok_or("bad pack")?;
                i += 1;
                let mut off = (b & 0x7f) as usize;
                while b & 0x80 != 0 {
                    b = *pack.get(i).ok_or("bad pack")?;
                    i += 1;
                    off = ((off + 1) << 7) | (b & 0x7f) as usize;
                }
                let base = start.checked_sub(off).ok_or("bad pack")?;
                let (d, used) = inflate(&pack[i..], size)?;
                i += used;
                let t = *type_at.get(&base).ok_or("bad pack: delta base")?;
                type_at.insert(start, t);
                if t == 1 {
                    let r = apply_delta(&data_at[&base], &d)?;
                    add_commit(start, r, &mut data_at, &mut by_sha);
                }
            }
            7 => {
                let id: [u8; 20] = pack.get(i..i + 20).ok_or("bad pack")?.try_into().unwrap();
                i += 20;
                let (d, used) = inflate(&pack[i..], size)?;
                i += used;
                pending.push((start, id, d));
            }
            _ => return Err("bad pack: object type".into()),
        }
    }
    // REF_DELTA bases may come later in the pack; one outside it (a thin pack) is not a new commit we can read
    loop {
        let before = pending.len();
        let mut rest = Vec::new();
        for (off, id, d) in pending {
            match by_sha.get(&hex::encode(id)).copied() {
                Some(base) => {
                    let r = apply_delta(&data_at[&base], &d)?;
                    add_commit(off, r, &mut data_at, &mut by_sha);
                }
                None => rest.push((off, id, d)),
            }
        }
        pending = rest;
        if pending.len() == before {
            break;
        }
    }
    Ok(commits)
}

// --- the GitHub API ---------------------------------------------------------------------

/// `(owner/repo lowercased, segments after it)` of `/repos/<owner>/<repo>/...`.
fn api_repo(path: &str) -> Option<(String, Vec<String>)> {
    let p = path.split('?').next()?;
    let segs: Vec<&str> = p.strip_prefix("/repos/")?.split('/').collect();
    if segs.len() < 2 || !valid_part(segs[0]) || !valid_part(segs[1]) {
        return None;
    }
    Some((format!("{}/{}", segs[0], segs[1]).to_ascii_lowercase(), segs[2..].iter().map(|s| s.to_string()).collect()))
}

fn num(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

fn decide_api(git: &GitPolicy, req: &Request, secrets: &dyn Secrets) -> Result<String, String> {
    let m = req.method.as_str();
    if is_read(m) {
        return Ok("allowed".into());
    }
    let path = req.path.split('?').next().unwrap_or("");
    if m == "POST" && path == "/graphql" {
        return graphql(git, req, secrets);
    }
    let what = format!("{m} {path}");
    let Some((repo, rest)) = api_repo(path) else { return Err(format!("{what} not allowed")) };
    let r: Vec<&str> = rest.iter().map(String::as_str).collect();
    let allowed = match (m, r.as_slice()) {
        ("POST", ["pulls"]) => "create pull request",
        ("PATCH", ["pulls", n]) if num(n) => "edit pull request",
        ("POST", ["issues", n, "comments"]) if num(n) => "comment",
        ("POST", ["pulls", n, "comments"]) if num(n) => "review comment",
        ("PATCH", ["issues", "comments", n]) if num(n) => "edit comment",
        _ => return Err(format!("{what} not allowed")),
    };
    if git.origin.as_deref() != Some(repo.as_str()) {
        return Err(format!("{what} blocked: only origin ({}) may be written", git.origin.as_deref().unwrap_or("none")));
    }
    Ok(format!("{allowed} on {repo}"))
}

/// Mutations allowed on origin, and the input field naming the node they act on.
const MUTATIONS: &[(&str, &str)] = &[("createPullRequest", "repositoryId"), ("updatePullRequest", "pullRequestId"), ("addComment", "subjectId")];

#[derive(Debug, PartialEq, Clone)]
enum Tok {
    Name(String),
    Var(String),
    P(char),
}

/// GraphQL tokens without strings, comments and commas. Strings become a placeholder name.
fn tokens(src: &str) -> Result<Vec<Tok>, String> {
    let c: Vec<char> = src.chars().collect();
    let mut i = 0;
    let mut out = Vec::new();
    while i < c.len() {
        let ch = c[i];
        if ch.is_whitespace() || ch == ',' || ch == '\u{feff}' {
            i += 1;
        } else if ch == '#' {
            while i < c.len() && c[i] != '\n' {
                i += 1;
            }
        } else if ch == '"' {
            if c[i..].starts_with(&['"', '"', '"']) {
                i += 3;
                while i < c.len() && !c[i..].starts_with(&['"', '"', '"']) {
                    i += if c[i] == '\\' { 2 } else { 1 };
                }
                i += 3;
            } else {
                i += 1;
                while i < c.len() && c[i] != '"' {
                    i += if c[i] == '\\' { 2 } else { 1 };
                }
                i += 1;
            }
            out.push(Tok::Name("\"string\"".into()));
        } else if ch == '$' || ch.is_alphanumeric() || ch == '_' || ch == '-' {
            let st = i;
            i += 1;
            while i < c.len() && (c[i].is_alphanumeric() || c[i] == '_' || c[i] == '.') {
                i += 1;
            }
            let w: String = c[st..i].iter().collect();
            out.push(if let Some(v) = w.strip_prefix('$') { Tok::Var(v.into()) } else { Tok::Name(w) });
        } else if "{}()[]:=!@|&".contains(ch) {
            out.push(Tok::P(ch));
            i += 1;
        } else if c[i..].starts_with(&['.', '.', '.']) {
            out.push(Tok::P('…'));
            i += 3;
        } else {
            return Err(format!("unexpected character {ch:?}"));
        }
    }
    Ok(out)
}

/// The mutations of a document: (field, argument variables). Err: something not checkable.
fn mutations(doc: &str) -> Result<Vec<(String, Vec<(String, String)>)>, String> {
    let t = tokens(doc)?;
    let mut out = Vec::new();
    let mut i = 0;
    while i < t.len() {
        // an operation or fragment at depth 0
        let kind = match &t[i] {
            Tok::P('{') => "query".to_string(),
            Tok::Name(n) => n.clone(),
            other => return Err(format!("unexpected {other:?}")),
        };
        if !matches!(kind.as_str(), "query" | "mutation" | "subscription" | "fragment") {
            return Err(format!("unknown definition {kind}"));
        }
        if kind == "subscription" {
            return Err("subscriptions are not allowed".into());
        }
        // up to its selection set (variables may hold braces in default values: skip parens)
        let mut paren = 0;
        while i < t.len() && !(paren == 0 && t[i] == Tok::P('{')) {
            match t[i] {
                Tok::P('(') => paren += 1,
                Tok::P(')') => paren -= 1,
                _ => {}
            }
            i += 1;
        }
        let start = i;
        let mut depth = 0;
        let mut end = start;
        for (k, tk) in t.iter().enumerate().skip(start) {
            match tk {
                Tok::P('{') => depth += 1,
                Tok::P('}') => {
                    depth -= 1;
                    if depth == 0 {
                        end = k;
                        break;
                    }
                }
                _ => {}
            }
        }
        if depth != 0 || end == start {
            return Err("unbalanced braces".into());
        }
        if kind == "mutation" {
            out.extend(top_fields(&t[start + 1..end])?);
        }
        i = end + 1;
    }
    Ok(out)
}

/// The top-level fields of a mutation's selection set with their argument variables.
fn top_fields(t: &[Tok]) -> Result<Vec<(String, Vec<(String, String)>)>, String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < t.len() {
        let Tok::Name(mut name) = t[i].clone() else { return Err("only plain fields in a mutation".into()) };
        i += 1;
        if t.get(i) == Some(&Tok::P(':')) {
            // alias: field
            let Some(Tok::Name(f)) = t.get(i + 1) else { return Err("bad alias".into()) };
            name = f.clone();
            i += 2;
        }
        let mut args = Vec::new();
        if t.get(i) == Some(&Tok::P('(')) {
            i += 1;
            while t.get(i) != Some(&Tok::P(')')) {
                match (t.get(i), t.get(i + 1), t.get(i + 2)) {
                    (Some(Tok::Name(a)), Some(Tok::P(':')), Some(Tok::Var(v))) => {
                        args.push((a.clone(), v.clone()));
                        i += 3;
                    }
                    _ => return Err(format!("{name}: arguments must be variables")),
                }
            }
            i += 1;
        }
        if matches!(t.get(i), Some(Tok::P('@'))) {
            return Err("directives are not allowed in a mutation".into());
        }
        if t.get(i) == Some(&Tok::P('{')) {
            let mut depth = 0;
            loop {
                match t.get(i) {
                    Some(Tok::P('{')) => depth += 1,
                    Some(Tok::P('}')) => {
                        depth -= 1;
                        if depth == 0 {
                            i += 1;
                            break;
                        }
                    }
                    None => return Err("unbalanced braces".into()),
                    _ => {}
                }
                i += 1;
            }
        }
        out.push((name, args));
    }
    Ok(out)
}

fn graphql(git: &GitPolicy, req: &Request, secrets: &dyn Secrets) -> Result<String, String> {
    let body = req.body.as_deref().ok_or("graphql: body not read")?;
    let v: Value = serde_json::from_slice(body).map_err(|_| "graphql: body is not JSON")?;
    let doc = v.get("query").and_then(Value::as_str).ok_or("graphql: no query (persisted queries are not allowed)")?;
    let muts = mutations(doc).map_err(|e| format!("graphql: {e}"))?;
    if muts.is_empty() {
        return Ok("graphql query".into());
    }
    let origin = git.origin.as_deref().ok_or("graphql mutation blocked: no GitHub origin")?;
    let api = secrets.github().ok_or("graphql mutation blocked: no GitHub login")?;
    let vars = v.get("variables").cloned().unwrap_or(Value::Null);
    let mut names = Vec::new();
    for (field, args) in muts {
        let Some((_, id_field)) = MUTATIONS.iter().find(|(m, _)| *m == field) else {
            return Err(format!("graphql mutation {field} not allowed"));
        };
        let [(a, var)] = args.as_slice() else { return Err(format!("graphql {field}: expects one input variable")) };
        if a != "input" {
            return Err(format!("graphql {field}: expects one input variable"));
        }
        let id = vars.get(var).and_then(|i| i.get(*id_field)).and_then(Value::as_str).ok_or(format!("graphql {field}: no {id_field}"))?;
        let repo = api.node_repo(id).map_err(|e| format!("graphql {field}: {e}"))?;
        if repo != origin {
            return Err(format!("graphql {field} on {repo} blocked: only origin ({origin}) may be written"));
        }
        names.push(field);
    }
    Ok(format!("graphql {} on {origin}", names.join(" ")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    struct Gh {
        secrets: HashMap<String, String>,
        compare: HashMap<(String, String), String>,
        nodes: HashMap<String, String>,
    }
    impl Secrets for Gh {
        fn get(&self, n: &str) -> Option<String> {
            self.secrets.get(n).cloned()
        }
        fn github(&self) -> Option<&dyn GithubApi> {
            Some(self)
        }
    }
    impl GithubApi for Gh {
        fn compare(&self, _repo: &str, base: &str, head: &str) -> Result<String, String> {
            self.compare.get(&(base.into(), head.into())).cloned().ok_or("404".into())
        }
        fn node_repo(&self, id: &str) -> Result<String, String> {
            self.nodes.get(id).cloned().ok_or("unknown node".into())
        }
    }

    fn gh() -> Gh {
        Gh {
            secrets: [("github".to_string(), "ghp_REAL".to_string())].into(),
            compare: HashMap::new(),
            nodes: [("R_origin", "o/r"), ("PR_origin", "o/r"), ("I_other", "x/y")].iter().map(|(a, b)| (a.to_string(), b.to_string())).collect(),
        }
    }

    fn pol() -> Policy {
        Policy { git: Some(GitPolicy { origin: Some("o/r".into()), default_branch: Some("main".into()) }), ..Policy::new(&[], "strict") }
    }

    fn basic() -> String {
        format!("Basic {}", rules::b64(&format!("x-access-token:{}", placeholder())))
    }

    fn req(host: &str, method: &str, path: &str, body: Option<Vec<u8>>) -> Request {
        Request { host: host.into(), method: method.into(), path: path.into(), headers: vec![("Authorization".into(), basic())], body }
    }

    fn d(r: &Request, s: &Gh) -> Verdict {
        rules::decide(&pol(), r, s, &rules::Minted::default())
    }

    fn pkt(s: &[u8]) -> Vec<u8> {
        let mut v = format!("{:04x}", s.len() + 4).into_bytes();
        v.extend_from_slice(s);
        v
    }

    fn push_body(cmds: &[(&str, &str, &str)], pack: &[u8]) -> Vec<u8> {
        let mut b = Vec::new();
        for (k, (o, n, r)) in cmds.iter().enumerate() {
            let caps = if k == 0 { "\0report-status side-band-64k" } else { "" };
            b.extend(pkt(format!("{o} {n} {r}{caps}\n").as_bytes()));
        }
        b.extend(b"0000");
        b.extend_from_slice(pack);
        b
    }

    fn zlib(d: &[u8]) -> Vec<u8> {
        let mut e = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(d).unwrap();
        e.finish().unwrap()
    }

    fn obj_header(kind: u8, size: usize) -> Vec<u8> {
        let mut v = vec![(kind << 4) | (size & 0x0f) as u8];
        let mut s = size >> 4;
        while s > 0 {
            *v.last_mut().unwrap() |= 0x80;
            v.push((s & 0x7f) as u8);
            s >>= 7;
        }
        v
    }

    fn commit(tree: &str, parents: &[&str], msg: &str) -> Vec<u8> {
        let mut c = format!("tree {tree}\n");
        for p in parents {
            c += &format!("parent {p}\n");
        }
        c += &format!("author a <a@x> 0 +0000\ncommitter a <a@x> 0 +0000\n\n{msg}\n");
        c.into_bytes()
    }

    /// A pack of commits; the second, if any, stored as an OFS_DELTA of the first.
    fn pack(commits: &[Vec<u8>], delta_second: bool) -> Vec<u8> {
        let mut p = b"PACK\0\0\0\x02".to_vec();
        p.extend((commits.len() as u32).to_be_bytes());
        let mut first_off = 0;
        for (k, c) in commits.iter().enumerate() {
            let off = p.len();
            if k == 1 && delta_second {
                // delta: base size, result size, insert whole result
                let mut delta = vec![];
                for n in [commits[0].len(), c.len()] {
                    let mut n = n;
                    loop {
                        let b = (n & 0x7f) as u8;
                        n >>= 7;
                        if n == 0 {
                            delta.push(b);
                            break;
                        }
                        delta.push(b | 0x80);
                    }
                }
                for chunk in c.chunks(127) {
                    delta.push(chunk.len() as u8);
                    delta.extend_from_slice(chunk);
                }
                p.extend(obj_header(6, delta.len()));
                let mut rel = off - first_off;
                let mut enc = vec![(rel & 0x7f) as u8];
                rel >>= 7;
                while rel > 0 {
                    rel -= 1;
                    enc.insert(0, 0x80 | (rel & 0x7f) as u8);
                    rel >>= 7;
                }
                p.extend(enc);
                p.extend(zlib(&delta));
            } else {
                if k == 0 {
                    first_off = off;
                }
                p.extend(obj_header(1, c.len()));
                p.extend(zlib(c));
            }
        }
        let h = Sha1::digest(&p);
        p.extend(h);
        p
    }

    const T: &str = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";
    const A: &str = "1111111111111111111111111111111111111111"; // on GitHub: the default branch's tip

    #[test]
    fn fetch_any_repo_push_only_origin() {
        let s = gh();
        let v = d(&req("github.com", "GET", "/x/y.git/info/refs?service=git-upload-pack", None), &s);
        assert!(v.allow, "{}", v.reason);
        assert!(v.headers.iter().any(|(_, h)| h == &format!("Basic {}", rules::b64("x-access-token:ghp_REAL"))));
        assert!(d(&req("github.com", "POST", "/x/y/git-upload-pack", None), &s).allow);
        let v = d(&req("github.com", "GET", "/x/y.git/info/refs?service=git-receive-pack", None), &s);
        assert!(!v.allow && v.reason.contains("only origin (o/r)"), "{}", v.reason);
        assert!(d(&req("github.com", "GET", "/O/R.git/info/refs?service=git-receive-pack", None), &s).allow);
        let b = push_body(&[(A, "2222222222222222222222222222222222222222", "refs/heads/feature")], b"");
        assert!(!d(&req("github.com", "POST", "/x/y.git/git-receive-pack", Some(b.clone())), &s).allow);
        let v = d(&req("github.com", "POST", "/o/r.git/git-receive-pack", Some(b)), &s);
        assert!(v.allow && v.reason == "push o/r refs/heads/feature", "{}", v.reason);
    }

    #[test]
    fn other_branches_force_and_delete_pass() {
        let s = gh();
        let b = push_body(&[(A, ZERO, "refs/heads/feature"), (A, "3333333333333333333333333333333333333333", "refs/heads/x")], b"");
        assert!(d(&req("github.com", "POST", "/o/r.git/git-receive-pack", Some(b)), &s).allow);
    }

    #[test]
    fn default_branch_delete_and_force_blocked_ff_passes() {
        let mut s = gh();
        let del = push_body(&[(A, ZERO, "refs/heads/main")], b"");
        let v = d(&req("github.com", "POST", "/o/r.git/git-receive-pack", Some(del)), &s);
        assert!(!v.allow && v.reason.contains("deleting the default branch") && v.reason.contains("refs/heads/main"), "{}", v.reason);
        // fast-forward: c2 -> c1 -> A (A on GitHub, compare A...A identical)
        let c1 = commit(T, &[A], "one");
        let c1s = sha1_hex("commit", &c1);
        let c2 = commit(T, &[&c1s], "two");
        let c2s = sha1_hex("commit", &c2);
        let ff = push_body(&[(A, &c2s, "refs/heads/main")], &pack(&[c1.clone(), c2.clone()], true));
        let v = d(&req("github.com", "POST", "/o/r.git/git-receive-pack", Some(ff.clone())), &s);
        assert!(v.allow, "{}", v.reason); // the walk reaches A inside the pack's parents
        // force: c3's parent B is on GitHub but not a descendant of A
        let b = "2222222222222222222222222222222222222222";
        let c3 = commit(T, &[b], "rewritten");
        let c3s = sha1_hex("commit", &c3);
        s.compare.insert((A.into(), b.into()), "diverged".into());
        let force = push_body(&[(A, &c3s, "refs/heads/main")], &pack(&[c3.clone()], false));
        let v = d(&req("github.com", "POST", "/o/r.git/git-receive-pack", Some(force.clone())), &s);
        assert!(!v.allow && v.reason.contains("not a fast-forward"), "{}", v.reason);
        // the same push when B is ahead of A: a fast-forward
        s.compare.insert((A.into(), b.into()), "ahead".into());
        assert!(d(&req("github.com", "POST", "/o/r.git/git-receive-pack", Some(force)), &s).allow);
        // compare unreachable / commit not in the pack: blocked
        let lost = push_body(&[(A, "4444444444444444444444444444444444444444", "refs/heads/main")], b"");
        assert!(!d(&req("github.com", "POST", "/o/r.git/git-receive-pack", Some(lost)), &s).allow);
    }

    #[test]
    fn unknown_default_branch_protects_every_branch() {
        let s = gh();
        let mut p = pol();
        p.git.as_mut().unwrap().default_branch = None;
        let del = push_body(&[(A, ZERO, "refs/heads/feature")], b"");
        assert!(!rules::decide(&p, &req("github.com", "POST", "/o/r.git/git-receive-pack", Some(del)), &s, &rules::Minted::default()).allow);
    }

    #[test]
    fn real_git_pack_is_read() {
        // a pack as git itself writes it, with deltas
        let t = tempfile::tempdir().unwrap();
        let g = |args: &[&str]| {
            let o = std::process::Command::new("git").args(args).current_dir(t.path()).env("GIT_CONFIG_GLOBAL", "/dev/null").output().unwrap();
            assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
            String::from_utf8(o.stdout).unwrap().trim().to_string()
        };
        g(&["init", "-q"]);
        let mut shas = vec![];
        for k in 0..5 {
            std::fs::write(t.path().join("f"), "x".repeat(1000 + k)).unwrap();
            g(&["add", "f"]);
            g(&["-c", "user.name=a", "-c", "user.email=a@x", "commit", "-q", "-m", &format!("commit {k} {}", "long message ".repeat(30))]);
            shas.push(g(&["rev-parse", "HEAD"]));
        }
        let mut child = std::process::Command::new("git")
            .args(["pack-objects", "--stdout", "--revs"])
            .current_dir(t.path())
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        writeln!(child.stdin.take().unwrap(), "{}\n^{}", shas[4], shas[0]).unwrap();
        let pk = child.wait_with_output().unwrap().stdout;
        let commits = pack_commits(&pk).unwrap();
        assert_eq!(commits.len(), 4);
        assert_eq!(commits[&shas[4]], vec![shas[3].clone()]);
        let s = gh();
        assert!(fast_forward("o/r", &shas[0], &shas[4], &pk, &s).unwrap());
        assert!(!fast_forward("o/r", A, &shas[4], &pk, &s).is_ok_and(|x| x));
    }

    #[test]
    fn push_options_and_garbage() {
        let mut b = pkt(format!("{A} {ZERO} refs/heads/x\0report-status push-options\n").as_bytes());
        b.extend(b"0000");
        b.extend(pkt(b"ci.skip"));
        b.extend(b"0000");
        let (c, rest) = parse_commands(&b).unwrap();
        assert_eq!((c.len(), rest.len()), (1, 0));
        assert!(parse_commands(b"00zz").is_err());
        assert!(parse_commands(b"0000").is_err());
        assert!(pack_commits(b"PACK\0\0\0\x02\0\0\0\x01\xff").is_err());
    }

    fn api(method: &str, path: &str, body: Option<Value>) -> Request {
        Request {
            host: "api.github.com".into(),
            method: method.into(),
            path: path.into(),
            headers: vec![("Authorization".into(), format!("token {}", placeholder()))],
            body: body.map(|b| b.to_string().into_bytes()),
        }
    }

    #[test]
    fn rest_writes_only_prs_and_comments_on_origin() {
        let s = gh();
        for (m, p) in [
            ("POST", "/repos/o/r/pulls"),
            ("PATCH", "/repos/o/r/pulls/3"),
            ("POST", "/repos/O/R/issues/7/comments"),
            ("POST", "/repos/o/r/pulls/3/comments"),
            ("GET", "/repos/x/y/pulls"),
        ] {
            let v = d(&api(m, p, None), &s);
            assert!(v.allow, "{m} {p}: {}", v.reason);
            assert!(v.headers.iter().any(|(_, h)| h == "token ghp_REAL"));
        }
        for (m, p) in [
            ("PUT", "/repos/o/r/pulls/3/merge"),
            ("PATCH", "/repos/o/r"),
            ("PUT", "/repos/o/r/branches/main/protection"),
            ("POST", "/repos/o/r/releases"),
            ("POST", "/repos/o/r/actions/workflows/ci.yml/dispatches"),
            ("PUT", "/repos/o/r/actions/secrets/X"),
            ("POST", "/repos/x/y/pulls"),
            ("POST", "/repos/x/y/issues/1/comments"),
            ("DELETE", "/repos/o/r"),
            ("POST", "/repos/o/r/pulls/3/../../merge"),
            ("POST", "/user/repos"),
        ] {
            let v = d(&api(m, p, None), &s);
            assert!(!v.allow, "{m} {p} allowed");
        }
    }

    #[test]
    fn graphql_mutations_checked_against_origin() {
        let s = gh();
        let q = |query: &str, vars: Value| api("POST", "/graphql", Some(serde_json::json!({"query": query, "variables": vars})));
        let ok = [
            q("query { viewer { login } }", Value::Null),
            q("{ repository(owner:\"o\", name:\"r\") { id } }", Value::Null),
            q("mutation PullRequestCreate($input: CreatePullRequestInput!) { createPullRequest(input: $input) { pullRequest { id url } } }",
              serde_json::json!({"input": {"repositoryId": "R_origin", "title": "t"}})),
            q("mutation CommentCreate($input: AddCommentInput!) { addComment(input: $input) { commentEdge { node { url } } } }",
              serde_json::json!({"input": {"subjectId": "PR_origin", "body": "mutation { mergePullRequest }"}})),
        ];
        for r in &ok {
            let v = d(r, &s);
            assert!(v.allow, "{}", v.reason);
        }
        let bad = [
            q("mutation($i: MergePullRequestInput!) { mergePullRequest(input: $i) { clientMutationId } }", serde_json::json!({"i": {}})),
            q("mutation($input: AddCommentInput!) { addComment(input: $input) { clientMutationId } }", serde_json::json!({"input": {"subjectId": "I_other"}})),
            q("mutation { addComment(input: {subjectId: \"PR_origin\", body: \"x\"}) { clientMutationId } }", Value::Null),
            q("mutation($input: AddCommentInput!) { a: addComment(input: $input) { clientMutationId } b: deleteRepository(input: $input) { clientMutationId } }",
              serde_json::json!({"input": {"subjectId": "PR_origin"}})),
            q("mutation($input: AddCommentInput!) { ...F } fragment F on Mutation { mergePullRequest(input: $input) { clientMutationId } }",
              serde_json::json!({"input": {}})),
            q("subscription { x }", Value::Null),
            q("query { a } mutation($input: X!) { createPullRequest(input: $input) { id } }", serde_json::json!({"input": {"repositoryId": "R_unknown"}})),
        ];
        for r in &bad {
            let v = d(r, &s);
            assert!(!v.allow, "allowed: {}", String::from_utf8_lossy(r.body.as_deref().unwrap()));
        }
        let v = d(&api("POST", "/graphql", Some(serde_json::json!({"extensions": {"persistedQuery": {}}}))), &s);
        assert!(!v.allow);
    }

    #[test]
    fn foreign_credential_blocked() {
        let s = gh();
        let mut r = api("GET", "/user", None);
        r.headers = vec![("Authorization".into(), "token ghp_attacker".into())];
        assert!(!d(&r, &s).allow);
        r.headers = vec![];
        assert!(d(&r, &s).allow); // anonymous read
    }
}
