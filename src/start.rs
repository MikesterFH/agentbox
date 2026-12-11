//! Starting a session: resolve and check everything, then run it guarded. Used by the supervisor;
//! the CLI's checks that need a terminal (approval) run before it.
use std::path::{Path, PathBuf};

use anyhow::{bail, Result};
use serde_json::{json, Value};

use crate::config::{self, HostConfig, Session};
use crate::guard::{self, Guarded};
use crate::harness::{self, Ctx, LaunchSpec};
use crate::{approval, backends, git, litellm, mounts, nixeval, paths, prefetch, secrets, session};

/// What a session is started with (CLI flags, or `sessions.create` params).
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct StartArgs {
    pub dir: PathBuf,
    pub harness: Option<String>,
    pub backend: Option<String>,
    pub mode: Option<String>,
    /// `<provider>/<id>`
    pub model: Option<String>,
    /// empty: the harness
    pub cmd: Vec<String>,
}

/// A user-facing refusal (`agentbox: <msg>`, exit 2).
#[derive(Debug)]
pub struct Refused(pub String);
impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for Refused {}

fn refuse(m: impl Into<String>) -> anyhow::Error {
    Refused(m.into()).into()
}

/// The host OS as agentbox sees it ("linux", "darwin"); a test may pin it.
pub fn host_os() -> String {
    std::env::var("AGENTBOX_TEST_HOST_OS").unwrap_or_else(|_| if cfg!(target_os = "macos") { "darwin".into() } else { "linux".into() })
}

pub fn kvm_available() -> bool {
    if let Ok(v) = std::env::var("AGENTBOX_TEST_KVM") {
        return v == "1";
    }
    rustix::fs::access("/dev/kvm", rustix::fs::Access::READ_OK | rustix::fs::Access::WRITE_OK).is_ok()
}

fn weaker() -> &'static str {
    if host_os() == "darwin" { "seatbelt" } else { "bwrap" }
}

pub fn load_host_config() -> Result<HostConfig> {
    config::load_config(&paths::config_json())
}

/// The providers this session may use: those of the harness with a login here; LiteLLM also needs its
/// URL in the host config and a reachable model list.
pub fn activate(s: &Session) -> (Vec<String>, Ctx) {
    let have = secrets::load_all();
    let mut providers: Vec<String> = s
        .harness
        .providers()
        .into_iter()
        .filter(|p| have.contains_key(*p) && (*p != "litellm" || s.litellm.is_some()))
        .map(String::from)
        .collect();
    let mut ctx = Ctx::default();
    if providers.iter().any(|p| p == "litellm") {
        let ll = s.litellm.as_ref().unwrap();
        match fetch_models(&ll.url, &have["litellm"], ll.ca_file.as_deref()) {
            Ok(m) => {
                ctx.litellm_url = Some(ll.url.clone());
                ctx.litellm_models = m;
            }
            Err(e) => {
                // unreachable without VPN, for one: the other provider still works
                eprintln!("agentbox: litellm unavailable at {}/v1/models ({e}); starting without it", ll.url);
                providers.retain(|p| p != "litellm");
            }
        }
    }
    (providers, ctx)
}

/// LiteLLM's model list; a test may stub it (`AGENTBOX_TEST_LITELLM_MODELS`: comma list, or `down`).
pub fn fetch_models(url: &str, key: &str, ca: Option<&str>) -> Result<Vec<String>> {
    match std::env::var("AGENTBOX_TEST_LITELLM_MODELS") {
        Ok(v) if v == "down" => bail!("no route"),
        Ok(v) => Ok(v.split(',').filter(|s| !s.is_empty()).map(String::from).collect()),
        Err(_) => litellm::fetch_models(url, key, ca),
    }
}

/// `<provider>/<id>`, checked against the harness and the logins.
pub fn check_model(m: &str, harness: &dyn harness::Harness, providers: &[String]) -> Result<(String, String)> {
    let (p, id) = m.split_once('/').filter(|(p, id)| !p.is_empty() && !id.is_empty()).ok_or_else(|| refuse(format!("--model must be <provider>/<id>, not {m}")))?;
    if !harness.providers().contains(&p) {
        bail!(refuse(format!("harness {} has no provider {p}; its providers: {}", harness.name(), harness.providers().join(", "))));
    }
    if !providers.iter().any(|x| x == p) {
        bail!(refuse(format!("provider {p} is not usable here (run agentbox login {p}); usable: {}", providers.join(", "))));
    }
    Ok((p.into(), id.into()))
}

pub struct Prepared {
    pub s: Session,
    pub spec: LaunchSpec,
    pub cmd: Vec<String>,
    pub providers: Vec<String>,
    pub git: Option<Value>,
    pub guarded: Guarded,
}

/// The nearest agentbox.nix, evaluated and approved (asking on a terminal when `may_ask`).
pub fn approved_project(project: &Path, may_ask: bool) -> Result<(Option<PathBuf>, Option<Value>)> {
    let (pf, cfg) = nixeval::eval_nearest(project)?;
    if let (Some(f), Some(c)) = (&pf, &cfg) {
        approval::require(f, c, may_ask)?;
    }
    Ok((pf, cfg))
}

/// Resolve, check and build everything a session needs. Prints the start notes on stderr.
pub fn prepare(a: &StartArgs, may_ask: bool) -> Result<Prepared> {
    let cfg = load_host_config()?;
    let mut s = config::resolve(&cfg, &a.dir, a.harness.as_deref(), a.backend.as_deref(), a.mode.as_deref()).map_err(|e| refuse(e.to_string()))?;
    let marker = s.restore_marker();
    if marker.exists() {
        bail!(refuse(format!(
            "an earlier session could not restore protected files: check the files listed in {}, then delete it",
            marker.display()
        )));
    }
    let plat = match s.backend.as_str() {
        "bwrap" => Some("linux"),
        "seatbelt" => Some("darwin"),
        _ => None,
    };
    if let Some(p) = plat {
        if host_os() != p {
            bail!(refuse(format!("backend {} does not run on {}; use --backend {}", s.backend, host_os(), weaker())));
        }
    }
    if s.backend == "microvm" && !kvm_available() {
        bail!(refuse(format!(
            "backend microvm needs /dev/kvm, which this host lacks; use --backend {} (weaker isolation: a shared kernel)",
            weaker()
        )));
    }
    if s.backend == "microvm" && a.mode.as_deref().unwrap_or(&cfg.default_mode) == "strict" {
        // before the image build; a project's own mode is caught after
        bail!(refuse("strict mode is not supported by the microvm backend yet; use --backend bwrap"));
    }
    // A session that died skipped its restore: do it now, before its sandbox's files configure this one.
    guard::recover(&s.key(), &s.project, &marker)?;
    let (pf, pcfg) = approved_project(&s.project, may_ask)?;
    let b = nixeval::build_from(pf, pcfg, &s.backend, &cfg.default_mode, Some(&s.key()))?;
    let policy = b.policy()?;
    s.mode = a.mode.clone().unwrap_or_else(|| policy["mode"].as_str().unwrap_or(&cfg.default_mode).to_string());
    if s.backend == "seatbelt" && s.mode == "strict" {
        // shortcut: no offline dependency cache on macOS yet; refused before the guard and proxy start
        bail!(refuse("strict mode is not supported by the seatbelt backend yet; use registries mode"));
    }
    if let (Some(p), Some(f)) = (&b.project, &b.project_file) {
        let ints: Vec<String> = p.get("integrations").and_then(Value::as_object).map(|o| o.keys().cloned().collect()).unwrap_or_default();
        let hosts: Vec<String> = p
            .pointer("/network/hosts")
            .and_then(Value::as_array)
            .map(|a| a.iter().map(|h| h.as_str().map(String::from).unwrap_or_else(|| h["host"].as_str().unwrap_or("").to_string())).collect())
            .unwrap_or_default();
        let mode = p.pointer("/network/mode").and_then(Value::as_str).map(|m| format!("; mode {m}")).unwrap_or_default();
        let or_none = |v: &[String]| if v.is_empty() { "none".to_string() } else { v.join(", ") };
        eprintln!("agentbox: loaded {}: integrations {}; hosts {}{mode}", f.display(), or_none(&ints), or_none(&hosts));
    }
    let part = b.harness(s.harness.name())?;
    let mut skipped = part.skipped.clone();
    skipped.sort();
    for i in &skipped {
        eprintln!("agentbox: integration {i} has no plugin support in {}; skipped", s.harness.name());
    }
    for w in secrets::integration_secrets(&b.active(s.harness.name())?).1 {
        eprintln!("agentbox: {w}");
    }
    s.mounts = mounts::from_build(&b, &s.project).map_err(|e| refuse(e.to_string()))?;
    s.build = Some(b);
    let (providers, ctx) = activate(&s);
    if providers.is_empty() {
        bail!(refuse(format!(
            "no usable provider; run one of: {}",
            s.harness.providers().iter().map(|p| format!("agentbox login {p}")).collect::<Vec<_>>().join(", ")
        )));
    }
    let model = match &a.model {
        Some(m) => Some(check_model(m, s.harness, &providers)?),
        None => None,
    };
    let refs: Vec<&str> = providers.iter().map(String::as_str).collect();
    let mut spec = harness::compose(s.harness, &refs, &ctx, model.as_ref().map(|(p, i)| (p.as_str(), i.as_str())), Some(&part))
        .map_err(|e| refuse(e.to_string()))?;
    // git: the origin is fixed now, for the whole session
    let have_github = secrets::load_all().contains_key("github");
    let git_policy = match (have_github, git::origin(&s.project, s.worktree.as_ref())) {
        (true, Ok(repo)) => Some(json!({"origin": repo})),
        (true, Err(why)) => {
            eprintln!("agentbox: push is not possible: {why}");
            Some(json!({}))
        }
        (false, _) => {
            if s.project.join(".git").exists() {
                eprintln!("agentbox: push is not possible: no GitHub login (agentbox login github)");
            }
            None
        }
    };
    if git_policy.is_some() {
        spec.add_file(".gitconfig", git::home_gitconfig())?;
        spec.set_env("GH_TOKEN", git::placeholder())?;
        spec.set_env("GH_PROMPT_DISABLED", "1")?;
    }
    let cmd = if a.cmd.is_empty() { spec.argv.clone() } else { a.cmd.clone() };
    let guarded = Guarded {
        project: s.project.clone(),
        key: s.key(),
        project_file: s.build.as_ref().and_then(|b| b.project_file.clone()),
        guest_root: s.backend == "microvm",
        extra_roots: s.mounts.iter().filter(|m| m.rw).flat_map(|m| mounts::repos_in(&m.host)).collect(),
    };
    Ok(Prepared { s, spec, cmd, providers, git: git_policy, guarded })
}

/// Run the backend for a prepared session; `stdio` is what the sandbox gets.
pub fn run_backend(p: &Prepared, sock: &Path, ca: &Path, cmd: &[String], stdio: &Stdio) -> Result<i32> {
    let s = &p.s;
    match s.backend.as_str() {
        "bwrap" => {
            let cache = (s.mode == "strict").then(|| prefetch::cache_dir(&s.key()));
            let argv = backends::bwrap::bwrap_argv(s, &p.spec, sock, ca, &[], cmd, backends::bwrap::Opts { cache: cache.as_deref(), ..Default::default() })?;
            let mut c = std::process::Command::new(&argv[0]);
            c.args(&argv[1..]);
            stdio.apply(&mut c)?;
            let mut ch = c.spawn()?;
            Ok(crate::signals::wait(&mut ch)?)
        }
        "seatbelt" => backends::seatbelt::launch(s, &p.spec, sock, ca, cmd),
        _ => backends::microvm::launch(s, &p.spec, sock, ca, cmd),
    }
}

/// The sandbox's stdio: inherited, or descriptors handed over by a client.
#[derive(Default)]
pub struct Stdio {
    pub fds: Option<[std::os::fd::OwnedFd; 3]>,
}

impl Stdio {
    pub fn apply(&self, c: &mut std::process::Command) -> Result<()> {
        if let Some(f) = &self.fds {
            c.stdin(f[0].try_clone()?).stdout(f[1].try_clone()?).stderr(f[2].try_clone()?);
        }
        Ok(())
    }
}

/// Run a prepared session to its end: guarded, behind its proxy.
pub fn run(p: &Prepared, stdio: &Stdio) -> Result<i32> {
    if p.s.backend == "microvm" {
        backends::microvm::microvm_cmd(&p.s)?; // fail before the proxy starts
    }
    let r = guard::run_guarded(&p.guarded, || {
        session::run_session(
            &p.s,
            &p.spec,
            &p.cmd,
            Box::new(|_s, sock, ca, cmd| run_backend(p, sock, ca, cmd, stdio)),
            session::RunOpts { providers: p.providers.clone(), mode: p.s.mode.clone(), exclusive: None, git: p.git.clone() },
        )
    })?;
    r
}

/// `agentbox build`: only build DIR's session image.
pub fn build_only(a: &StartArgs) -> Result<PathBuf> {
    let cfg = load_host_config()?;
    let s = config::resolve(&cfg, &a.dir, a.harness.as_deref(), a.backend.as_deref(), a.mode.as_deref()).map_err(|e| refuse(e.to_string()))?;
    let (pf, pcfg) = approved_project(&s.project, approval::interactive())?;
    let b = nixeval::build_from(pf, pcfg, &s.backend, &cfg.default_mode, Some(&s.key()))?;
    Ok(b.vm.unwrap_or(b.out))
}

/// `agentbox prefetch`: registries only, no provider; the cache is written by this session alone.
pub fn prefetch(dir: &Path) -> Result<i32> {
    let cfg = load_host_config()?;
    let s = config::resolve(&cfg, dir, None, Some("bwrap"), None).map_err(|e| refuse(e.to_string()))?;
    let files = prefetch::prefetch_files(&s.project);
    let cmds = prefetch::prefetch_commands(&files);
    if cmds.is_empty() {
        println!("agentbox: no lockfile in {} ({}, requirements*.txt)", s.project.display(), prefetch::LOCKFILES.join(", "));
        return Ok(2);
    }
    let script = cmds.iter().map(|c| c.join(" ")).collect::<Vec<_>>().join(" && ");
    let spec = s.harness.base();
    let cmd = vec!["bash".to_string(), "-c".into(), script];
    session::run_session(
        &s,
        &spec,
        &cmd,
        Box::new(|s, sock, ca, cmd| {
            let argv = backends::bwrap::bwrap_argv(
                s,
                &LaunchSpec::default(),
                sock,
                ca,
                &[],
                cmd,
                backends::bwrap::Opts { work_files: Some(&files), cache: Some(&prefetch::cache_dir(&s.key())), cache_writable: true },
            )?;
            let mut ch = std::process::Command::new(&argv[0]).args(&argv[1..]).spawn()?;
            Ok(crate::signals::wait(&mut ch)?)
        }),
        session::RunOpts { providers: vec![], mode: "registries".into(), exclusive: Some(true), git: None },
    )
}

/// The JSON-RPC error data of a failed start: what kind of refusal, so clients can act on it.
pub fn err_data(e: &anyhow::Error) -> Value {
    match e.downcast_ref::<approval::NotApproved>() {
        Some(n) => json!({"kind": crate::rpc::NOT_APPROVED, "path": n.0}),
        None => json!({"kind": crate::rpc::REFUSED}),
    }
}

pub fn err_text(e: &anyhow::Error) -> String {
    if let Some(r) = e.downcast_ref::<Refused>() {
        return r.0.clone();
    }
    if let Some(n) = e.downcast_ref::<approval::NotApproved>() {
        return n.to_string();
    }
    if let Some(c) = e.downcast_ref::<nixeval::ConfigError>() {
        return c.0.clone();
    }
    let s = e.to_string();
    if s.is_empty() { format!("{e:?}") } else { s }
}
