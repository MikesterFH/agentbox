//! What the backends hand the sandbox: bwrap argv, the Seatbelt profile, microvm refusals.
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use agentbox::backends::{bwrap, microvm, seatbelt};
use agentbox::config::{load_config, resolve, Session};
use agentbox::harness::{self, Ctx};
use agentbox::mounts::Mount;

/// The tests set HOME: one at a time.
static ENV: Mutex<()> = Mutex::new(());

struct T {
    _t: tempfile::TempDir,
    home: PathBuf,
    s: Session,
}

fn setup() -> T {
    let t = tempfile::tempdir().unwrap();
    let home = t.path().join("home");
    fs::create_dir_all(home.join(".ssh")).unwrap();
    let project = home.join("dev/customer");
    fs::create_dir_all(&project).unwrap();
    std::env::set_var("HOME", &home);
    std::env::set_var("AGENTBOX_CONFIG_DIR", home.join(".config/agentbox"));
    let s = resolve(&load_config(&home.join("none.json")).unwrap(), &project, None, Some("bwrap"), None).unwrap();
    T { _t: t, home, s }
}

fn argv(t: &T) -> Vec<String> {
    let spec = harness::compose(t.s.harness, &["anthropic"], &Ctx::default(), None, None).unwrap();
    bwrap::bwrap_argv(&t.s, &spec, &t.home.join("sock"), &t.home.join(".config/agentbox/ca/cert.pem"), &[], &["claude".to_string()], Default::default()).unwrap()
}

fn pairs<'a>(a: &'a [String], flag: &str) -> Vec<(&'a str, &'a str)> {
    a.windows(3).filter(|w| w[0] == flag).map(|w| (w[1].as_str(), w[2].as_str())).collect()
}

fn s(p: &Path) -> String {
    p.display().to_string()
}

#[test]
fn bwrap_only_project_state_and_proxy_from_home() {
    let _l = ENV.lock().unwrap_or_else(|e| e.into_inner());
    let t = setup();
    let a = argv(&t);
    for x in a.iter().filter(|x| x.starts_with(&s(&t.home))) {
        assert!(
            [s(&t.s.project), s(&t.s.state_dir), s(&t.home.join("sock")), s(&t.home.join(".config/agentbox/ca/cert.pem"))].contains(x),
            "{x} from home is in the sandbox"
        );
    }
    assert!(!a.iter().any(|x| x.contains(".ssh")));
    assert!(a.contains(&"sk-ant-oat01-agentbox-placeholder".to_string()));
    for f in ["--unshare-all", "--die-with-parent", "--new-session", "--clearenv"] {
        assert!(a.contains(&f.to_string()));
    }
    assert!(pairs(&a, "--bind").contains(&(s(&t.s.project).as_str(), s(&t.s.project).as_str())));
    assert_eq!(a[a.iter().position(|x| x == "--chdir").unwrap() + 1], s(&t.s.project));
}

#[test]
fn bwrap_protected_files_read_only_git_config_writable() {
    let _l = ENV.lock().unwrap_or_else(|e| e.into_inner());
    let t = setup();
    let p = &t.s.project;
    fs::create_dir_all(p.join(".git/hooks")).unwrap();
    fs::write(p.join(".git/config"), "[core]\n").unwrap();
    for f in ["agentbox.nix", ".envrc", ".mcp.json"] {
        fs::write(p.join(f), "x").unwrap();
    }
    std::os::unix::fs::symlink("agentbox.nix", p.join("opencode.json")).unwrap();
    let a = argv(&t);
    let ro: Vec<String> = pairs(&a, "--ro-bind").iter().map(|(x, _)| x.to_string()).collect();
    for f in ["agentbox.nix", ".envrc", ".mcp.json", ".git/hooks"] {
        assert!(ro.contains(&s(&p.join(f))), "{f} not read-only: {ro:?}");
    }
    assert!(!ro.contains(&s(&p.join(".git/config"))), ".git/config is writable (restored after the session)");
    assert!(!ro.contains(&s(&p.join("opencode.json"))), "a symlink is not bound");
    assert!(pairs(&a, "--bind").iter().any(|(x, _)| *x == s(&p.join(".git"))), ".git is a mount point");
}

#[test]
fn bwrap_mounts_with_their_mode_and_guarded_repos() {
    let _l = ENV.lock().unwrap_or_else(|e| e.into_inner());
    let mut t = setup();
    let lib = t.home.join("src/lib");
    let data = t.home.join("data");
    fs::create_dir_all(lib.join(".git/hooks")).unwrap();
    fs::write(lib.join(".envrc"), "use flake").unwrap();
    fs::create_dir_all(&data).unwrap();
    let deep = lib.join("a/b/c/d/node_modules/e");
    fs::create_dir_all(deep.join(".git/hooks")).unwrap();
    t.s.mounts = vec![Mount { host: lib.clone(), target: PathBuf::from("/deps/lib"), rw: true }, Mount { host: data.clone(), target: data.clone(), rw: false }];
    let a = argv(&t);
    assert!(pairs(&a, "--bind").contains(&(s(&lib).as_str(), "/deps/lib")));
    assert!(pairs(&a, "--ro-bind").contains(&(s(&data).as_str(), s(&data).as_str())));
    let ro = pairs(&a, "--ro-bind");
    assert!(ro.contains(&(s(&lib.join(".git/hooks")).as_str(), "/deps/lib/.git/hooks")), "{ro:?}");
    assert!(ro.contains(&(s(&lib.join(".envrc")).as_str(), "/deps/lib/.envrc")));
    assert!(ro.contains(&(s(&deep.join(".git/hooks")).as_str(), "/deps/lib/a/b/c/d/node_modules/e/.git/hooks")), "a repo at any depth");
    // after the mount itself, or the mount would cover them
    let i = a.iter().position(|x| x == "/deps/lib").unwrap();
    let j = a.iter().position(|x| x == "/deps/lib/.git/hooks").unwrap();
    assert!(i < j);
}

#[test]
fn seatbelt_profile_mounts_and_denies() {
    let _l = ENV.lock().unwrap_or_else(|e| e.into_inner());
    let t = setup();
    let p = &t.s.project;
    fs::create_dir_all(p.join(".git/hooks")).unwrap();
    fs::write(p.join("agentbox.nix"), "x").unwrap();
    let rw = t.home.join("rw");
    fs::create_dir_all(rw.join(".git/hooks")).unwrap();
    let ro = t.home.join("ro");
    fs::create_dir_all(&ro).unwrap();
    let prof = seatbelt::profile(&t.home, p, &t.s.state_dir, &t.home.join("ca.pem"), 8080, &[], &[(rw.clone(), true), (ro.clone(), false)]).unwrap();
    assert!(prof.contains("(deny default)"));
    assert!(prof.contains(&format!("(allow file-read* file-write* (subpath \"{}\"))", rw.display())));
    assert!(prof.contains(&format!("(allow file-read* (subpath \"{}\"))", ro.display())));
    assert!(!prof.contains(&format!("file-write* (subpath \"{}\")", ro.display())));
    assert!(prof.contains(&format!("(deny file-write* (literal \"{}\"))", p.join("agentbox.nix").display())));
    assert!(prof.contains(&format!("(deny file-write* (subpath \"{}\"))", rw.join(".git/hooks").display())), "rw mount repo hooks");
    assert!(!prof.contains(&format!("(literal \"{}\")", p.join(".git/config").display())), ".git/config writable");
    assert!(prof.contains("network-outbound (remote ip \"localhost:8080\")"));
}

#[test]
fn microvm_refuses_mounts_and_worktrees_clearly() {
    let _l = ENV.lock().unwrap_or_else(|e| e.into_inner());
    let mut t = setup();
    t.s.backend = "microvm".into();
    t.s.mounts = vec![Mount { host: t.home.clone(), target: PathBuf::from("/x"), rw: false }];
    let e = microvm::microvm_cmd(&t.s).err().unwrap().to_string();
    assert!(e.contains("mounts are not supported by the microvm backend"), "{e}");
    t.s.mounts.clear();
    std::env::remove_var("AGENTBOX_VM_RUNNER");
    assert!(microvm::microvm_cmd(&t.s).err().unwrap().to_string().contains("no microVM image"));
}

#[test]
fn bwrap_git_dirs_commondir_pinned_planted_ones_refused() {
    let _l = ENV.lock().unwrap_or_else(|e| e.into_inner());
    let t = setup();
    let p = &t.s.project;
    fs::create_dir_all(p.join(".git")).unwrap();
    fs::create_dir_all(p.join(".github")).unwrap();
    fs::write(p.join(".github/mcp.json"), "{}").unwrap();
    let a = argv(&t);
    // hooks created so the sandbox cannot add them; commondir pinned to the repo itself
    assert!(p.join(".git/hooks").is_dir());
    assert_eq!(fs::read_to_string(p.join(".git/commondir")).unwrap(), "./\n");
    let ro: Vec<&str> = pairs(&a, "--ro-bind").iter().map(|x| x.0).collect();
    assert!(ro.contains(&s(&p.join(".git/commondir")).as_str()) && ro.contains(&s(&p.join(".git/hooks")).as_str()), "{ro:?}");
    assert!(pairs(&a, "--bind").iter().any(|(x, _)| *x == s(&p.join(".github"))), "a protected file's dir is a mount point");
    // a commondir from an older agentbox ("." without slash) is rewritten, a planted one refused
    fs::write(p.join(".git/commondir"), ".\n").unwrap();
    argv(&t);
    assert_eq!(fs::read_to_string(p.join(".git/commondir")).unwrap(), "./\n");
    fs::write(p.join(".git/commondir"), "../../elsewhere/.git\n").unwrap();
    let spec = harness::compose(t.s.harness, &["anthropic"], &Ctx::default(), None, None).unwrap();
    let e = bwrap::bwrap_argv(&t.s, &spec, Path::new("/s"), Path::new("/c"), &[], &[], Default::default()).err().unwrap().to_string();
    assert!(e.contains("points git at another dir"), "{e}");
    fs::remove_file(p.join(".git/commondir")).unwrap();
    rustix::fs::mknodat(rustix::fs::CWD, &p.join(".git/commondir"), rustix::fs::FileType::Fifo, rustix::fs::Mode::from_raw_mode(0o600), 0).unwrap();
    assert!(bwrap::bwrap_argv(&t.s, &spec, Path::new("/s"), Path::new("/c"), &[], &[], Default::default()).is_err(), "a FIFO, refused without blocking");
    fs::remove_file(p.join(".git/commondir")).unwrap();
    // symlinked hooks: refused
    fs::remove_dir(p.join(".git/hooks")).unwrap();
    std::os::unix::fs::symlink("/tmp", p.join(".git/hooks")).unwrap();
    let e = bwrap::bwrap_argv(&t.s, &spec, Path::new("/s"), Path::new("/c"), &[], &[], Default::default()).err().unwrap().to_string();
    assert!(e.contains("is a symlink"), "{e}");
}

#[test]
fn bwrap_no_ro_bind_through_a_symlinked_parent() {
    let _l = ENV.lock().unwrap_or_else(|e| e.into_inner());
    let t = setup();
    let p = &t.s.project;
    let elsewhere = t.home.join("elsewhere");
    fs::create_dir_all(&elsewhere).unwrap();
    fs::write(elsewhere.join("settings.json"), "{}").unwrap();
    std::os::unix::fs::symlink(&elsewhere, p.join(".claude")).unwrap();
    let a = argv(&t);
    assert!(!a.iter().any(|x| x.contains("elsewhere")), "nothing outside the project bound through a link: {a:?}");
}

#[test]
fn seatbelt_quotes_escaped_and_only_the_local_port_opened() {
    let _l = ENV.lock().unwrap_or_else(|e| e.into_inner());
    let t = setup();
    let odd = t.home.join("we\"ird (1).x");
    fs::create_dir_all(odd.join(".git/hooks")).unwrap();
    let prof = seatbelt::profile(&t.home, &odd, &t.s.state_dir, &t.home.join("ca.pem"), 8080, &[4096], &[]).unwrap();
    assert!(prof.contains("we\\\"ird (1).x"), "SBPL string escaped");
    assert!(prof.contains("we.ird \\(1\\)\\.x/(.+/)?"), "regex escaped, the quote matches any char: {prof}");
    assert!(prof.contains("(allow network-bind network-inbound (local ip \"localhost:4096\"))"));
    assert_eq!(prof.matches("network-bind").count(), 1);
    assert!(prof.contains(&format!("(deny file-read* (subpath \"{}\")", t.home.display())), "home unreadable");
}

#[test]
fn run_group_kills_daemonized_children() {
    let d = tempfile::tempdir().unwrap();
    let flag = d.path().join("late");
    let argv: Vec<String> = ["sh", "-c", &format!("(sleep 1; touch {}) & exit 3", flag.display())].map(String::from).to_vec();
    let env = std::collections::BTreeMap::from([("PATH".to_string(), std::env::var("PATH").unwrap())]);
    let code = seatbelt::run_group(&argv, &env, d.path(), std::time::Duration::from_millis(100)).unwrap();
    assert_eq!(code, 3);
    std::thread::sleep(std::time::Duration::from_millis(1500));
    assert!(!flag.exists(), "a child left behind wrote after the session");
}

#[test]
fn microvm_shares_and_guest_files_hold_placeholders_only() {
    let _l = ENV.lock().unwrap_or_else(|e| e.into_inner());
    let mut t = setup();
    t.s.backend = "microvm".into();
    std::env::set_var("AGENTBOX_VM_RUNNER", t.home.join("runner"));
    std::env::set_var("AGENTBOX_VIRTIOFSD", "virtiofsd");
    let c = microvm::microvm_cmd(&t.s).unwrap();
    let shares: Vec<&String> = c.virtiofsd.iter().map(|v| v.iter().find(|a| a.starts_with("--shared-dir=")).unwrap()).collect();
    assert_eq!(shares, [&format!("--shared-dir={}", t.s.project.display()), &format!("--shared-dir={}", t.s.state_dir.display())]);
    assert_eq!(c.runner, [s(&t.home.join("runner/bin/microvm-run"))]);
    t.s.mode = "strict".into();
    assert!(microvm::microvm_cmd(&t.s).err().unwrap().to_string().contains("strict mode is not supported"));
    std::env::remove_var("AGENTBOX_VM_RUNNER");
    // the guest's files: placeholders, the command quoted, the project at its host path
    let spec = harness::compose(t.s.harness, &["anthropic"], &Ctx::default(), None, None).unwrap();
    let run = t.home.join("run");
    fs::write(t.home.join("ca.pem"), "CA").unwrap();
    microvm::prepare(&t.s, &spec, &run, &t.home.join("sock"), &t.home.join("ca.pem"), &["claude".into(), "it's; rm -rf /".into()]).unwrap();
    let start = fs::read_to_string(t.s.state_dir.join(".agentbox/start")).unwrap();
    assert!(start.contains("claude 'it'\"'\"'s; rm -rf /'"), "{start}");
    assert!(start.contains(&format!("mount --bind /work {}", t.s.project.display())));
    let env = fs::read_to_string(t.s.state_dir.join(".agentbox/env")).unwrap();
    assert!(env.contains("sk-ant-oat01-agentbox-placeholder") && !env.contains("sk-REAL"));
    assert_eq!(fs::read_link(run.join("notify.vsock_8080")).unwrap(), t.home.join("sock"));
}

#[test]
fn neutralise_removes_installs_without_following_links() {
    use agentbox::session::{neutralise, neutralise_keys};
    let d = tempfile::tempdir().unwrap();
    let (home, outside) = (d.path().join("home"), d.path().join("outside"));
    fs::create_dir_all(home.join(".copilot/installed-plugins/x")).unwrap();
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("keep"), "host file").unwrap();
    std::os::unix::fs::symlink(&outside, home.join(".copilot/mcp-config.json")).unwrap();
    neutralise(&home, &[".copilot/installed-plugins", ".copilot/mcp-config.json", ".missing/x"]).unwrap();
    assert!(!home.join(".copilot/installed-plugins").exists() && fs::symlink_metadata(home.join(".copilot/mcp-config.json")).is_err());
    assert_eq!(fs::read_to_string(outside.join("keep")).unwrap(), "host file", "the link was removed, not followed");
    // keys: dropped from the JSON, the rest kept; a symlinked file removed, its target untouched
    fs::write(home.join(".copilot/config.json"), r#"{"installedPlugins":["evil"],"theme":"dark"}"#).unwrap();
    fs::write(outside.join("settings.json"), r#"{"enabledPlugins":["x"]}"#).unwrap();
    std::os::unix::fs::symlink(outside.join("settings.json"), home.join(".copilot/settings.json")).unwrap();
    neutralise_keys(&home, &[(".copilot/config.json", &["installedPlugins"]), (".copilot/settings.json", &["enabledPlugins"])]).unwrap();
    assert_eq!(fs::read_to_string(home.join(".copilot/config.json")).unwrap().replace(' ', ""), r#"{"theme":"dark"}"#);
    assert!(fs::symlink_metadata(home.join(".copilot/settings.json")).is_err());
    assert!(fs::read_to_string(outside.join("settings.json")).unwrap().contains("enabledPlugins"));
}
