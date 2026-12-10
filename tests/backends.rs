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
    let _l = ENV.lock().unwrap();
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
    let _l = ENV.lock().unwrap();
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
    let _l = ENV.lock().unwrap();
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
    let _l = ENV.lock().unwrap();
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
    let _l = ENV.lock().unwrap();
    let mut t = setup();
    t.s.backend = "microvm".into();
    t.s.mounts = vec![Mount { host: t.home.clone(), target: PathBuf::from("/x"), rw: false }];
    let e = microvm::microvm_cmd(&t.s).err().unwrap().to_string();
    assert!(e.contains("mounts are not supported by the microvm backend"), "{e}");
    t.s.mounts.clear();
    std::env::remove_var("AGENTBOX_VM_RUNNER");
    assert!(microvm::microvm_cmd(&t.s).err().unwrap().to_string().contains("no microVM image"));
}
