//! SIGTERM, SIGHUP and SIGINT stop the sandbox child; the caller then unwinds normally, so the proxy,
//! VM and virtiofsd are stopped and the guard restores, and agentbox exits with 128+signal.
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::Mutex;

static CHILDREN: Mutex<Vec<i32>> = Mutex::new(Vec::new());
static SIGNALED: AtomicI32 = AtomicI32::new(0);

pub fn install() {
    use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};
    let Ok(mut s) = signal_hook::iterator::Signals::new([SIGTERM, SIGHUP, SIGINT]) else { return };
    std::thread::spawn(move || {
        for sig in s.forever() {
            stop(sig);
        }
    });
}

/// What a signal does: remember it and stop the tracked children (a supervisor's `stop` too).
pub fn stop(sig: i32) {
    SIGNALED.store(sig, Ordering::SeqCst);
    for pid in CHILDREN.lock().unwrap().iter() {
        unsafe { libc::kill(*pid, libc::SIGTERM) };
    }
}

/// The signal that arrived, if any.
pub fn signaled() -> Option<i32> {
    match SIGNALED.load(Ordering::SeqCst) {
        0 => None,
        s => Some(s),
    }
}

/// Track a child so a signal stops it; untracked when the guard drops.
pub struct Tracked(i32);
impl Drop for Tracked {
    fn drop(&mut self) {
        CHILDREN.lock().unwrap().retain(|p| *p != self.0);
    }
}

pub fn track(pid: u32) -> Tracked {
    CHILDREN.lock().unwrap().push(pid as i32);
    if signaled().is_some() {
        unsafe { libc::kill(pid as i32, libc::SIGTERM) };
    }
    Tracked(pid as i32)
}

/// Wait for a child, stopping it on a signal. Exit code as the shell reports it.
pub fn wait(child: &mut std::process::Child) -> std::io::Result<i32> {
    let _t = track(child.id());
    let st = child.wait()?;
    Ok(exit_code(st))
}

pub fn exit_code(st: std::process::ExitStatus) -> i32 {
    use std::os::unix::process::ExitStatusExt;
    st.code().unwrap_or_else(|| 128 + st.signal().unwrap_or(0))
}
