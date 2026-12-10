//! The CLI's side of sessions: talks to the daemon (started on demand).
use anyhow::Result;

use crate::cli::fail;
use crate::start::{self, err_text, StartArgs};

pub fn daemon_running() -> bool {
    false
}

#[allow(clippy::too_many_arguments)]
pub fn run(harness: &Option<String>, backend: &Option<String>, mode: &Option<String>, model: &Option<String>, _detach: bool,
           _repo: Option<String>, _name: Option<String>, _branch: Option<String>, dir: Option<String>) -> Result<i32> {
    let a = StartArgs { dir: dir.unwrap_or_else(|| ".".into()).into(), harness: harness.clone(), backend: backend.clone(), mode: mode.clone(), model: model.clone(), cmd: vec![] };
    direct(a)
}

pub fn shell(a: StartArgs) -> Result<i32> {
    direct(a)
}

fn direct(a: StartArgs) -> Result<i32> {
    let p = match start::prepare(&a, crate::approval::interactive()) {
        Ok(p) => p,
        Err(e) => return Ok(fail(err_text(&e))),
    };
    start::run(&p, &start::Stdio::default())
}

pub fn models(_h: Option<String>) -> Result<i32> { Ok(fail("not yet")) }
pub fn list() -> Result<i32> { Ok(fail("not yet")) }
pub fn stop(_id: &str) -> Result<i32> { Ok(fail("not yet")) }
pub fn rm(_t: &str, _h: Option<String>, _f: bool) -> Result<i32> { Ok(fail("not yet")) }
pub fn prune(_d: bool) -> Result<i32> { Ok(fail("not yet")) }
pub fn attach(_t: &str) -> Result<i32> { Ok(fail("not yet")) }
pub fn detach(_t: &str) -> Result<i32> { Ok(fail("not yet")) }
