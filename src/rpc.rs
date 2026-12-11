//! The API's wire: JSON-RPC 2.0, one JSON object per line, over a unix socket of the user's.
//! Every connection's peer must be the same UID. Descriptors travel with SCM_RIGHTS.
use std::io::{self, IoSlice, IoSliceMut, Write};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;

use anyhow::{bail, Result};
use rustix::net::{RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, SendAncillaryBuffer, SendAncillaryMessage, SendFlags};
use serde_json::{json, Value};

pub const API_VERSION: u32 = 1;

/// Application errors (`error.data.kind`).
pub const NOT_APPROVED: &str = "not_approved";
pub const REFUSED: &str = "refused";
pub const NOT_FOUND: &str = "not_found";

/// The peer's UID.
pub fn peer_uid(s: &impl AsFd) -> io::Result<u32> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        Ok(rustix::net::sockopt::socket_peercred(s)?.uid.as_raw())
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        use std::os::fd::AsRawFd;
        let (mut uid, mut gid) = (0, 0);
        if unsafe { libc::getpeereid(s.as_fd().as_raw_fd(), &mut uid, &mut gid) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(uid)
    }
}

pub fn same_user(s: &UnixStream) -> bool {
    peer_uid(s).is_ok_and(|u| u == rustix::process::getuid().as_raw())
}

/// Bind a socket only the user can use (in a 0700 dir, then 0600); a stale socket is replaced.
pub fn bind(path: &Path) -> Result<UnixListener> {
    let _ = std::fs::remove_file(path);
    let l = UnixListener::bind(path)?;
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(l)
}

/// A line-oriented reader that also collects descriptors sent along.
pub struct Conn {
    pub s: UnixStream,
    buf: Vec<u8>,
    pub fds: Vec<OwnedFd>,
}

impl Conn {
    pub fn new(s: UnixStream) -> Self {
        Conn { s, buf: Vec::new(), fds: Vec::new() }
    }

    /// The next line (without newline); None at EOF.
    pub fn read_line(&mut self) -> io::Result<Option<String>> {
        loop {
            if let Some(i) = self.buf.iter().position(|b| *b == b'\n') {
                let line: Vec<u8> = self.buf.drain(..=i).collect();
                return Ok(Some(String::from_utf8_lossy(&line[..i]).into_owned()));
            }
            if self.buf.len() > 16 << 20 {
                return Err(io::Error::other("line too long"));
            }
            let mut chunk = [0u8; 8192];
            let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(8))];
            let mut cmsg = RecvAncillaryBuffer::new(&mut space);
            let r = rustix::net::recvmsg(&self.s, &mut [IoSliceMut::new(&mut chunk)], &mut cmsg, RecvFlags::CMSG_CLOEXEC)?;
            for m in cmsg.drain() {
                if let RecvAncillaryMessage::ScmRights(fds) = m {
                    self.fds.extend(fds);
                }
            }
            if r.bytes == 0 {
                return Ok(None);
            }
            self.buf.extend_from_slice(&chunk[..r.bytes]);
        }
    }

    /// Bytes read past the last line (a raw stream that follows).
    pub fn take_rest(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.buf)
    }

    pub fn send(&mut self, v: &Value) -> io::Result<()> {
        let mut l = v.to_string();
        l.push('\n');
        (&self.s).write_all(l.as_bytes())
    }
}

/// Send one line with descriptors attached.
pub fn send_with_fds(s: &UnixStream, v: &Value, fds: &[BorrowedFd]) -> io::Result<()> {
    let mut l = v.to_string().into_bytes();
    l.push(b'\n');
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(8))];
    let mut cmsg = SendAncillaryBuffer::new(&mut space);
    if !cmsg.push(SendAncillaryMessage::ScmRights(fds)) {
        return Err(io::Error::other("too many descriptors"));
    }
    let n = rustix::net::sendmsg(s, &[IoSlice::new(&l)], &mut cmsg, SendFlags::empty())?;
    (&*s).write_all(&l[n..])
}

pub fn ok(id: &Value, result: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "result": result})
}

pub fn err(id: &Value, code: i64, message: &str, data: Option<Value>) -> Value {
    let mut e = json!({"code": code, "message": message});
    if let Some(d) = data {
        e["data"] = d;
    }
    json!({"jsonrpc": "2.0", "id": id, "error": e})
}

/// A failed call, as the client sees it.
#[derive(Debug)]
pub struct CallError {
    pub message: String,
    pub data: Value,
}
impl std::fmt::Display for CallError {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}
impl std::error::Error for CallError {}

impl CallError {
    pub fn kind(&self) -> &str {
        self.data["kind"].as_str().unwrap_or("")
    }
}

/// One call on a connection; `fds` go along with the request.
pub fn call(c: &mut Conn, method: &str, params: Value, fds: &[BorrowedFd]) -> Result<Value> {
    let req = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
    if fds.is_empty() {
        c.send(&req)?;
    } else {
        send_with_fds(&c.s, &req, fds)?;
    }
    let Some(line) = c.read_line()? else { bail!("the agentbox daemon closed the connection") };
    let v: Value = serde_json::from_str(&line)?;
    if let Some(e) = v.get("error") {
        return Err(CallError { message: e["message"].as_str().unwrap_or("error").into(), data: e.get("data").cloned().unwrap_or(Value::Null) }.into());
    }
    Ok(v["result"].clone())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    #[test]
    fn lines_and_descriptors_survive() {
        let (a, b) = UnixStream::pair().unwrap();
        assert!(same_user(&a));
        let f = tempfile::tempfile().unwrap();
        send_with_fds(&a, &json!({"x": 1}), &[f.as_fd()]).unwrap();
        (&a).write_all(b"{\"y\":2}\nRAW").unwrap();
        let mut c = Conn::new(b);
        assert_eq!(c.read_line().unwrap().unwrap(), "{\"x\":1}");
        assert_eq!(c.fds.len(), 1);
        assert_eq!(c.read_line().unwrap().unwrap(), "{\"y\":2}");
        drop(a);
        let mut rest = c.take_rest();
        c.s.read_to_end(&mut rest).unwrap();
        assert_eq!(rest, b"RAW");
    }
}
