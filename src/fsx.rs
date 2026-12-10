//! Directory-fd relative file operations that never follow a symlink.
//!
//! The sandbox controls the project dir and its home while it runs, so anything agentbox writes,
//! removes or restores there afterwards goes through an open directory fd and `O_NOFOLLOW`.
use std::ffi::OsStr;
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path};

use rustix::fs::{self as rfs, AtFlags, FileType, Mode, OFlags, CWD};

pub fn dir_flags() -> OFlags {
    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC
}

/// Open a directory at a host path. The path itself is trusted (agentbox's own), its last component
/// must not be a symlink.
pub fn open_dir(path: &Path) -> io::Result<OwnedFd> {
    Ok(rfs::open(path, dir_flags(), Mode::empty())?)
}

/// Open a real directory `name` below `fd`, never following a symlink.
pub fn open_dir_at(fd: BorrowedFd, name: &OsStr) -> io::Result<OwnedFd> {
    Ok(rfs::openat(fd, name, dir_flags(), Mode::empty())?)
}

pub fn lstat_at(fd: BorrowedFd, name: &OsStr) -> io::Result<rfs::Stat> {
    Ok(rfs::statat(fd, name, AtFlags::SYMLINK_NOFOLLOW)?)
}

pub fn file_type(st: &rfs::Stat) -> FileType {
    FileType::from_raw_mode(st.st_mode)
}

pub fn lstat(path: &Path) -> io::Result<rfs::Stat> {
    Ok(rfs::statat(CWD, path, AtFlags::SYMLINK_NOFOLLOW)?)
}

pub fn is_symlink(path: &Path) -> bool {
    lstat(path).map(|s| file_type(&s) == FileType::Symlink).unwrap_or(false)
}

pub fn readlink_at(fd: BorrowedFd, name: &OsStr) -> io::Result<Vec<u8>> {
    Ok(rfs::readlinkat(fd, name, Vec::new())?.into_bytes())
}

pub fn unlink_at(fd: BorrowedFd, name: &OsStr) -> io::Result<()> {
    Ok(rfs::unlinkat(fd, name, AtFlags::empty())?)
}

pub fn rmdir_at(fd: BorrowedFd, name: &OsStr) -> io::Result<()> {
    Ok(rfs::unlinkat(fd, name, AtFlags::REMOVEDIR)?)
}

pub fn rename_at(fd: BorrowedFd, from: &OsStr, to: &OsStr) -> io::Result<()> {
    Ok(rfs::renameat(fd, from, fd, to)?)
}

pub fn mkdir_at(fd: BorrowedFd, name: &OsStr, mode: u32) -> io::Result<()> {
    Ok(rfs::mkdirat(fd, name, Mode::from_raw_mode(mode))?)
}

pub fn symlink_at(fd: BorrowedFd, target: &[u8], name: &OsStr) -> io::Result<()> {
    Ok(rfs::symlinkat(OsStr::from_bytes(target), fd, name)?)
}

/// Create `name` exclusively (never through a symlink) and write `data`.
pub fn create_excl_at(fd: BorrowedFd, name: &OsStr, mode: u32, data: &[u8]) -> io::Result<()> {
    let f = rfs::openat(
        fd,
        name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(mode),
    )?;
    let mut f = std::fs::File::from(f);
    f.write_all(data)
}

/// Read a regular file below `fd` without following a symlink.
pub fn read_at(fd: BorrowedFd, name: &OsStr) -> io::Result<Vec<u8>> {
    let f = rfs::openat(fd, name, OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK, Mode::empty())?;
    let st = rfs::fstat(&f)?;
    if file_type(&st) != FileType::RegularFile {
        return Err(io::Error::other("not a regular file"));
    }
    let mut out = Vec::new();
    std::fs::File::from(f).read_to_end(&mut out)?;
    Ok(out)
}

pub fn list_dir(fd: BorrowedFd) -> io::Result<Vec<std::ffi::OsString>> {
    let dup = rfs::openat(fd, ".", dir_flags(), Mode::empty())?;
    let mut out = Vec::new();
    for e in rfs::Dir::read_from(&dup)? {
        let e = e?;
        let n = e.file_name().to_bytes();
        if n != b"." && n != b".." {
            out.push(OsStr::from_bytes(n).to_owned());
        }
    }
    Ok(out)
}

/// Random lowercase hex, for unique sibling names.
pub fn token_hex(n: usize) -> String {
    let mut b = vec![0u8; n];
    getrandom::fill(&mut b).expect("getrandom");
    hex::encode(b)
}

/// The plain components of a relative path (`a/b/c` -> [a, b, c]); anything else is refused.
pub fn parts(rel: &str) -> io::Result<Vec<&OsStr>> {
    let mut out = Vec::new();
    for c in Path::new(rel).components() {
        match c {
            Component::Normal(n) => out.push(n),
            Component::CurDir => {}
            _ => return Err(io::Error::other(format!("not a plain relative path: {rel}"))),
        }
    }
    Ok(out)
}

/// Remove `name` below `fd` recursively, never following a symlink; a dir the sandbox made
/// inaccessible is made accessible first (we own it).
pub fn rm_at(fd: BorrowedFd, name: &OsStr) -> io::Result<()> {
    let st = lstat_at(fd, name)?;
    if file_type(&st) != FileType::Directory {
        return unlink_at(fd, name);
    }
    let d = open_dir_fixing(fd, name)?;
    rfs::fchmod(&d, Mode::from_raw_mode(0o700))?;
    for e in list_dir(d.as_fd())? {
        rm_at(d.as_fd(), &e)?;
    }
    drop(d);
    rmdir_at(fd, name)
}

/// Open a real dir below fd; one made inaccessible gets 0o700 first if we own it.
pub fn open_dir_fixing(fd: BorrowedFd, name: &OsStr) -> io::Result<OwnedFd> {
    match open_dir_at(fd, name) {
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            let st = lstat_at(fd, name)?;
            if file_type(&st) != FileType::Directory || st.st_uid != rustix::process::getuid().as_raw() {
                return Err(e);
            }
            // Linux has no lchmod: chmod, then give up if it was not the dir we looked at.
            rfs::chmodat(fd, name, Mode::from_raw_mode(0o700), AtFlags::empty())?;
            let again = lstat_at(fd, name)?;
            if (again.st_ino, again.st_dev) != (st.st_ino, st.st_dev) || file_type(&again) != FileType::Directory {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("{} changed while it was made accessible", name.to_string_lossy()),
                ));
            }
            open_dir_at(fd, name)
        }
        r => r,
    }
}

/// Remove a path below `root` (a dir fd walk; a symlink on the way is removed itself, never followed).
/// Returns Ok(false) when nothing was there.
pub fn remove_below(root: &Path, rel: &str) -> io::Result<bool> {
    let mut d = open_dir(root)?;
    let ps = parts(rel)?;
    for (i, name) in ps.iter().enumerate() {
        let st = match lstat_at(d.as_fd(), name) {
            Ok(st) => st,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e),
        };
        let is_dir = file_type(&st) == FileType::Directory;
        if i < ps.len() - 1 && is_dir {
            d = open_dir_at(d.as_fd(), name)?;
        } else if is_dir {
            rm_at(d.as_fd(), name)?;
            return Ok(true);
        } else {
            // a file, or a symlink planted anywhere on the way: remove it, never follow it
            unlink_at(d.as_fd(), name)?;
            return Ok(true);
        }
    }
    Ok(false)
}

/// Write files into a sandbox-writable dir without following anything the sandbox planted.
pub fn write_files_below(root: &Path, files: &[(String, Vec<u8>)]) -> io::Result<()> {
    for (rel, content) in files {
        let mut d = open_dir(root)?;
        let ps = parts(rel)?;
        let (name, parents) = ps.split_last().ok_or_else(|| io::Error::other("empty path"))?;
        for p in parents {
            match mkdir_at(d.as_fd(), p, 0o700) {
                Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e),
                _ => {}
            }
            d = open_dir_at(d.as_fd(), p)?;
        }
        match unlink_at(d.as_fd(), name) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        create_excl_at(d.as_fd(), name, 0o600, content)?;
    }
    Ok(())
}

/// mkdir -p, then 0700.
pub fn private_dir(p: &Path) -> io::Result<&Path> {
    std::fs::create_dir_all(p)?;
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700))?;
    Ok(p)
}

/// Atomically replace `dest` with `data` (a 0600 temp file in the same dir, renamed into place).
pub fn write_atomic(dest: &Path, data: &[u8]) -> io::Result<()> {
    let dir = dest.parent().ok_or_else(|| io::Error::other("no parent"))?;
    let mut t = tempfile::Builder::new().prefix(".tmp-").tempfile_in(dir)?; // created 0600
    t.write_all(data)?;
    t.persist(dest).map_err(|e| e.error)?;
    Ok(())
}

/// flock wrapper on an open file.
pub fn flock(f: &impl AsFd, op: rfs::FlockOperation) -> io::Result<()> {
    Ok(rfs::flock(f, op)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remove_below_unlinks_a_planted_symlink_parent() {
        let t = tempfile::tempdir().unwrap();
        let out = t.path().join("outside");
        std::fs::create_dir(&out).unwrap();
        std::fs::write(out.join("f"), "x").unwrap();
        let st = t.path().join("st");
        std::fs::create_dir(&st).unwrap();
        std::os::unix::fs::symlink(&out, st.join("a")).unwrap();
        assert!(remove_below(&st, "a/f").unwrap());
        assert!(!st.join("a").exists() && out.join("f").exists());
    }
}
