use std::fs::{self, DirBuilder, File};
use std::io;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use rustix::fs::{FlockOperation, Mode, OFlags};
use rustix::io::Errno;
use tokio::net::UnixListener;

pub fn own_uid() -> u32 {
    rustix::process::getuid().as_raw()
}

pub fn ensure_private_dir(path: &Path, uid: u32) -> io::Result<()> {
    match DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    let meta = fs::symlink_metadata(path)?;
    if !meta.file_type().is_dir() {
        return Err(refuse(path, "is not a directory"));
    }
    if meta.uid() != uid {
        return Err(refuse(path, "is owned by another user"));
    }
    if meta.mode() & 0o077 != 0 {
        return Err(refuse(
            path,
            "is accessible by other users (mode must be 0700)",
        ));
    }
    Ok(())
}

fn refuse(path: &Path, why: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!("{} {why}", path.display()),
    )
}

#[derive(Debug)]
pub struct RunDir {
    socket: PathBuf,
    log: PathBuf,
    lock_path: PathBuf,
    _lock: File,
}

#[derive(Debug)]
pub enum Claim {
    Claimed(RunDir),
    AlreadyRunning,
}

pub fn claim(dir: &Path, run: u32, uid: u32) -> io::Result<Claim> {
    ensure_private_dir(dir, uid)?;
    let lock_path = dir.join(format!("hub-{run}.lock"));
    'attempts: for _ in 0..CLAIM_ATTEMPTS {
        let fd = rustix::fs::open(
            &lock_path,
            OFlags::CREATE | OFlags::RDWR | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )?;
        let mut polls = 0;
        loop {
            match rustix::fs::flock(&fd, FlockOperation::NonBlockingLockExclusive) {
                Ok(()) => break,
                Err(Errno::WOULDBLOCK) => {
                    let opened = rustix::fs::fstat(&fd)?;
                    let at_path = rustix::fs::lstat(&lock_path)
                        .is_ok_and(|m| (m.st_dev, m.st_ino) == (opened.st_dev, opened.st_ino));
                    if !at_path {
                        continue 'attempts;
                    }
                    if polls == HOLDER_EXIT_POLLS {
                        return Ok(Claim::AlreadyRunning);
                    }
                    polls += 1;
                    std::thread::sleep(HOLDER_EXIT_POLL);
                }
                Err(e) => return Err(e.into()),
            }
        }
        let lock = File::from(fd);
        let meta = lock.metadata()?;
        if !meta.file_type().is_file() || meta.uid() != uid {
            return Err(refuse(
                &lock_path,
                "is not a regular file owned by this user",
            ));
        }
        let still_there = fs::symlink_metadata(&lock_path)
            .is_ok_and(|m| (m.dev(), m.ino()) == (meta.dev(), meta.ino()));
        if still_there {
            return Ok(Claim::Claimed(RunDir {
                socket: dir.join(format!("hub-{run}.sock")),
                log: dir.join(format!("hub-{run}.log")),
                lock_path,
                _lock: lock,
            }));
        }
    }
    Err(refuse(&lock_path, "keeps being replaced"))
}

const CLAIM_ATTEMPTS: usize = 8;
const HOLDER_EXIT_POLLS: usize = 10;
const HOLDER_EXIT_POLL: std::time::Duration = std::time::Duration::from_millis(20);

impl RunDir {
    pub fn socket_path(&self) -> &Path {
        &self.socket
    }

    pub fn bind(&self) -> io::Result<UnixListener> {
        match fs::symlink_metadata(&self.socket) {
            Ok(meta) if meta.file_type().is_socket() => fs::remove_file(&self.socket)?,
            Ok(_) => return Err(refuse(&self.socket, "exists and is not a socket")),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let listener = UnixListener::bind(&self.socket)?;
        fs::set_permissions(&self.socket, fs::Permissions::from_mode(0o600))?;
        Ok(listener)
    }
}

impl Drop for RunDir {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.socket);
        if fs::symlink_metadata(&self.log).is_ok_and(|m| m.is_file() && m.len() == 0) {
            let _ = fs::remove_file(&self.log);
        }
        let _ = fs::remove_file(&self.lock_path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn creates_a_0700_directory() {
        let base = tempfile::tempdir().unwrap();
        let dir = base.path().join("run");
        ensure_private_dir(&dir, own_uid()).unwrap();
        let mode = fs::metadata(&dir).unwrap().mode() & 0o777;
        assert_eq!(mode, 0o700);
    }

    #[test]
    fn refuses_a_directory_other_users_can_enter() {
        let base = tempfile::tempdir().unwrap();
        let dir = base.path().join("run");
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        let err = ensure_private_dir(&dir, own_uid()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn refuses_a_symlink() {
        let base = tempfile::tempdir().unwrap();
        let real = base.path().join("real");
        fs::create_dir(&real).unwrap();
        fs::set_permissions(&real, fs::Permissions::from_mode(0o700)).unwrap();
        let link = base.path().join("run");
        symlink(&real, &link).unwrap();
        assert!(ensure_private_dir(&link, own_uid()).is_err());
    }

    #[test]
    fn refuses_a_directory_owned_by_someone_else() {
        let base = tempfile::tempdir().unwrap();
        let dir = base.path().join("run");
        ensure_private_dir(&dir, own_uid()).unwrap();
        assert!(ensure_private_dir(&dir, own_uid().wrapping_add(1)).is_err());
    }

    #[test]
    fn an_empty_log_goes_with_the_hub_and_a_log_with_errors_stays() {
        let base = tempfile::tempdir().unwrap();
        let dir = base.path().join("run");
        for (run, text) in [(7, ""), (8, "error\n")] {
            let Claim::Claimed(claimed) = claim(&dir, run, own_uid()).unwrap() else {
                panic!("not claimed");
            };
            let log = dir.join(format!("hub-{run}.log"));
            fs::write(&log, text).unwrap();
            drop(claimed);
            assert_eq!(log.exists(), !text.is_empty(), "{run}");
        }
    }

    #[test]
    fn second_claim_for_the_same_run_is_refused() {
        let base = tempfile::tempdir().unwrap();
        let dir = base.path().join("run");
        let first = claim(&dir, 42, own_uid()).unwrap();
        assert!(matches!(first, Claim::Claimed(_)));
        assert!(matches!(
            claim(&dir, 42, own_uid()).unwrap(),
            Claim::AlreadyRunning
        ));
        assert!(matches!(
            claim(&dir, 43, own_uid()).unwrap(),
            Claim::Claimed(_)
        ));
        drop(first);
        assert!(matches!(
            claim(&dir, 42, own_uid()).unwrap(),
            Claim::Claimed(_)
        ));
    }

    #[test]
    fn a_hub_started_while_the_previous_one_exits_takes_over() {
        let base = tempfile::tempdir().unwrap();
        let dir = base.path().join("run");
        let Claim::Claimed(first) = claim(&dir, 11, own_uid()).unwrap() else {
            panic!("not claimed");
        };
        let exiting = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(60));
            drop(first);
        });
        let started = std::time::Instant::now();
        assert!(matches!(
            claim(&dir, 11, own_uid()).unwrap(),
            Claim::Claimed(_)
        ));
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
        exiting.join().unwrap();
    }

    #[test]
    fn the_lock_file_goes_with_the_hub_and_its_old_inode_blocks_nobody() {
        let base = tempfile::tempdir().unwrap();
        let dir = base.path().join("run");
        let first = claim(&dir, 9, own_uid()).unwrap();
        let late = rustix::fs::open(
            dir.join("hub-9.lock"),
            OFlags::RDWR | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        drop(first);
        assert!(!dir.join("hub-9.lock").exists());
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while let Err(e) = rustix::fs::flock(&late, FlockOperation::NonBlockingLockExclusive) {
            assert!(
                e == rustix::io::Errno::WOULDBLOCK && std::time::Instant::now() < deadline,
                "{e}"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let Claim::Claimed(second) = claim(&dir, 9, own_uid()).unwrap() else {
            panic!("a lock on the removed file must not block a new hub")
        };
        assert!(dir.join("hub-9.lock").exists());
        drop(second);
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
    }

    #[test]
    fn lock_file_symlink_is_not_followed() {
        let base = tempfile::tempdir().unwrap();
        let dir = base.path().join("run");
        ensure_private_dir(&dir, own_uid()).unwrap();
        let target = base.path().join("elsewhere");
        symlink(&target, dir.join("hub-7.lock")).unwrap();
        assert!(claim(&dir, 7, own_uid()).is_err());
        assert!(!target.exists());
    }

    #[tokio::test]
    async fn bind_replaces_a_stale_socket_but_not_other_files() {
        let base = tempfile::tempdir().unwrap();
        let dir = base.path().join("run");
        let Claim::Claimed(run) = claim(&dir, 1, own_uid()).unwrap() else {
            panic!("not claimed")
        };
        let stale = std::os::unix::net::UnixListener::bind(run.socket_path()).unwrap();
        drop(stale);
        let listener = run.bind().unwrap();
        let mode = fs::metadata(run.socket_path()).unwrap().mode() & 0o777;
        assert_eq!(mode, 0o600);
        drop(listener);
        let path = run.socket_path().to_path_buf();
        drop(run);
        assert!(!path.exists());

        let Claim::Claimed(run) = claim(&dir, 2, own_uid()).unwrap() else {
            panic!("not claimed")
        };
        fs::write(run.socket_path(), b"not a socket").unwrap();
        assert!(run.bind().is_err());
    }
}
