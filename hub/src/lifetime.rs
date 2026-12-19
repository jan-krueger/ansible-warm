use std::io;
use std::time::Duration;

#[cfg(target_os = "linux")]
use rustix::io::Errno;
use rustix::process::Pid;

pub async fn parent_exit(pid: u32) -> io::Result<()> {
    let raw = i32::try_from(pid).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let pid = Pid::from_raw(raw).ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;

    #[cfg(target_os = "linux")]
    match rustix::process::pidfd_open(pid, rustix::process::PidfdFlags::empty()) {
        Ok(fd) => {
            let (tx, rx) = tokio::sync::oneshot::channel();
            std::thread::Builder::new()
                .name("parent-watch".into())
                .spawn(move || {
                    let mut fds = [rustix::event::PollFd::new(
                        &fd,
                        rustix::event::PollFlags::IN,
                    )];
                    let result = loop {
                        match rustix::event::poll(&mut fds, None) {
                            Err(Errno::INTR) => {}
                            other => break other.map(|_| ()).map_err(io::Error::from),
                        }
                    };
                    let _ = tx.send(result);
                })?;
            return rx
                .await
                .unwrap_or_else(|_| Err(io::Error::other("parent watcher stopped")));
        }
        Err(Errno::SRCH) => return Ok(()),
        Err(_) => {}
    }

    poll_until_gone(pid, Duration::from_secs(1)).await;
    Ok(())
}

async fn poll_until_gone(pid: Pid, every: Duration) {
    while rustix::process::test_kill_process(pid).is_ok() {
        tokio::time::sleep(every).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;
    use std::time::Instant;

    #[tokio::test]
    async fn returns_when_the_process_exits() {
        let mut child = Command::new("sleep").arg("0.3").spawn().unwrap();
        let start = Instant::now();
        parent_exit(child.id()).await.unwrap();
        assert!(start.elapsed() < Duration::from_secs(3));
        child.wait().unwrap();
    }

    #[tokio::test]
    async fn returns_at_once_for_a_process_that_is_gone() {
        let mut child = Command::new("true").spawn().unwrap();
        let pid = child.id();
        child.wait().unwrap();
        tokio::time::timeout(Duration::from_secs(2), parent_exit(pid))
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn polling_treats_a_pid_owned_by_another_user_as_gone() {
        if rustix::process::getuid().is_root() {
            return;
        }
        let init = Pid::from_raw(1).unwrap();
        tokio::time::timeout(
            Duration::from_secs(2),
            poll_until_gone(init, Duration::from_millis(10)),
        )
        .await
        .unwrap();
        let mut child = Command::new("sleep").arg("5").spawn().unwrap();
        let alive = Pid::from_raw(i32::try_from(child.id()).unwrap()).unwrap();
        let waited = tokio::time::timeout(
            Duration::from_millis(300),
            poll_until_gone(alive, Duration::from_millis(10)),
        )
        .await;
        assert!(waited.is_err());
        child.kill().unwrap();
        child.wait().unwrap();
    }

    #[tokio::test]
    async fn keeps_waiting_while_the_process_lives() {
        let mut child = Command::new("sleep").arg("5").spawn().unwrap();
        let waited =
            tokio::time::timeout(Duration::from_millis(300), parent_exit(child.id())).await;
        assert!(waited.is_err());
        child.kill().unwrap();
        child.wait().unwrap();
    }
}
