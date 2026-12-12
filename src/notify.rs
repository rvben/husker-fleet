//! Event-driven local wakeup between API/CLI/webhook writers and the live controller.
//!
//! Uses a private Unix domain datagram socket (`wake.sock`, mode 0600) inside the
//! state directory. Sending a wakeup is non-blocking and best-effort: if no
//! controller is listening, writers proceed untouched.

use std::{
    os::unix::net::UnixDatagram,
    path::{Path, PathBuf},
};
use tokio::net::UnixDatagram as AsyncUnixDatagram;

const SOCKET_NAME: &str = "wake.sock";

pub fn socket_path(state_dir: &Path) -> PathBuf {
    state_dir.join(SOCKET_NAME)
}

/// Best-effort non-blocking ping to wake a listening live controller immediately.
pub fn wake(state_dir: &Path) {
    let path = socket_path(state_dir);
    if !path.exists() {
        return;
    }
    if let Ok(sock) = UnixDatagram::unbound() {
        let _ = sock.set_nonblocking(true);
        let _ = sock.send_to(b"w", &path);
    }
}

/// Controller-side listener for instant wakeups. Cleans up its socket file on drop.
pub struct WakeListener {
    socket: Option<AsyncUnixDatagram>,
    path: PathBuf,
}

impl WakeListener {
    pub fn bind(state_dir: &Path) -> Self {
        use std::os::unix::fs::PermissionsExt;
        let path = socket_path(state_dir);
        if path.as_os_str().len() >= 100 {
            eprintln!(
                "wake_socket_disabled: path too long for Unix domain socket ({} bytes)",
                path.as_os_str().len()
            );
            return Self { socket: None, path };
        }
        let _ = std::fs::remove_file(&path);
        let socket = match AsyncUnixDatagram::bind(&path) {
            Ok(sock) => {
                let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
                Some(sock)
            }
            Err(err) => {
                eprintln!("wake_socket_bind_failed: {err}; falling back to tick interval");
                None
            }
        };
        Self { socket, path }
    }

    pub fn is_bound(&self) -> bool {
        self.socket.is_some()
    }

    /// Wait until a wakeup datagram arrives. If socket binding was unavailable
    /// (for example on a filesystem without Unix sockets), pends forever so
    /// callers fall back cleanly to their timer arm in `tokio::select!`.
    pub async fn notified(&self) {
        let Some(sock) = &self.socket else {
            std::future::pending::<()>().await;
            return;
        };
        let mut buf = [0u8; 64];
        let _ = sock.recv(&mut buf).await;
        // Drain any coalesced bursts without blocking.
        while sock.try_recv(&mut buf).is_ok() {}
    }
}

impl Drop for WakeListener {
    fn drop(&mut self) {
        if self.socket.is_some() {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn wake_unblocks_listener_immediately() {
        let dir = tempfile::tempdir().expect("tempdir");
        let listener = WakeListener::bind(dir.path());
        assert!(
            listener.is_bound(),
            "WakeListener::bind failed (Unix domain sockets may be blocked by sandbox)"
        );
        let path = dir.path().to_path_buf();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(15)).await;
            wake(&path);
        });
        let result = tokio::time::timeout(Duration::from_secs(2), listener.notified()).await;
        assert!(result.is_ok(), "listener should wake immediately");
    }

    #[test]
    fn wake_without_listener_is_harmless() {
        let dir = tempfile::tempdir().expect("tempdir");
        wake(dir.path());
    }
}
