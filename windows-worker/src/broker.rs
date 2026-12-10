use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::{path::Path, process::Stdio, time::Duration};
use tokio::{
    io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader},
    process::{Child, ChildStdin, ChildStdout, Command},
};

const RESPONSE_LIMIT: u64 = 262_144;

// A transaction owns the process outside the cache. Cancellation, timeouts, or
// protocol errors drop and kill it: a subsequent request cannot read a stale
// reply, and an uncertain operation is never silently retried.
#[derive(Default)]
pub struct Broker {
    process: Option<Process>,
}
struct Process {
    _child: Child,
    input: ChildStdin,
    output: BufReader<ChildStdout>,
}
impl Process {
    fn spawn(config: &Path, implementation: &Path) -> Result<Self> {
        let script = implementation
            .parent()
            .context("host script directory")?
            .join("powershell-broker.ps1");
        let mut child = Command::new("powershell.exe")
            .args(["-NoLogo", "-NoProfile", "-NonInteractive", "-File"])
            .arg(script)
            .arg("-Config")
            .arg(config)
            .arg("-Implementation")
            .arg(implementation)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()?;
        let input = child.stdin.take().context("broker stdin")?;
        let output = BufReader::new(child.stdout.take().context("broker stdout")?);
        Ok(Self {
            _child: child,
            input,
            output,
        })
    }
}
impl Broker {
    pub async fn invoke(
        &mut self,
        config: &Path,
        implementation: &Path,
        operation: &str,
        payload: Value,
        timeout: Duration,
    ) -> Result<Value> {
        let mut process = match self.process.take() {
            Some(process) => process,
            None => Process::spawn(config, implementation)?,
        };
        let value = tokio::time::timeout(
            timeout,
            exchange(&mut process.input, &mut process.output, operation, payload),
        )
        .await
        .context("host operation timed out")??;
        self.process = Some(process);
        Ok(value)
    }
}
async fn exchange(
    input: &mut (impl AsyncWrite + Unpin),
    output: &mut (impl AsyncBufRead + Unpin),
    operation: &str,
    payload: Value,
) -> Result<Value> {
    let id = uuid::Uuid::new_v4().to_string();
    let mut frame = serde_json::to_vec(&json!({"id":id,"operation":operation,"request":payload}))?;
    frame.push(b'\n');
    input.write_all(&frame).await?;
    input.flush().await?;
    let mut response = Vec::new();
    output
        .take(RESPONSE_LIMIT + 1)
        .read_until(b'\n', &mut response)
        .await?;
    ensure!(
        response.len() <= RESPONSE_LIMIT as usize && response.last() == Some(&b'\n'),
        "invalid broker frame"
    );
    // Deliberately omit frame contents from errors: requests contain credentials.
    let response: Value = serde_json::from_slice(&response).context("invalid broker response")?;
    ensure!(response["id"] == id, "broker response identity mismatch");
    ensure!(response["ok"] == true, "host operation unavailable");
    response
        .get("value")
        .cloned()
        .context("missing broker value")
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{DuplexStream, split};

    async fn server(stream: DuplexStream, replies: Vec<Value>) {
        let (read, mut write) = split(stream);
        let mut read = BufReader::new(read);
        for mut reply in replies {
            let mut line = String::new();
            read.read_line(&mut line).await.unwrap();
            let request: Value = serde_json::from_str(&line).unwrap();
            if reply.get("id").is_none() {
                reply["id"] = request["id"].clone();
            }
            let mut bytes = serde_json::to_vec(&reply).unwrap();
            bytes.push(b'\n');
            write.write_all(&bytes).await.unwrap();
        }
    }
    #[tokio::test]
    async fn reuses_one_channel_and_preserves_empty_inventory() {
        let (client, remote) = tokio::io::duplex(4096);
        let task = tokio::spawn(server(
            remote,
            vec![
                json!({"ok":true,"value":[]}),
                json!({"ok":true,"value":{"ready":true}}),
            ],
        ));
        let (read, mut write) = split(client);
        let mut read = BufReader::new(read);
        assert_eq!(
            exchange(&mut write, &mut read, "inventory", json!({}))
                .await
                .unwrap(),
            json!([])
        );
        assert_eq!(
            exchange(&mut write, &mut read, "ready", json!({}))
                .await
                .unwrap(),
            json!({"ready":true})
        );
        task.await.unwrap();
    }
    #[tokio::test]
    async fn rejects_mismatched_reply_and_operation_failure() {
        for reply in [
            json!({"id":"another-request","ok":true,"value":{}}),
            json!({"ok":false}),
        ] {
            let (client, remote) = tokio::io::duplex(4096);
            let task = tokio::spawn(server(remote, vec![reply]));
            let (read, mut write) = split(client);
            let mut read = BufReader::new(read);
            let error = exchange(
                &mut write,
                &mut read,
                "start",
                json!({"jit":"test-sensitive-value"}),
            )
            .await
            .unwrap_err();
            assert!(!format!("{error:?}").contains("test-sensitive-value"));
            task.await.unwrap();
        }
    }
    #[tokio::test]
    async fn rejects_truncated_and_oversized_frames() {
        for length in [0, RESPONSE_LIMIT as usize + 1] {
            let (client, mut remote) = tokio::io::duplex(RESPONSE_LIMIT as usize + 4096);
            let task = tokio::spawn(async move {
                let mut line = String::new();
                BufReader::new(&mut remote)
                    .read_line(&mut line)
                    .await
                    .unwrap();
                remote.write_all(&vec![b'x'; length]).await.unwrap();
            });
            let (read, mut write) = split(client);
            let mut read = BufReader::new(read);
            assert!(
                exchange(&mut write, &mut read, "session", json!({}))
                    .await
                    .is_err()
            );
            task.await.unwrap();
        }
    }
    #[tokio::test]
    async fn timeout_does_not_resend_mutation() {
        let (client, remote) = tokio::io::duplex(4096);
        let task = tokio::spawn(async move {
            let mut read = BufReader::new(remote);
            let mut first = String::new();
            read.read_line(&mut first).await.unwrap();
            let mut second = String::new();
            let _ = read.read_line(&mut second).await;
            assert!(second.is_empty());
        });
        let (read, mut write) = split(client);
        let mut read = BufReader::new(read);
        assert!(
            tokio::time::timeout(
                Duration::from_millis(30),
                exchange(&mut write, &mut read, "start", json!({}))
            )
            .await
            .is_err()
        );
        drop(write);
        drop(read);
        task.await.unwrap();
    }
}
