//! Built-in Model Context Protocol (MCP) server over JSON-RPC 2.0 stdio.
//!
//! Exposes Husker Fleet sandboxes directly to AI coding agents (Claude, Gemini,
//! Cursor, etc.) reusing the hardened `client::Client`. Supports concurrent
//! tool execution, `notifications/cancelled`, JSON-RPC 2.0 batches, UUID ID
//! validation, bounded output/file reads, and automatic cleanup on wait timeout.

use crate::client::Client;
use anyhow::Result;
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashMap},
    io::{BufRead, Write},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::sync::{mpsc, watch};

const PROTOCOL_VERSION: &str = "2024-11-05";
const DEFAULT_MAX_EXEC_BYTES: usize = 512 * 1024;
const DEFAULT_MAX_READ_BYTES: usize = 1024 * 1024;

pub fn tool_definitions() -> Value {
    json!([
        {
            "name": "sandbox_create",
            "description": "Lease a disposable Linux microVM sandbox from Husker Fleet and wait until it is ready.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "profile": { "type": "string", "description": "Sandbox profile name configured on the fleet" },
                    "requirements": {"type":"object","description":"Match an approved offline sandbox","minProperties":1,"additionalProperties":false,
                        "properties":{
                            "os":{"type":"string","enum":["linux"]},
                            "architecture":{"type":"string","enum":["x64","arm64"]},
                            "cpus":{"type":"integer","minimum":1},
                            "memory_mib":{"type":"integer","minimum":1},
                            "disk_mib":{"type":"integer","minimum":1},
                            "capabilities":{"type":"array","items":{"type":"string"},"uniqueItems":true,"maxItems":32}
                        }},
                    "key": { "type": "string", "description": "Optional idempotency key (alphanumeric, dash, underscore)" },
                    "wait": { "type": "boolean", "default": true, "description": "Wait until the sandbox is ready" },
                    "wait_secs": { "type": "integer", "default": 120, "description": "Timeout in seconds while waiting" }
                },
                "oneOf":[{"required":["profile"]},{"required":["requirements"]}]
            }
        },
        {
            "name":"sandbox_capacity",
            "description":"Inspect approved sandbox profiles, capabilities and estimated availability.",
            "inputSchema":{"type":"object","properties":{}}
        },
        {
            "name": "sandbox_list",
            "description": "List this client's queued and live sandboxes.",
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name":"sandbox_explain",
            "description":"Inspect network enforcement and denied packet counts since sandbox readiness.",
            "inputSchema":{"type":"object","properties":{"id":{"type":"string"}},"required":["id"]}
        },
        {
            "name":"sandbox_fetch",
            "description":"Copy one package listed by sandbox_capacity to an absolute guest path, replacing an existing file.",
            "inputSchema":{"type":"object","properties":{"id":{"type":"string"},"package":{"type":"string"},"path":{"type":"string"}},"required":["id","package","path"]}
        },
        {
            "name":"sandbox_clone",
            "description":"Clone a Git bundle listed by sandbox_capacity into a new absolute guest directory without a remote.",
            "inputSchema":{"type":"object","properties":{"id":{"type":"string"},"package":{"type":"string"},"path":{"type":"string"}},"required":["id","package","path"]}
        },
        {
            "name": "sandbox_show",
            "description": "Inspect one sandbox's state, expiry, and outcome.",
            "inputSchema": {
                "type": "object",
                "properties": { "id": { "type": "string" } },
                "required": ["id"]
            }
        },
        {
            "name": "sandbox_renew",
            "description": "Renew a running sandbox lease so it does not expire due to inactivity.",
            "inputSchema": {
                "type": "object",
                "properties": { "id": { "type": "string" } },
                "required": ["id"]
            }
        },
        {
            "name": "sandbox_exec",
            "description": "Execute a command inside a ready sandbox and return exit code, stdout, and stderr (bounded at 512 KiB per stream).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "id": { "type": "string", "description": "Sandbox ID (UUID)" },
                    "command": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Absolute executable path and arguments, e.g. [\"/bin/sh\", \"-c\", \"uname -a\"]"
                    },
                    "working_dir": { "type": "string", "description": "Optional absolute working directory" },
                    "env": { "type": "object", "additionalProperties": { "type": "string" } },
                    "timeout_secs": { "type": "integer" },
                    "max_output_bytes": { "type": "integer", "default": 524288, "description": "Maximum bytes returned per stream" }
                },
                "required": ["id", "command"]
            }
        },
        {
            "name": "sandbox_read_file",
            "description": "Read a file from inside a ready sandbox (capped at max_bytes, default 1 MiB).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "id": { "type": "string" },
                    "path": { "type": "string", "description": "Absolute path inside the sandbox" },
                    "max_bytes": { "type": "integer", "default": 1048576 }
                },
                "required": ["id", "path"]
            }
        },
        {
            "name": "sandbox_write_file",
            "description": "Write a UTF-8 or base64-encoded file into a ready sandbox.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "id": { "type": "string" },
                    "path": { "type": "string", "description": "Absolute path inside the sandbox" },
                    "content": { "type": "string", "description": "UTF-8 file content (or base64 if encoding='base64')" },
                    "encoding": { "type": "string", "enum": ["utf8", "base64"], "default": "utf8" },
                    "mode": { "type": "integer", "description": "Optional UNIX permission bits, e.g. 420 for 0644" }
                },
                "required": ["id", "path", "content"]
            }
        },
        {
            "name": "sandbox_rm",
            "description": "Release and destroy a sandbox and its microVM.",
            "inputSchema": {
                "type": "object",
                "properties": { "id": { "type": "string" } },
                "required": ["id"]
            }
        }
    ])
}

fn valid_uuid<'a>(args: &'a Value, field: &str) -> Option<&'a str> {
    args.get(field)
        .and_then(Value::as_str)
        .filter(|id| uuid::Uuid::parse_str(id).is_ok())
}

fn rpc_error(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message }
    })
}

async fn wait_cancelled(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow() {
            return;
        }
    }
    // Sender dropped without cancelling: never resolve as cancelled.
    std::future::pending::<()>().await;
}

/// Handle a single JSON-RPC 2.0 request object (or notification).
/// Returns `None` for any valid notification (no `"id"` field).
pub async fn handle_request(client: &Client, request: &Value) -> Option<Value> {
    let (_tx, rx) = watch::channel(false);
    handle_request_cancellable(client, request, rx).await
}

pub async fn handle_request_cancellable(
    client: &Client,
    request: &Value,
    mut cancel_rx: watch::Receiver<bool>,
) -> Option<Value> {
    let Some(obj) = request.as_object() else {
        return Some(rpc_error(Value::Null, -32600, "invalid request"));
    };
    let id_field = obj.get("id");
    // Per JSON-RPC 2.0, an object without `id` is a notification and MUST NOT
    // receive a response unless it is structurally invalid (not jsonrpc 2.0 or
    // missing string method).
    let version_ok = obj.get("jsonrpc").and_then(Value::as_str) == Some("2.0");
    let method = obj.get("method").and_then(Value::as_str);

    if !version_ok || method.is_none() {
        let reply_id = id_field.cloned().unwrap_or(Value::Null);
        return Some(rpc_error(reply_id, -32600, "invalid request"));
    }

    let Some(id) = id_field.cloned() else {
        // Notification: never reply.
        return None;
    };

    let method = method.unwrap_or_default();
    match method {
        "initialize" => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": { "tools": {} },
                "serverInfo": {
                    "name": "husker-fleet",
                    "version": env!("CARGO_PKG_VERSION")
                }
            }
        })),
        "ping" => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {}
        })),
        "tools/list" => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": { "tools": tool_definitions() }
        })),
        "tools/call" => {
            let params = request.get("params").cloned().unwrap_or(Value::Null);
            let name = params
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            let (payload, is_error) =
                dispatch_tool_cancellable(client, name, &args, &mut cancel_rx).await?;
            Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "content": [{
                        "type": "text",
                        "text": serde_json::to_string_pretty(&payload).unwrap_or_else(|_| payload.to_string())
                    }],
                    "isError": is_error
                }
            }))
        }
        _ => Some(rpc_error(
            id,
            -32601,
            &format!("method not found: {method}"),
        )),
    }
}

/// Handle either a single JSON-RPC 2.0 message or a JSON-RPC 2.0 batch array.
pub async fn handle_message(client: &Client, payload: &Value) -> Option<Value> {
    let (_tx, rx) = watch::channel(false);
    handle_message_cancellable(client, payload, rx).await
}

async fn handle_message_cancellable(
    client: &Client,
    payload: &Value,
    cancel_rx: watch::Receiver<bool>,
) -> Option<Value> {
    if let Some(batch) = payload.as_array() {
        if batch.is_empty() {
            return Some(rpc_error(Value::Null, -32600, "invalid request"));
        }
        let mut replies = Vec::new();
        for item in batch {
            if *cancel_rx.borrow() {
                return None;
            }
            if let Some(reply) = handle_request_cancellable(client, item, cancel_rx.clone()).await {
                replies.push(reply);
            }
        }
        if replies.is_empty() {
            None
        } else {
            Some(Value::Array(replies))
        }
    } else {
        handle_request_cancellable(client, payload, cancel_rx).await
    }
}

async fn dispatch_tool_cancellable(
    client: &Client,
    name: &str,
    args: &Value,
    cancel_rx: &mut watch::Receiver<bool>,
) -> Option<(Value, bool)> {
    let fail = |code: &str| (json!({"error": code}), true);
    let map_err = |f: crate::client::Failure| {
        let mut out = json!({"error": f.code});
        if let Some(status) = f.status {
            out["status"] = status.into();
        }
        (out, true)
    };

    if name == "sandbox_create" {
        if *cancel_rx.borrow() {
            return None;
        }
        let (profile, requirements) = match (args.get("profile"), args.get("requirements")) {
            (Some(Value::String(p)), None) => (Some(p.as_str()), None),
            (None, Some(req)) => {
                match serde_json::from_value::<crate::store::placement::Requirements>(req.clone()) {
                    Ok(req) if req.valid() => (None, Some(req)),
                    _ => return Some(fail("invalid_request")),
                }
            }
            _ => return Some(fail("invalid_request")),
        };
        let key = match args.get("key") {
            None | Some(Value::Null) => None,
            Some(v) => {
                let Some(s) = v.as_str() else {
                    return Some(fail("invalid_key"));
                };
                Some(s.to_owned())
            }
        };
        let caller_supplied_key = key.is_some();
        let wait = match args.get("wait") {
            None | Some(Value::Null) => true,
            Some(v) => {
                let Some(b) = v.as_bool() else {
                    return Some(fail("invalid_wait"));
                };
                b
            }
        };
        let wait_secs = match args.get("wait_secs") {
            None | Some(Value::Null) => 120,
            Some(v) => {
                let Some(n) = v.as_u64().filter(|&n| n > 0) else {
                    return Some(fail("invalid_wait_secs"));
                };
                n
            }
        };

        let create_fut = client.create_target(profile, requirements, key, None);
        tokio::pin!(create_fut);
        let (sandbox, code) = tokio::select! {
            res = &mut create_fut => match res {
                Ok(pair) => pair,
                Err(f) => return Some(map_err(f)),
            },
            _ = wait_cancelled(cancel_rx) => {
                // Cancellation arrived while POST /v1/sandboxes was in flight:
                // allow a brief window for POST to settle so a freshly created
                // sandbox is released instead of orphaned (unless caller reused a key).
                if !caller_supplied_key
                    && let Ok(Ok((sb, _))) =
                        tokio::time::timeout(Duration::from_secs(5), create_fut).await
                    && let Some(id) = sb["id"].as_str()
                {
                    let _ = client.remove_sandbox(id).await;
                }
                return None;
            }
        };
        let id = sandbox["id"].as_str().unwrap_or_default().to_owned();
        if *cancel_rx.borrow() {
            if !caller_supplied_key && !id.is_empty() {
                let _ = client.remove_sandbox(&id).await;
            }
            return None;
        }
        if !wait || code != 0 {
            return Some((sandbox, code != 0));
        }
        return tokio::select! {
            res = client.wait_sandbox(sandbox, Duration::from_secs(wait_secs)) => match res {
                Ok((val, c)) => Some((val, c != 0)),
                Err(f) => {
                    let (mut payload, _) = map_err(f);
                    if !id.is_empty() {
                        if caller_supplied_key {
                            // Caller supplied an idempotent key: never destroy a
                            // potentially pre-existing sandbox; surface its ID instead.
                            payload["sandbox"] = id.into();
                        } else if let Err(cleanup_err) = client.remove_sandbox(&id).await {
                            payload["sandbox"] = id.into();
                            payload["cleanup_failed"] = true.into();
                            payload["cleanup_error"] = cleanup_err.code.into();
                        }
                    }
                    Some((payload, true))
                }
            },
            _ = wait_cancelled(cancel_rx) => {
                // Release a freshly created sandbox before terminating on cancel.
                if !caller_supplied_key && !id.is_empty() {
                    let _ = client.remove_sandbox(&id).await;
                }
                None
            }
        };
    }

    if name == "sandbox_exec" {
        if *cancel_rx.borrow() {
            return None;
        }
        let Some(id) = valid_uuid(args, "id") else {
            return Some(fail("invalid_id"));
        };
        let Some(command) = args.get("command").and_then(Value::as_array).and_then(|a| {
            a.iter()
                .map(|v| v.as_str().map(str::to_owned))
                .collect::<Option<Vec<_>>>()
        }) else {
            return Some(fail("invalid_command"));
        };
        let cwd = match args.get("working_dir") {
            None | Some(Value::Null) => None,
            Some(v) => {
                let Some(s) = v.as_str() else {
                    return Some(fail("invalid_working_dir"));
                };
                Some(s.to_owned())
            }
        };
        let mut env = BTreeMap::new();
        if let Some(env_val) = args.get("env").filter(|v| !v.is_null()) {
            let Some(obj) = env_val.as_object() else {
                return Some(fail("invalid_env"));
            };
            for (k, v) in obj {
                let Some(s) = v.as_str() else {
                    return Some(fail("invalid_env"));
                };
                env.insert(k.clone(), s.to_owned());
            }
        }
        let timeout = match args.get("timeout_secs") {
            None | Some(Value::Null) => None,
            Some(v) => {
                let Some(t) = v
                    .as_u64()
                    .and_then(|n| u32::try_from(n).ok())
                    .filter(|&n| n > 0)
                else {
                    return Some(fail("invalid_timeout_secs"));
                };
                Some(t)
            }
        };
        let max_bytes = match args.get("max_output_bytes") {
            None | Some(Value::Null) => DEFAULT_MAX_EXEC_BYTES,
            Some(v) => {
                let Some(n) = v.as_u64() else {
                    return Some(fail("invalid_max_output_bytes"));
                };
                (n as usize).clamp(1024, 4 * 1024 * 1024)
            }
        };
        return match client
            .exec_capture_capped_cancellable(
                id,
                command,
                cwd,
                env,
                timeout,
                max_bytes,
                cancel_rx.clone(),
            )
            .await
        {
            Ok(Some(captured)) => Some((
                json!({
                    "exit_code": captured.exit_code,
                    "stdout": String::from_utf8_lossy(&captured.stdout),
                    "stderr": String::from_utf8_lossy(&captured.stderr),
                    "stdout_bytes": captured.stdout_total,
                    "stderr_bytes": captured.stderr_total,
                    "truncated": captured.truncated,
                }),
                false,
            )),
            Ok(None) => None,
            Err(f) => Some(map_err(f)),
        };
    }

    tokio::select! {
        res = dispatch_tool(client, name, args) => Some(res),
        _ = wait_cancelled(cancel_rx) => None,
    }
}

async fn dispatch_tool(client: &Client, name: &str, args: &Value) -> (Value, bool) {
    let fail = |code: &str| (json!({"error": code}), true);
    let map_err = |f: crate::client::Failure| {
        let mut out = json!({"error": f.code});
        if let Some(status) = f.status {
            out["status"] = status.into();
        }
        (out, true)
    };

    match name {
        "sandbox_capacity" => match client.capacity().await {
            Ok(v) => (v, false),
            Err(f) => map_err(f),
        },
        "sandbox_list" => match client.list_sandboxes().await {
            Ok(v) => (v, false),
            Err(f) => map_err(f),
        },
        "sandbox_explain" | "sandbox_fetch" | "sandbox_clone" => {
            let Some(id) = valid_uuid(args, "id") else {
                return fail("invalid_id");
            };
            let result = if name == "sandbox_explain" {
                client.explain(id).await
            } else {
                let (Some(package), Some(path)) = (
                    args.get("package").and_then(Value::as_str),
                    args.get("path").and_then(Value::as_str),
                ) else {
                    return fail("invalid_request");
                };
                if name == "sandbox_clone" {
                    client.clone_repository(id, package, path).await
                } else {
                    client.fetch_package(id, package, path).await
                }
            };
            match result {
                Ok(v) => (v, false),
                Err(f) => map_err(f),
            }
        }
        "sandbox_show" => {
            let Some(id) = valid_uuid(args, "id") else {
                return fail("invalid_id");
            };
            match client.show_sandbox(id).await {
                Ok(v) => (v, false),
                Err(f) => map_err(f),
            }
        }
        "sandbox_renew" => {
            let Some(id) = valid_uuid(args, "id") else {
                return fail("invalid_id");
            };
            match client.renew_sandbox(id).await {
                Ok(v) => (v, false),
                Err(f) => map_err(f),
            }
        }
        "sandbox_rm" => {
            let Some(id) = valid_uuid(args, "id") else {
                return fail("invalid_id");
            };
            match client.remove_sandbox(id).await {
                Ok(v) => (v, false),
                Err(f) => map_err(f),
            }
        }
        "sandbox_read_file" => {
            let Some(id) = valid_uuid(args, "id") else {
                return fail("invalid_id");
            };
            let Some(path) = args.get("path").and_then(Value::as_str) else {
                return fail("missing_path");
            };
            let max_bytes = match args.get("max_bytes") {
                None | Some(Value::Null) => DEFAULT_MAX_READ_BYTES,
                Some(v) => {
                    let Some(n) = v.as_u64() else {
                        return fail("invalid_max_bytes");
                    };
                    (n as usize).clamp(1024, 4 * 1024 * 1024)
                }
            };
            match client.read_file_bytes_capped(id, path, max_bytes).await {
                Ok((bytes, total_size, truncated)) => match String::from_utf8(bytes) {
                    Ok(text) => (
                        json!({
                            "path": path,
                            "encoding": "utf8",
                            "content": text,
                            "total_size": total_size,
                            "truncated": truncated,
                        }),
                        false,
                    ),
                    Err(err) => (
                        json!({
                            "path": path,
                            "encoding": "base64",
                            "content": STANDARD.encode(err.into_bytes()),
                            "total_size": total_size,
                            "truncated": truncated,
                        }),
                        false,
                    ),
                },
                Err(f) => map_err(f),
            }
        }
        "sandbox_write_file" => {
            let Some(id) = valid_uuid(args, "id") else {
                return fail("invalid_id");
            };
            let (Some(path), Some(content)) = (
                args.get("path").and_then(Value::as_str),
                args.get("content").and_then(Value::as_str),
            ) else {
                return fail("missing_required_fields");
            };
            let encoding = match args.get("encoding") {
                None | Some(Value::Null) => "utf8",
                Some(v) => match v.as_str() {
                    Some("utf8") => "utf8",
                    Some("base64") => "base64",
                    _ => return fail("invalid_encoding"),
                },
            };
            let bytes = if encoding == "base64" {
                match STANDARD.decode(content) {
                    Ok(b) => b,
                    Err(_) => return fail("invalid_base64"),
                }
            } else {
                content.as_bytes().to_vec()
            };
            let mode = match args.get("mode") {
                None | Some(Value::Null) => None,
                Some(v) => {
                    let Some(m) = v
                        .as_u64()
                        .and_then(|n| u32::try_from(n).ok())
                        .filter(|&m| m <= 0o7777)
                    else {
                        return fail("invalid_mode");
                    };
                    Some(m)
                }
            };
            match client.write_file_bytes(id, path, &bytes, mode).await {
                Ok(v) => (v, false),
                Err(f) => map_err(f),
            }
        }
        _ => fail("unknown_tool"),
    }
}

pub async fn serve_stdio(client: Client) -> Result<()> {
    let client = Arc::new(client);
    let (in_tx, mut in_rx) = mpsc::channel::<Vec<u8>>(64);
    let (out_tx, mut out_rx) = mpsc::channel::<Value>(64);

    // Install SIGINT, SIGTERM, and SIGHUP handlers BEFORE accepting requests and
    // keep them registered through the 5s cleanup drain so a follow-up signal
    // after stdin EOF cannot terminate the process mid-cleanup.
    let mut sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt()).ok();
    let mut sigterm =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
    let mut sighup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()).ok();

    async fn wait_shutdown_signal(
        sigint: &mut Option<tokio::signal::unix::Signal>,
        sigterm: &mut Option<tokio::signal::unix::Signal>,
        sighup: &mut Option<tokio::signal::unix::Signal>,
    ) {
        tokio::select! {
            _ = async {
                if let Some(s) = sigint.as_mut() {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
            _ = async {
                if let Some(s) = sigterm.as_mut() {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
            _ = async {
                if let Some(s) = sighup.as_mut() {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }

    // Dedicated OS thread for blocking stdin reads so async workers are never stalled.
    // Reads raw bytes per line so invalid UTF-8 yields a JSON-RPC parse error
    // instead of crashing or shutting down the server.
    std::thread::spawn(move || {
        let stdin = std::io::stdin();
        let mut reader = stdin.lock();
        let mut line = Vec::new();
        loop {
            line.clear();
            match reader.read_until(b'\n', &mut line) {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    if in_tx.blocking_send(line.clone()).is_err() {
                        break;
                    }
                }
            }
        }
    });

    // Dedicated OS thread for blocking stdout writes so a full/unread stdout
    // pipe NEVER blocks a Tokio worker thread or prevents `#[tokio::main]` from
    // shutting down cleanly within the bounded timeout.
    let (writer_done_tx, writer_done_rx) = tokio::sync::oneshot::channel::<()>();
    std::thread::spawn(move || {
        let mut stdout = std::io::stdout();
        while let Some(reply) = out_rx.blocking_recv() {
            if let Ok(mut bytes) = serde_json::to_vec(&reply) {
                bytes.push(b'\n');
                if stdout.write_all(&bytes).is_err() || stdout.flush().is_err() {
                    break;
                }
            }
        }
        let _ = writer_done_tx.send(());
    });

    type InflightMap = HashMap<String, (u64, watch::Sender<bool>)>;
    let inflight: Arc<Mutex<InflightMap>> = Arc::new(Mutex::new(HashMap::new()));
    let all_cancels: Arc<Mutex<HashMap<u64, watch::Sender<bool>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let mut tasks = tokio::task::JoinSet::new();
    let mut next_token: u64 = 0;

    let cancel_by_notification = |notif: &Value, inflight: &Arc<Mutex<InflightMap>>| {
        if let Some(req_id) = notif.pointer("/params/requestId") {
            let key = req_id.to_string();
            if let Ok(mut map) = inflight.lock()
                && let Some((_, cancel_tx)) = map.remove(&key)
            {
                let _ = cancel_tx.send(true);
            }
        }
    };

    loop {
        // Reap finished tasks opportunistically so `JoinSet` stays bounded.
        while tasks.try_join_next().is_some() {}
        let raw_line = tokio::select! {
            maybe_line = in_rx.recv() => match maybe_line {
                Some(l) => l,
                None => break,
            },
            () = wait_shutdown_signal(&mut sigint, &mut sigterm, &mut sighup) => break,
        };
        let Ok(line) = std::str::from_utf8(&raw_line) else {
            let _ = out_tx.try_send(rpc_error(Value::Null, -32700, "parse error"));
            continue;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let parsed: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(_) => {
                let _ = out_tx.try_send(rpc_error(Value::Null, -32700, "parse error"));
                continue;
            }
        };

        // Handle MCP cancellation notifications immediately without spawning.
        if parsed.get("method").and_then(Value::as_str) == Some("notifications/cancelled") {
            cancel_by_notification(&parsed, &inflight);
            continue;
        }

        // JSON-RPC 2.0 batch: handle embedded `notifications/cancelled` items
        // immediately, and register a cancel channel for every remaining item
        // (by ID in `inflight` AND by token in `all_cancels` for EOF/signal).
        if let Value::Array(items) = parsed {
            if items.is_empty() {
                let _ = out_tx.try_send(rpc_error(Value::Null, -32600, "invalid request"));
                continue;
            }
            let mut prepared = Vec::with_capacity(items.len());
            for item in items {
                if item.get("method").and_then(Value::as_str) == Some("notifications/cancelled") {
                    cancel_by_notification(&item, &inflight);
                    continue;
                }
                let id_key = item.get("id").map(Value::to_string);
                next_token = next_token.wrapping_add(1);
                let token = next_token;
                let (cancel_tx, cancel_rx) = watch::channel(false);
                if let Ok(mut all) = all_cancels.lock() {
                    all.insert(token, cancel_tx.clone());
                }
                if let Some(ref k) = id_key
                    && let Ok(mut map) = inflight.lock()
                {
                    map.insert(k.clone(), (token, cancel_tx));
                }
                prepared.push((item, id_key, token, cancel_rx));
            }
            if prepared.is_empty() {
                continue;
            }
            let client_c = client.clone();
            let out_c = out_tx.clone();
            let inflight_c = inflight.clone();
            let all_c = all_cancels.clone();
            tasks.spawn(async move {
                let futs = prepared
                    .into_iter()
                    .map(|(item, id_key, token, cancel_rx)| {
                        let client_i = client_c.clone();
                        let inflight_i = inflight_c.clone();
                        let all_i = all_c.clone();
                        async move {
                            let reply =
                                handle_request_cancellable(&client_i, &item, cancel_rx).await;
                            if let Ok(mut all) = all_i.lock() {
                                all.remove(&token);
                            }
                            if let Some(k) = id_key
                                && let Ok(mut map) = inflight_i.lock()
                                && map.get(&k).is_some_and(|(t, _)| *t == token)
                            {
                                map.remove(&k);
                            }
                            reply
                        }
                    });
                let replies: Vec<Value> = futures_util::future::join_all(futs)
                    .await
                    .into_iter()
                    .flatten()
                    .collect();
                if !replies.is_empty() {
                    let _ = out_c.send(Value::Array(replies)).await;
                }
            });
            continue;
        }

        let id_key = parsed.get("id").map(Value::to_string);
        next_token = next_token.wrapping_add(1);
        let token = next_token;
        let (cancel_tx, cancel_rx) = watch::channel(false);

        // Register in `all_cancels` AND `inflight` BEFORE spawning so a fast
        // request cannot finish and attempt removal before insertion, and stdin
        // EOF / signals cancel every spawned task even without an `"id"`.
        if let Ok(mut all) = all_cancels.lock() {
            all.insert(token, cancel_tx.clone());
        }
        if let Some(ref k) = id_key
            && let Ok(mut map) = inflight.lock()
        {
            map.insert(k.clone(), (token, cancel_tx));
        }

        let client_c = client.clone();
        let out_c = out_tx.clone();
        let inflight_c = inflight.clone();
        let all_c = all_cancels.clone();
        let key_c = id_key;

        tasks.spawn(async move {
            let reply = handle_request_cancellable(&client_c, &parsed, cancel_rx).await;
            if let Ok(mut all) = all_c.lock() {
                all.remove(&token);
            }
            if let Some(k) = key_c
                && let Ok(mut map) = inflight_c.lock()
                && map.get(&k).is_some_and(|(t, _)| *t == token)
            {
                map.remove(&k);
            }
            if let Some(reply) = reply {
                let _ = out_c.send(reply).await;
            }
        });
    }

    // Stdin closed or SIGINT/SIGTERM/SIGHUP received: cancel ALL in-flight
    // requests (single and batched, with or without IDs), wait up to 5s for
    // cleanup HTTP calls (keeping signal handlers registered so a follow-up
    // signal cannot cut cleanup short), force-abort any still-hung tasks, and
    // bound the stdout writer flush so the process always exits promptly.
    if let Ok(mut map) = inflight.lock() {
        for (_, (_, cancel_tx)) in map.drain() {
            let _ = cancel_tx.send(true);
        }
    }
    if let Ok(mut all) = all_cancels.lock() {
        for (_, cancel_tx) in all.drain() {
            let _ = cancel_tx.send(true);
        }
    }
    if tokio::time::timeout(Duration::from_secs(5), async {
        while tasks.join_next().await.is_some() {}
    })
    .await
    .is_err()
    {
        tasks.shutdown().await;
    }

    drop(out_tx);
    let _ = tokio::time::timeout(Duration::from_secs(1), writer_done_rx).await;
    // Explicitly keep signal streams alive until cleanup has finished.
    drop((sigint, sigterm, sighup));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn handles_initialize_ping_notifications_batches_and_invalid_requests() -> Result<()> {
        let client = Client::new("http://127.0.0.1:1", "tok".into())?;

        let init = handle_request(
            &client,
            &json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
        )
        .await
        .expect("init reply");
        assert_eq!(init["result"]["serverInfo"]["name"], "husker-fleet");

        let list = handle_request(
            &client,
            &json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
        )
        .await
        .expect("tools reply");
        let tools = list["result"]["tools"].as_array().expect("tools array");
        assert!(tools.iter().any(|t| t["name"] == "sandbox_create"));
        assert!(tools.iter().any(|t| t["name"] == "sandbox_exec"));

        // Any id-less valid request is a notification and gets NO reply.
        assert!(
            handle_request(
                &client,
                &json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
            )
            .await
            .is_none()
        );
        assert!(
            handle_request(&client, &json!({"jsonrpc":"2.0","method":"ping"}))
                .await
                .is_none()
        );

        // Missing method with an id must return -32600 Invalid Request.
        let invalid = handle_request(&client, &json!({"jsonrpc":"2.0","id":7}))
            .await
            .expect("invalid reply");
        assert_eq!(invalid["id"], 7);
        assert_eq!(invalid["error"]["code"], -32600);

        // Invalid UUID on sandbox_show is rejected cleanly.
        let bad_id = handle_request(
            &client,
            &json!({
                "jsonrpc":"2.0",
                "id":8,
                "method":"tools/call",
                "params":{"name":"sandbox_show","arguments":{"id":"../etc/passwd"}}
            }),
        )
        .await
        .expect("bad id reply");
        assert_eq!(bad_id["result"]["isError"], true);

        // Batch support: 1 request + 1 notification -> 1-element array.
        let batch = handle_message(
            &client,
            &json!([
                {"jsonrpc":"2.0","id":10,"method":"ping"},
                {"jsonrpc":"2.0","method":"notifications/initialized"}
            ]),
        )
        .await
        .expect("batch reply");
        assert_eq!(batch.as_array().expect("array").len(), 1);
        assert_eq!(batch[0]["id"], 10);

        // Empty batch -> -32600.
        let empty_batch = handle_message(&client, &json!([]))
            .await
            .expect("empty batch error");
        assert_eq!(empty_batch["error"]["code"], -32600);
        Ok(())
    }
}
