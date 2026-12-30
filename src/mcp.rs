//! MCP gateway over stdio. An MCP client (Claude Desktop, Cursor, VS Code,
//! an agent framework) starts `tollbar mcp` instead of the real server.
//! tollbar starts the real server with the real keys, sits in the middle,
//! and checks every `tools/call` before it reaches the server.
//! The client and the model never see the keys.

use anyhow::{Context, Result};
use serde_json::{Value, json};
use std::process::Stdio;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;
use tokio::sync::mpsc;

use crate::gate::{Gate, Stop, mint_lease};
use crate::policy::tool_subject;

pub async fn run(
    gate: Arc<Gate>,
    agent: &str,
    server_name: &str,
    ttl: Option<&str>,
) -> Result<i32> {
    let server = gate
        .config
        .mcp
        .get(server_name)
        .with_context(|| format!("unknown mcp server '{server_name}'"))?;

    // One lease per session, limited to this server, revoked when the session ends.
    let task = format!("mcp session: {server_name}");
    let (lease, token) = mint_lease(
        &gate.config,
        &gate.store,
        agent,
        ttl,
        &task,
        &[server_name.to_string()],
    )?;

    let mut command = Command::new(&server.command[0]);
    command.args(&server.command[1..]);
    for (var, secret) in &server.env {
        command.env(var, &gate.secrets[secret]);
    }
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .with_context(|| format!("could not start mcp server '{server_name}'"))?;
    eprintln!(
        "tollbar: guarding mcp server '{server_name}' for agent '{agent}' (lease {})",
        lease.id
    );

    let (to_child, mut child_rx) = mpsc::channel::<String>(64);
    let (to_client, mut client_rx) = mpsc::channel::<String>(64);

    // Writer: messages for the real server.
    let mut child_stdin = child.stdin.take().unwrap();
    let child_writer = tokio::spawn(async move {
        while let Some(line) = child_rx.recv().await {
            if child_stdin
                .write_all(format!("{line}\n").as_bytes())
                .await
                .is_err()
            {
                break;
            }
            let _ = child_stdin.flush().await;
        }
    });

    // Writer: messages for the client (our stdout).
    let client_writer = tokio::spawn(async move {
        let mut stdout = tokio::io::stdout();
        while let Some(line) = client_rx.recv().await {
            if stdout
                .write_all(format!("{line}\n").as_bytes())
                .await
                .is_err()
            {
                break;
            }
            let _ = stdout.flush().await;
        }
    });

    // Reader: real server -> client, with secrets hidden.
    let child_stdout = child.stdout.take().unwrap();
    let redact_gate = gate.clone();
    let redact_tx = to_client.clone();
    tokio::spawn(async move {
        let mut lines = BufReader::new(child_stdout).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            if redact_tx
                .send(redact_gate.guard.redact(&line))
                .await
                .is_err()
            {
                break;
            }
        }
    });

    // Reader: client -> real server, checking tool calls.
    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    while let Some(line) = lines.next_line().await? {
        if line.trim().is_empty() {
            continue;
        }
        // Only single JSON-RPC messages are passed on. A batch (a JSON array) or
        // anything unparsable is refused, so nothing reaches the server unchecked.
        let message: Value = match serde_json::from_str(&line) {
            Ok(m @ Value::Object(_)) => m,
            _ => {
                let _ = to_client.send(batch_error()).await;
                continue;
            }
        };
        if message["method"] == "tools/call" {
            let (gate, token, server_name) = (gate.clone(), token.clone(), server_name.to_string());
            let (to_child, to_client) = (to_child.clone(), to_client.clone());
            tokio::spawn(async move {
                match check_tool_call(&gate, &token, &server_name, &message).await {
                    Ok(()) => {
                        let _ = to_child.send(line).await;
                    }
                    Err(stop) => {
                        let _ = to_client
                            .send(tool_error(&message["id"], &stop.reason))
                            .await;
                    }
                }
            });
        } else {
            let _ = to_child.send(line).await;
        }
    }

    // Client closed the session: stop the server and end the lease.
    drop(to_child);
    let _ = child_writer.await;
    let status = child.wait().await?;
    gate.store.revoke_lease(&lease.id)?;
    gate.record(
        &lease,
        "lease",
        "mcp session ended",
        "revoked",
        0,
        "session closed",
    );
    drop(to_client);
    let _ = client_writer.await;
    Ok(status.code().unwrap_or(0))
}

async fn check_tool_call(
    gate: &Gate,
    token: &str,
    server: &str,
    message: &Value,
) -> std::result::Result<(), Stop> {
    let tool = message["params"]["name"].as_str().unwrap_or("unknown");
    let arguments = message["params"]["arguments"].to_string();
    let subject = tool_subject(server, tool);

    // The lease is checked on every call, so revoking it in the dashboard
    // cuts the agent off immediately.
    let lease = gate.check_lease(Some(token), server).inspect_err(|stop| {
        gate.record_raw(
            "unknown",
            "",
            "mcp",
            &subject,
            stop.decision,
            0,
            &stop.reason,
        );
    })?;
    let leak_note = gate.check_leak(&arguments).inspect_err(|stop| {
        gate.record(&lease, "mcp", &subject, stop.decision, 0, &stop.reason);
    })?;
    let why = gate
        .check_policy(&lease, &subject, &arguments)
        .await
        .inspect_err(|stop| {
            gate.record(&lease, "mcp", &subject, stop.decision, 0, &stop.reason);
        })?;
    let detail = match leak_note {
        Some(note) => format!("{why}; {note}"),
        None => why,
    };
    gate.record(&lease, "mcp", &subject, "allowed", 0, &detail);
    Ok(())
}

/// JSON-RPC "invalid request" for batches and lines that are not one message.
fn batch_error() -> String {
    json!({
        "jsonrpc": "2.0",
        "id": null,
        "error": { "code": -32600, "message": "tollbar: send one JSON-RPC message per line; batches are not supported" }
    })
    .to_string()
}

/// A tool error the model can read, as the MCP spec describes.
fn tool_error(id: &Value, reason: &str) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": { "content": [{ "type": "text", "text": format!("tollbar: {reason}") }], "isError": true }
    })
    .to_string()
}
