//! The checks every agent request goes through, shared by the HTTP proxy
//! and the MCP gateway: lease, scope, leak guard, policy, human approval.

use anyhow::Result;
use std::collections::HashMap;
use std::time::Duration;

use crate::config::{Agent, Config};
use crate::guard::Guard;
use crate::policy::{Action, decide};
use crate::store::{Event, Lease, Store};
use crate::util::{now_ms, parse_duration_ms};

pub struct Gate {
    pub config: Config,
    pub store: Store,
    pub guard: Guard,
    pub secrets: HashMap<String, String>,
    pub http: reqwest::Client,
    approval_timeout_ms: i64,
}

/// Why a request was stopped. `decision` goes to the timeline,
/// `reason` goes back to the agent.
#[derive(Debug)]
pub struct Stop {
    pub status: u16,
    pub decision: &'static str,
    pub reason: String,
}

impl Stop {
    fn new(status: u16, decision: &'static str, reason: impl Into<String>) -> Stop {
        Stop {
            status,
            decision,
            reason: reason.into(),
        }
    }
}

impl Gate {
    pub fn new(config: Config) -> Result<Gate> {
        let secrets = config.resolve_secrets()?;
        let guard = Guard::new(&secrets, &config.leak_guard.extra_patterns)?;
        let store = Store::open(&config.database)?;
        let approval_timeout_ms = parse_duration_ms(&config.approval_timeout)?;
        Ok(Gate {
            config,
            store,
            guard,
            secrets,
            // Never follow redirects: a redirect to another host would carry the
            // real key in custom auth headers (like x-api-key) and skip the policy
            // check for the new URL. 3xx answers go back to the agent as they are.
            http: reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()?,
            approval_timeout_ms,
        })
    }

    pub fn agent(&self, name: &str) -> Option<&Agent> {
        self.config.agents.get(name)
    }

    /// Finds the lease for a token and checks it may use `scope`
    /// (an upstream or MCP server name).
    pub fn check_lease(
        &self,
        token: Option<&str>,
        scope: &str,
    ) -> std::result::Result<Lease, Stop> {
        let token =
            token.ok_or_else(|| Stop::new(401, "unauthorized", "missing tollbar lease token"))?;
        let lease = self
            .store
            .lease_by_token(token)
            .map_err(|e| Stop::new(500, "error", e.to_string()))?
            .ok_or_else(|| Stop::new(401, "unauthorized", "unknown lease token"))?;
        if lease.revoked_at.is_some() {
            return Err(Stop::new(401, "unauthorized", "lease was revoked"));
        }
        if lease.expires_at <= now_ms() {
            return Err(Stop::new(401, "unauthorized", "lease expired"));
        }
        if !lease.scopes.iter().any(|s| s == scope) {
            return Err(Stop::new(
                403,
                "out_of_scope",
                format!("lease does not cover '{scope}'"),
            ));
        }
        if self.agent(&lease.agent).is_none() {
            return Err(Stop::new(
                403,
                "denied",
                format!("agent '{}' is no longer configured", lease.agent),
            ));
        }
        Ok(lease)
    }

    /// Leak guard on outgoing data. In "warn" mode the leak is only noted.
    pub fn check_leak(&self, text: &str) -> std::result::Result<Option<String>, Stop> {
        if self.config.leak_guard.mode == "off" {
            return Ok(None);
        }
        match self.guard.find(text) {
            Some(what) if self.config.leak_guard.mode == "block" => Err(Stop::new(
                403,
                "leak_blocked",
                format!("blocked: request contains a {what}"),
            )),
            Some(what) => Ok(Some(format!("leak warning: {what}"))),
            None => Ok(None),
        }
    }

    /// Applies the agent's rules. Waits for a human when the rule says "approve".
    /// Returns a note for the timeline when allowed.
    pub async fn check_policy(
        &self,
        lease: &Lease,
        subject: &str,
        detail: &str,
    ) -> std::result::Result<String, Stop> {
        let agent = self.agent(&lease.agent).expect("checked in check_lease");
        let (action, why) = decide(agent, subject);
        match action {
            Action::Allow => Ok(why),
            Action::Deny => Err(Stop::new(403, "denied", format!("denied by {why}"))),
            Action::Approve => {
                if self.wait_for_approval(lease, subject, detail).await {
                    Ok(format!("approved by a human ({why})"))
                } else {
                    Err(Stop::new(
                        403,
                        "not_approved",
                        format!("needs human approval ({why}); it was denied or timed out"),
                    ))
                }
            }
        }
    }

    async fn wait_for_approval(&self, lease: &Lease, subject: &str, detail: &str) -> bool {
        let detail = self.guard.redact(&truncate(detail, 600));
        let approval = match self
            .store
            .create_approval(&lease.agent, &lease.id, subject, &detail)
        {
            Ok(a) => a,
            Err(_) => return false,
        };
        self.record(
            lease,
            "approval",
            subject,
            "approval_requested",
            0,
            &approval.id,
        );
        let message = format!(
            "tollbar: agent '{}' wants to {subject}\nTask: {}\nApprove: tollbar approve {}\nDashboard: {}",
            lease.agent,
            lease.task,
            approval.id,
            self.config.public_url()
        );
        self.notify(&message).await;

        let deadline = now_ms() + self.approval_timeout_ms;
        while now_ms() < deadline {
            tokio::time::sleep(Duration::from_millis(400)).await;
            if let Ok(Some(current)) = self.store.approval(&approval.id) {
                match current.status.as_str() {
                    "approved" => return true,
                    "denied" => return false,
                    _ => {}
                }
            }
        }
        let _ = self
            .store
            .decide_approval(&approval.id, "expired", "timeout");
        false
    }

    /// Sends a message to Slack, Discord or ntfy. Failures are ignored:
    /// the approval still waits in the dashboard and CLI.
    async fn notify(&self, text: &str) {
        let notify = &self.config.notify;
        if notify.url.is_empty() {
            return;
        }
        let request = match notify.kind.as_str() {
            "slack" => self
                .http
                .post(&notify.url)
                .json(&serde_json::json!({ "text": text })),
            "discord" => self
                .http
                .post(&notify.url)
                .json(&serde_json::json!({ "content": text })),
            "ntfy" => self
                .http
                .post(&notify.url)
                .header("Title", "tollbar approval needed")
                .body(text.to_string()),
            _ => return,
        };
        if let Err(e) = request.timeout(Duration::from_secs(5)).send().await {
            eprintln!("tollbar: notification failed: {e}");
        }
    }

    /// Writes one line to the activity timeline.
    pub fn record(
        &self,
        lease: &Lease,
        kind: &str,
        subject: &str,
        decision: &str,
        status: i64,
        detail: &str,
    ) {
        self.record_raw(
            &lease.agent,
            &lease.id,
            kind,
            subject,
            decision,
            status,
            detail,
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_raw(
        &self,
        agent: &str,
        lease_id: &str,
        kind: &str,
        subject: &str,
        decision: &str,
        status: i64,
        detail: &str,
    ) {
        let event = Event {
            agent: agent.to_string(),
            lease_id: lease_id.to_string(),
            kind: kind.to_string(),
            subject: subject.to_string(),
            decision: decision.to_string(),
            status,
            detail: self.guard.redact(detail),
            ..Default::default()
        };
        if let Err(e) = self.store.record(event) {
            eprintln!("tollbar: could not write timeline event: {e}");
        }
    }
}

/// Issues a lease for an agent. `ttl` defaults to (and may not exceed) the
/// agent's max_ttl. `only` narrows the scopes to some of the agent's upstreams
/// and MCP servers. Used by the CLI and the admin API.
pub fn mint_lease(
    config: &Config,
    store: &Store,
    agent_name: &str,
    ttl: Option<&str>,
    task: &str,
    only: &[String],
) -> Result<(Lease, String)> {
    let agent = config
        .agents
        .get(agent_name)
        .ok_or_else(|| anyhow::anyhow!("unknown agent '{agent_name}'"))?;
    let max_ttl = parse_duration_ms(&agent.max_ttl)?;
    let ttl_ms = match ttl {
        Some(t) => parse_duration_ms(t)?,
        None => max_ttl,
    };
    if ttl_ms > max_ttl {
        anyhow::bail!(
            "ttl is longer than agent '{agent_name}' max_ttl ({})",
            agent.max_ttl
        );
    }
    let allowed: Vec<String> = agent
        .upstreams
        .iter()
        .chain(agent.mcp.iter())
        .cloned()
        .collect();
    let scopes = if only.is_empty() {
        allowed
    } else {
        for scope in only {
            if !allowed.contains(scope) {
                anyhow::bail!("agent '{agent_name}' may not use '{scope}'");
            }
        }
        only.to_vec()
    };
    let (lease, token) = store.create_lease(agent_name, &scopes, task, ttl_ms)?;
    store.record(Event {
        agent: lease.agent.clone(),
        lease_id: lease.id.clone(),
        kind: "lease".into(),
        subject: format!("lease for {}", scopes.join(", ")),
        decision: "issued".into(),
        detail: format!("task: {task}; expires in {}s", ttl_ms / 1000),
        ..Default::default()
    })?;
    Ok((lease, token))
}

pub fn truncate(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        text.to_string()
    } else {
        let short: String = text.chars().take(max_chars).collect();
        format!("{short}…")
    }
}
