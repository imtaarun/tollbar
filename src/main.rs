mod config;
mod gate;
mod guard;
mod mcp;
mod policy;
mod proxy;
mod store;
mod util;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use std::path::PathBuf;
use std::sync::Arc;

use config::Config;
use gate::{Gate, mint_lease};
use store::{Event, Store};

#[derive(Parser)]
#[command(
    name = "tollbar",
    version,
    about = "Credential broker for AI agents: short-lived tokens, human approval, activity timeline, leak guard."
)]
struct Cli {
    /// Path to the config file.
    #[arg(
        long,
        short,
        global = true,
        env = "TOLLBAR_CONFIG",
        default_value = "tollbar.toml"
    )]
    config: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Write a starter tollbar.toml.
    Init {
        #[arg(long)]
        force: bool,
    },
    /// Run the proxy, admin API and dashboard.
    Serve,
    /// Issue a short-lived lease token for an agent.
    Lease {
        #[arg(long)]
        agent: String,
        /// e.g. 15m, 1h. Defaults to the agent's max_ttl.
        #[arg(long)]
        ttl: Option<String>,
        /// What the agent is doing. Shown in the timeline and approvals.
        #[arg(long, default_value = "")]
        task: String,
        /// Limit the lease to some upstreams or MCP servers (repeatable).
        #[arg(long)]
        only: Vec<String>,
    },
    /// Run a command with a fresh lease in its environment, revoked when it exits.
    Run {
        #[arg(long)]
        agent: String,
        #[arg(long)]
        ttl: Option<String>,
        #[arg(long, default_value = "")]
        task: String,
        #[arg(long)]
        only: Vec<String>,
        /// The command to run, after `--`.
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Guard an MCP server over stdio (point your MCP client at this).
    Mcp {
        #[arg(long)]
        agent: String,
        #[arg(long)]
        server: String,
        #[arg(long)]
        ttl: Option<String>,
    },
    /// List requests waiting for a human.
    Approvals,
    /// Approve a waiting request.
    Approve { id: String },
    /// Deny a waiting request.
    Deny { id: String },
    /// Show the activity timeline.
    Log {
        #[arg(long, default_value_t = 50)]
        limit: i64,
        #[arg(long)]
        agent: Option<String>,
    },
    /// Revoke a lease right away.
    Revoke { lease_id: String },
    /// Check that the timeline was not edited or deleted.
    Verify,
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    match run(cli).await {
        Ok(code) => std::process::exit(code),
        Err(e) => {
            eprintln!("tollbar: {e:#}");
            std::process::exit(1);
        }
    }
}

async fn run(cli: Cli) -> Result<i32> {
    if let Command::Init { force } = cli.command {
        return init(&cli.config, force);
    }
    let config = Config::load(&cli.config)?;

    match cli.command {
        Command::Init { .. } => unreachable!(),
        Command::Serve => {
            let listen = config.listen.clone();
            if config.admin_token().is_none() {
                eprintln!(
                    "tollbar: {} is not set, so the dashboard and admin API are locked.",
                    config.admin_token_env
                );
            }
            let gate = Arc::new(Gate::new(config)?);
            let listener = tokio::net::TcpListener::bind(&listen)
                .await
                .with_context(|| format!("could not listen on {listen}"))?;
            eprintln!("tollbar: listening on http://{listen}  (dashboard at /)");
            axum::serve(listener, proxy::router(gate)).await?;
            Ok(0)
        }
        Command::Lease {
            agent,
            ttl,
            task,
            only,
        } => {
            let store = Store::open(&config.database)?;
            let (lease, token) = mint_lease(&config, &store, &agent, ttl.as_deref(), &task, &only)?;
            eprintln!(
                "lease {} for '{}' covering {} (expires {})",
                lease.id,
                lease.agent,
                lease.scopes.join(", "),
                when(lease.expires_at)
            );
            println!("{token}");
            Ok(0)
        }
        Command::Run {
            agent,
            ttl,
            task,
            only,
            command,
        } => {
            let store = Store::open(&config.database)?;
            let (lease, token) = mint_lease(&config, &store, &agent, ttl.as_deref(), &task, &only)?;
            let base = config.public_url();
            let mut child = std::process::Command::new(&command[0]);
            child
                .args(&command[1..])
                .env("TOLLBAR_TOKEN", &token)
                .env("TOLLBAR_URL", &base);
            for scope in &lease.scopes {
                if let Some(upstream) = config.upstreams.get(scope) {
                    for (var, template) in &upstream.env {
                        let value = template
                            .replace("{token}", &token)
                            .replace("{base}", &format!("{base}/u/{scope}"));
                        child.env(var, value);
                    }
                }
            }
            eprintln!(
                "tollbar: running with lease {} ({})",
                lease.id,
                lease.scopes.join(", ")
            );
            let status = child
                .status()
                .with_context(|| format!("could not start {}", command[0]))?;
            store.revoke_lease(&lease.id)?;
            store.record(Event {
                agent: lease.agent.clone(),
                lease_id: lease.id.clone(),
                kind: "lease".into(),
                subject: "run finished".into(),
                decision: "revoked".into(),
                detail: format!("exit code {}", status.code().unwrap_or(-1)),
                ..Default::default()
            })?;
            Ok(status.code().unwrap_or(1))
        }
        Command::Mcp { agent, server, ttl } => {
            let gate = Arc::new(Gate::new(config)?);
            mcp::run(gate, &agent, &server, ttl.as_deref()).await
        }
        Command::Approvals => {
            let store = Store::open(&config.database)?;
            let list = store.list_approvals(true, 100)?;
            if list.is_empty() {
                println!("Nothing is waiting for approval.");
            }
            for a in list {
                println!(
                    "{}  {}  {} wants to {}",
                    a.id,
                    when(a.created_at),
                    a.agent,
                    a.subject
                );
                if !a.detail.is_empty() {
                    println!("    {}", gate::truncate(&a.detail.replace('\n', " "), 200));
                }
            }
            Ok(0)
        }
        Command::Approve { id } => decide(&config, &id, "approved"),
        Command::Deny { id } => decide(&config, &id, "denied"),
        Command::Log { limit, agent } => {
            let store = Store::open(&config.database)?;
            let mut events = store.list_events(limit, agent.as_deref())?;
            events.reverse();
            for e in events {
                let status = if e.status > 0 {
                    e.status.to_string()
                } else {
                    "-".into()
                };
                println!(
                    "{}  {:<14} {:<18} {:<4} {}  ({})",
                    when(e.ts),
                    e.agent,
                    e.decision,
                    status,
                    e.subject,
                    e.detail
                );
            }
            Ok(0)
        }
        Command::Revoke { lease_id } => {
            let store = Store::open(&config.database)?;
            if !store.revoke_lease(&lease_id)? {
                bail!("no active lease with id {lease_id}");
            }
            let lease = store.lease_by_id(&lease_id)?.unwrap();
            store.record(Event {
                agent: lease.agent,
                lease_id: lease.id,
                kind: "lease".into(),
                subject: "lease revoked".into(),
                decision: "revoked".into(),
                detail: "by cli".into(),
                ..Default::default()
            })?;
            println!("Revoked {lease_id}.");
            Ok(0)
        }
        Command::Verify => {
            let store = Store::open(&config.database)?;
            match store.verify_chain()? {
                Ok(count) => {
                    println!("OK: {count} events, nothing edited or deleted.");
                    Ok(0)
                }
                Err(seq) => {
                    println!("BROKEN: the timeline was changed at event {seq}.");
                    Ok(2)
                }
            }
        }
    }
}

fn init(path: &PathBuf, force: bool) -> Result<i32> {
    if path.exists() && !force {
        bail!(
            "{} already exists (use --force to overwrite)",
            path.display()
        );
    }
    std::fs::write(path, config::EXAMPLE)?;
    println!("Wrote {}.", path.display());
    println!("Next:");
    println!("  export TOLLBAR_ADMIN_TOKEN={}", util::random_hex(24));
    println!("  export GITHUB_PAT=...  OPENAI_API_KEY=...   # real keys stay with tollbar");
    println!("  tollbar serve");
    Ok(0)
}

fn decide(config: &Config, id: &str, status: &str) -> Result<i32> {
    let store = Store::open(&config.database)?;
    if !store.decide_approval(id, status, "cli")? {
        bail!("{id} is not waiting for approval");
    }
    let a = store.approval(id)?.unwrap();
    store.record(Event {
        agent: a.agent,
        lease_id: a.lease_id,
        kind: "approval".into(),
        subject: a.subject.clone(),
        decision: status.into(),
        detail: format!("{id} by cli"),
        ..Default::default()
    })?;
    println!("{id}: {status} ({}).", a.subject);
    Ok(0)
}

fn when(ms: i64) -> String {
    chrono::DateTime::from_timestamp_millis(ms)
        .map(|t| {
            t.with_timezone(&chrono::Local)
                .format("%Y-%m-%d %H:%M:%S")
                .to_string()
        })
        .unwrap_or_default()
}
