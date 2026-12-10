use anyhow::{Context, Result, bail};
use serde::Deserialize;
use std::collections::{BTreeMap, HashMap};
use std::path::Path;

use crate::util::parse_duration_ms;

/// The whole tollbar.toml file.
#[derive(Debug, Deserialize)]
pub struct Config {
    #[serde(default = "default_database")]
    pub database: String,
    #[serde(default = "default_listen")]
    pub listen: String,
    /// Address agents use to reach tollbar. Defaults to http://{listen}.
    pub public_url: Option<String>,
    /// Name of the environment variable that holds the admin token.
    #[serde(default = "default_admin_token_env")]
    pub admin_token_env: String,
    #[serde(default = "default_approval_timeout")]
    pub approval_timeout: String,
    #[serde(default)]
    pub leak_guard: LeakGuardConfig,
    #[serde(default)]
    pub notify: NotifyConfig,
    #[serde(default)]
    pub secrets: BTreeMap<String, SecretSource>,
    #[serde(default)]
    pub upstreams: BTreeMap<String, Upstream>,
    #[serde(default)]
    pub mcp: BTreeMap<String, McpServer>,
    #[serde(default)]
    pub agents: BTreeMap<String, Agent>,
}

#[derive(Debug, Deserialize)]
pub struct LeakGuardConfig {
    /// "block", "warn" or "off".
    #[serde(default = "default_guard_mode")]
    pub mode: String,
    /// Extra regular expressions to treat as secrets.
    #[serde(default)]
    pub extra_patterns: Vec<String>,
}

impl Default for LeakGuardConfig {
    fn default() -> Self {
        LeakGuardConfig {
            mode: default_guard_mode(),
            extra_patterns: vec![],
        }
    }
}

#[derive(Debug, Deserialize, Default)]
pub struct NotifyConfig {
    /// "slack", "discord", "ntfy" or "none".
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub url: String,
}

/// Where a real secret comes from. Exactly one of the fields is set.
#[derive(Debug, Deserialize)]
pub struct SecretSource {
    pub env: Option<String>,
    pub file: Option<String>,
    /// Inline value. Only for local testing; never commit a real key.
    pub value: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct Upstream {
    pub url: String,
    /// Name of the secret (from [secrets]) to inject.
    pub secret: String,
    #[serde(default = "default_auth_header")]
    pub auth_header: String,
    /// How the header value is built. {secret} is replaced with the real key.
    #[serde(default = "default_auth_format")]
    pub auth_format: String,
    /// Env vars `tollbar run` gives the agent. {token} is the lease token,
    /// {base} is tollbar's URL for this upstream.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize)]
pub struct McpServer {
    pub command: Vec<String>,
    /// Env vars for the real MCP server: env var name -> secret name.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize)]
pub struct Agent {
    #[serde(default = "default_max_ttl")]
    pub max_ttl: String,
    #[serde(default)]
    pub upstreams: Vec<String>,
    #[serde(default)]
    pub mcp: Vec<String>,
    /// What happens when no rule matches: "allow", "deny" or "approve".
    #[serde(default = "default_action")]
    pub default: String,
    #[serde(default)]
    pub rules: Vec<Rule>,
}

#[derive(Debug, Deserialize)]
pub struct Rule {
    /// "METHOD /upstream/path" for HTTP, "tool:server/tool_name" for MCP. `*` is a wildcard.
    #[serde(rename = "match")]
    pub pattern: String,
    pub action: String,
}

fn default_database() -> String {
    "tollbar.db".into()
}
fn default_listen() -> String {
    "127.0.0.1:7878".into()
}
fn default_admin_token_env() -> String {
    "TOLLBAR_ADMIN_TOKEN".into()
}
fn default_approval_timeout() -> String {
    "2m".into()
}
fn default_guard_mode() -> String {
    "block".into()
}
fn default_auth_header() -> String {
    "authorization".into()
}
fn default_auth_format() -> String {
    "Bearer {secret}".into()
}
fn default_max_ttl() -> String {
    "1h".into()
}
fn default_action() -> String {
    "allow".into()
}

const ACTIONS: [&str; 3] = ["allow", "deny", "approve"];

impl Config {
    pub fn load(path: &Path) -> Result<Config> {
        let text = std::fs::read_to_string(path).with_context(|| {
            format!(
                "could not read {} (run `tollbar init` to create one)",
                path.display()
            )
        })?;
        let config: Config =
            toml::from_str(&text).with_context(|| format!("invalid {}", path.display()))?;
        config.check()?;
        Ok(config)
    }

    /// Catches typos early so a bad config never fails open.
    fn check(&self) -> Result<()> {
        parse_duration_ms(&self.approval_timeout)?;
        if !["block", "warn", "off"].contains(&self.leak_guard.mode.as_str()) {
            bail!("leak_guard.mode must be block, warn or off");
        }
        for (name, upstream) in &self.upstreams {
            if !self.secrets.contains_key(&upstream.secret) {
                bail!(
                    "upstream '{name}' uses unknown secret '{}'",
                    upstream.secret
                );
            }
        }
        for (name, server) in &self.mcp {
            if server.command.is_empty() {
                bail!("mcp server '{name}' needs a command");
            }
            for secret in server.env.values() {
                if !self.secrets.contains_key(secret) {
                    bail!("mcp server '{name}' uses unknown secret '{secret}'");
                }
            }
        }
        for (name, agent) in &self.agents {
            parse_duration_ms(&agent.max_ttl)?;
            if !ACTIONS.contains(&agent.default.as_str()) {
                bail!("agent '{name}': default must be allow, deny or approve");
            }
            for rule in &agent.rules {
                if !ACTIONS.contains(&rule.action.as_str()) {
                    bail!(
                        "agent '{name}': rule '{}' has unknown action '{}'",
                        rule.pattern,
                        rule.action
                    );
                }
            }
            for upstream in &agent.upstreams {
                if !self.upstreams.contains_key(upstream) {
                    bail!("agent '{name}' uses unknown upstream '{upstream}'");
                }
            }
            for server in &agent.mcp {
                if !self.mcp.contains_key(server) {
                    bail!("agent '{name}' uses unknown mcp server '{server}'");
                }
            }
        }
        Ok(())
    }

    /// Reads every real secret. Fails if any is missing.
    pub fn resolve_secrets(&self) -> Result<HashMap<String, String>> {
        let mut out = HashMap::new();
        for (name, source) in &self.secrets {
            let value = if let Some(var) = &source.env {
                std::env::var(var)
                    .with_context(|| format!("secret '{name}': env var {var} is not set"))?
            } else if let Some(file) = &source.file {
                std::fs::read_to_string(file)
                    .with_context(|| format!("secret '{name}': could not read {file}"))?
                    .trim()
                    .to_string()
            } else if let Some(value) = &source.value {
                value.clone()
            } else {
                bail!("secret '{name}' needs env, file or value");
            };
            if value.is_empty() {
                bail!("secret '{name}' is empty");
            }
            out.insert(name.clone(), value);
        }
        Ok(out)
    }

    pub fn public_url(&self) -> String {
        self.public_url
            .clone()
            .unwrap_or_else(|| format!("http://{}", self.listen))
            .trim_end_matches('/')
            .to_string()
    }

    pub fn admin_token(&self) -> Option<String> {
        std::env::var(&self.admin_token_env)
            .ok()
            .filter(|t| !t.is_empty())
    }
}

/// Starter config written by `tollbar init`.
pub const EXAMPLE: &str = r#"# tollbar.toml: who may reach what, and how.
# Docs: https://github.com/imtaarun/tollbar

database = "tollbar.db"
listen = "127.0.0.1:7878"
# Admin token for the dashboard and the approve/deny API is read from this env var.
admin_token_env = "TOLLBAR_ADMIN_TOKEN"
# How long a risky request waits for a human before it is denied.
approval_timeout = "2m"

[leak_guard]
mode = "block"          # block | warn | off
extra_patterns = []     # your own regexes, e.g. ["acme_[a-z0-9]{32}"]

[notify]
kind = "none"           # slack | discord | ntfy | none
url = ""                # e.g. https://ntfy.sh/your-private-topic

# Real keys live here and never reach the agent.
[secrets]
github = { env = "GITHUB_PAT" }
openai = { env = "OPENAI_API_KEY" }

[upstreams.github]
url = "https://api.github.com"
secret = "github"
env = { GITHUB_API_URL = "{base}", GITHUB_TOKEN = "{token}" }

[upstreams.openai]
url = "https://api.openai.com"
secret = "openai"
env = { OPENAI_BASE_URL = "{base}/v1", OPENAI_API_KEY = "{token}" }

[mcp.github]
command = ["npx", "-y", "@modelcontextprotocol/server-github"]
env = { GITHUB_PERSONAL_ACCESS_TOKEN = "github" }

[agents.triage-bot]
max_ttl = "30m"
upstreams = ["github", "openai"]
mcp = ["github"]
default = "allow"
rules = [
  { match = "DELETE *", action = "deny" },
  { match = "PUT /github/repos/*/collaborators/*", action = "deny" },
  { match = "POST /github/repos/*/issues*", action = "approve" },
  { match = "tool:github/delete_*", action = "deny" },
  { match = "tool:github/create_pull_request", action = "approve" },
]
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn example_config_is_valid() {
        let config: Config = toml::from_str(EXAMPLE).unwrap();
        config.check().unwrap();
        assert_eq!(config.agents["triage-bot"].rules.len(), 5);
    }
}
