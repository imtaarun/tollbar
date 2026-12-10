# tollbar

**A free, open-source credential broker for AI agents.**

AI agents now call GitHub, OpenAI, Slack, databases and more. Most of them do it with long-lived API keys pasted into `.env` files, keys that can do far more than the task needs, never expire, and leave no record of what the agent actually did.

tollbar sits between your agents and the services they call:

- **Short-lived scoped tokens.** Agents never hold a real key. They get a `tb_...` lease token that works only for the services you list and dies after minutes. tollbar swaps in the real key on the way out.
- **Human approval for risky actions.** Deleting data, opening issues, changing access: you decide which actions pause and wait for a person. Approve from the dashboard, the CLI, or a Slack, Discord or ntfy (phone) notification.
- **Activity timeline.** Every request and tool call is recorded: which agent, which task, what it tried, and what was allowed or blocked. The history is hash-chained, so `tollbar verify` tells you if anyone edited it.
- **Leak guard.** Blocks real keys and common key formats (OpenAI, Anthropic, GitHub, AWS, Slack, Stripe, private keys) from leaving in prompts or tool arguments, and redacts any key a service sends back.

It is one small Rust binary with a SQLite file. No cloud and no account.

## Works with any agent

tollbar speaks the protocols agents already use, so there is no SDK to adopt:

| How your agent connects | What you do |
|---|---|
| **HTTP API with an API key** (OpenAI, Anthropic, GitHub, most SDKs in Python, TypeScript, Java, Go) | Point the SDK's base URL at `http://127.0.0.1:7878/u/<upstream>` and use the lease token as the API key |
| **MCP** (Claude Desktop, Claude Code, Cursor, VS Code, agent frameworks) | Use `tollbar mcp --agent X --server Y` as the server command |
| **Any script or CLI** | `tollbar run --agent X -- python agent.py` sets the env vars, then revokes the lease when it exits |
| **Your own app or orchestrator** | `POST /v1/leases` to mint a token per task |

## Quick start

```bash
cargo install --path .           # or build with: cargo build --release
tollbar init                     # writes tollbar.toml with examples
export TOLLBAR_ADMIN_TOKEN=...   # printed by init
export GITHUB_PAT=... OPENAI_API_KEY=...   # real keys stay with tollbar
tollbar serve                    # proxy + dashboard on http://127.0.0.1:7878
```

Run an agent with a 30-minute lease:

```bash
tollbar run --agent triage-bot --task "triage new issues" -- python my_agent.py
```

Inside the agent, ordinary SDK code just works, because `tollbar run` sets `OPENAI_BASE_URL` and `OPENAI_API_KEY`:

```python
from openai import OpenAI
client = OpenAI()   # talks to tollbar, holds only a short-lived lease token
```

Or wire an MCP server through tollbar (Claude Desktop `claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "github": { "command": "tollbar", "args": ["mcp", "--agent", "triage-bot", "--server", "github", "-c", "/path/to/tollbar.toml"] }
  }
}
```

## Rules

Rules live per agent in `tollbar.toml`. The first match wins; `*` matches anything.

```toml
[agents.triage-bot]
max_ttl = "30m"
upstreams = ["github", "openai"]
mcp = ["github"]
default = "allow"          # allow | deny | approve when no rule matches
rules = [
  { match = "DELETE *", action = "deny" },
  { match = "POST /github/repos/*/issues*", action = "approve" },
  { match = "tool:github/delete_*", action = "deny" },
  { match = "tool:github/create_pull_request", action = "approve" },
]
```

HTTP requests are matched as `METHOD /upstream/path`, and MCP tool calls as `tool:server/tool_name`.

## Commands

```
tollbar serve                 proxy, admin API and dashboard
tollbar lease  --agent X      print a lease token (for remote agents)
tollbar run    --agent X -- … run a command with a lease, revoke on exit
tollbar mcp    --agent X --server Y   guard an MCP server over stdio
tollbar approvals | approve ID | deny ID
tollbar log [--agent X]       activity timeline
tollbar revoke LEASE_ID       cut an agent off right away
tollbar verify                check the timeline was not edited
```

## Testing

```bash
cargo test                # unit tests
scripts/e2e.sh            # runs the real binary against a fake API and fake MCP server
```

## Status

Early (v0.1). Designed in the spirit of the IETF [Credential Broker for Agents](https://datatracker.ietf.org/doc/draft-hartman-credential-broker-4-agents/) draft and the OWASP Top 10 for Agentic Applications. See `CLAUDE.md` for the roadmap.

## License

Apache-2.0
