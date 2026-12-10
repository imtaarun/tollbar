use crate::config::Agent;
use crate::util::glob_match;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Allow,
    Deny,
    Approve,
}

impl Action {
    fn parse(text: &str) -> Action {
        match text {
            "allow" => Action::Allow,
            "approve" => Action::Approve,
            // Config is checked on load; anything unknown fails closed.
            _ => Action::Deny,
        }
    }
}

/// HTTP subject: "POST /github/repos/a/b/issues".
pub fn http_subject(method: &str, upstream: &str, path: &str) -> String {
    let path = path.trim_start_matches('/');
    format!("{} /{upstream}/{path}", method.to_uppercase())
}

/// MCP subject: "tool:github/create_issue".
pub fn tool_subject(server: &str, tool: &str) -> String {
    format!("tool:{server}/{tool}")
}

/// First matching rule wins; otherwise the agent's default.
/// Returns the action and the rule that decided it (for the timeline).
pub fn decide(agent: &Agent, subject: &str) -> (Action, String) {
    for rule in &agent.rules {
        if glob_match(&rule.pattern, subject) {
            return (
                Action::parse(&rule.action),
                format!("rule '{}'", rule.pattern),
            );
        }
    }
    (Action::parse(&agent.default), "default".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Rule;

    fn agent(default: &str, rules: &[(&str, &str)]) -> Agent {
        Agent {
            max_ttl: "1h".into(),
            upstreams: vec![],
            mcp: vec![],
            default: default.into(),
            rules: rules
                .iter()
                .map(|(p, a)| Rule {
                    pattern: p.to_string(),
                    action: a.to_string(),
                })
                .collect(),
        }
    }

    #[test]
    fn first_match_wins() {
        let a = agent(
            "allow",
            &[
                ("DELETE *", "deny"),
                ("POST /github/repos/*/issues", "approve"),
            ],
        );
        assert_eq!(
            decide(&a, &http_subject("delete", "github", "/repos/a/b")).0,
            Action::Deny
        );
        assert_eq!(
            decide(&a, &http_subject("POST", "github", "repos/a/b/issues")).0,
            Action::Approve
        );
        assert_eq!(
            decide(&a, &http_subject("GET", "github", "/user")).0,
            Action::Allow
        );
    }

    #[test]
    fn default_deny_and_tools() {
        let a = agent("deny", &[("tool:github/get_*", "allow")]);
        assert_eq!(
            decide(&a, &tool_subject("github", "get_issue")).0,
            Action::Allow
        );
        assert_eq!(
            decide(&a, &tool_subject("github", "delete_repo")).0,
            Action::Deny
        );
    }
}
