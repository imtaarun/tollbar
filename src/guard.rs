//! Leak guard: stops real keys from leaving through agent traffic,
//! and hides them if a service ever sends one back.

use anyhow::{Context, Result};
use regex::Regex;
use std::collections::HashMap;

/// Common key formats. Kept short on purpose: easy to read and to extend.
const BUILT_IN_PATTERNS: [(&str, &str); 9] = [
    ("anthropic key", r"sk-ant-[A-Za-z0-9_\-]{20,}"),
    ("openai key", r"sk-(?:proj-)?[A-Za-z0-9_\-]{20,}"),
    ("github token", r"gh[pousr]_[A-Za-z0-9]{36,}"),
    ("github token", r"github_pat_[A-Za-z0-9_]{40,}"),
    ("aws access key", r"AKIA[0-9A-Z]{16}"),
    ("slack token", r"xox[abprs]-[A-Za-z0-9\-]{10,}"),
    ("google api key", r"AIza[0-9A-Za-z_\-]{35}"),
    ("stripe key", r"[rs]k_live_[0-9A-Za-z]{24,}"),
    ("private key", r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
];

pub struct Guard {
    /// Real secret values by name. Values shorter than 8 characters are
    /// skipped to avoid false alarms.
    secrets: Vec<(String, String)>,
    patterns: Vec<(String, Regex)>,
}

impl Guard {
    pub fn new(secrets: &HashMap<String, String>, extra_patterns: &[String]) -> Result<Guard> {
        let mut patterns = Vec::new();
        for (name, pattern) in BUILT_IN_PATTERNS {
            patterns.push((name.to_string(), Regex::new(pattern).unwrap()));
        }
        for pattern in extra_patterns {
            let regex = Regex::new(pattern)
                .with_context(|| format!("bad leak_guard pattern '{pattern}'"))?;
            patterns.push(("custom pattern".to_string(), regex));
        }
        let secrets = secrets
            .iter()
            .filter(|(_, value)| value.len() >= 8)
            .map(|(name, value)| (name.clone(), value.clone()))
            .collect();
        Ok(Guard { secrets, patterns })
    }

    /// Returns a description of the first secret found, if any.
    pub fn find(&self, text: &str) -> Option<String> {
        for (name, value) in &self.secrets {
            if text.contains(value.as_str()) {
                return Some(format!("real secret '{name}'"));
            }
        }
        for (name, regex) in &self.patterns {
            if regex.is_match(text) {
                return Some(name.clone());
            }
        }
        None
    }

    /// Replaces every secret in the text with a [REDACTED] marker.
    pub fn redact(&self, text: &str) -> String {
        let mut out = text.to_string();
        for (name, value) in &self.secrets {
            if out.contains(value.as_str()) {
                out = out.replace(value.as_str(), &format!("[REDACTED:{name}]"));
            }
        }
        for (name, regex) in &self.patterns {
            out = regex
                .replace_all(&out, format!("[REDACTED:{name}]"))
                .into_owned();
        }
        out
    }

    /// Redacts a chunk of a response body. Non-UTF-8 chunks (images,
    /// archives) pass through unchanged.
    pub fn redact_bytes(&self, chunk: bytes::Bytes) -> bytes::Bytes {
        match std::str::from_utf8(&chunk) {
            Ok(text) if self.find(text).is_some() => bytes::Bytes::from(self.redact(text)),
            _ => chunk,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn guard() -> Guard {
        let mut secrets = HashMap::new();
        secrets.insert("github".to_string(), "real-github-secret-123".to_string());
        secrets.insert("tiny".to_string(), "abc".to_string());
        Guard::new(&secrets, &["acme_[a-z0-9]{8}".to_string()]).unwrap()
    }

    #[test]
    fn finds_real_and_pattern_secrets() {
        let g = guard();
        assert_eq!(
            g.find("token=real-github-secret-123").unwrap(),
            "real secret 'github'"
        );
        assert_eq!(
            g.find("use AKIAABCDEFGHIJKLMNOP please").unwrap(),
            "aws access key"
        );
        assert_eq!(g.find("key acme_12345678").unwrap(), "custom pattern");
        assert!(
            g.find("abc is not a secret, and neither is this sentence")
                .is_none()
        );
    }

    #[test]
    fn redacts() {
        let g = guard();
        let out = g.redact("a real-github-secret-123 b sk-ant-aaaaaaaaaaaaaaaaaaaaaaaa c");
        assert_eq!(out, "a [REDACTED:github] b [REDACTED:anthropic key] c");
    }
}
