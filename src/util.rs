use anyhow::{Result, bail};
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};

/// Milliseconds since the Unix epoch.
pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// Random hex string made from `bytes` random bytes.
pub fn random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    rand::thread_rng().fill_bytes(&mut buf);
    hex::encode(buf)
}

/// Parses "30s", "15m", "2h" or "1d" into milliseconds.
pub fn parse_duration_ms(text: &str) -> Result<i64> {
    let text = text.trim();
    if text.len() < 2 {
        bail!("invalid duration '{text}', use something like 30s, 15m, 2h or 1d");
    }
    let (number, unit) = text.split_at(text.len() - 1);
    let number: i64 = match number.parse() {
        Ok(n) if n > 0 => n,
        _ => bail!("invalid duration '{text}', use something like 30s, 15m, 2h or 1d"),
    };
    let unit_ms = match unit {
        "s" => 1_000,
        "m" => 60_000,
        "h" => 3_600_000,
        "d" => 86_400_000,
        _ => bail!("invalid duration '{text}', use something like 30s, 15m, 2h or 1d"),
    };
    Ok(number * unit_ms)
}

/// Simple wildcard match where `*` matches any run of characters (including '/').
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0, 0);
    let mut star: Option<usize> = None;
    let mut star_ti = 0;
    while ti < t.len() {
        if pi < p.len() && (p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations() {
        assert_eq!(parse_duration_ms("30s").unwrap(), 30_000);
        assert_eq!(parse_duration_ms("15m").unwrap(), 900_000);
        assert_eq!(parse_duration_ms("2h").unwrap(), 7_200_000);
        assert!(parse_duration_ms("10").is_err());
        assert!(parse_duration_ms("-5m").is_err());
    }

    #[test]
    fn globs() {
        assert!(glob_match("DELETE *", "DELETE /github/repos/a/b"));
        assert!(glob_match(
            "POST /github/repos/*/issues",
            "POST /github/repos/a/b/issues"
        ));
        assert!(!glob_match(
            "POST /github/repos/*/issues",
            "POST /github/repos/a/b/pulls"
        ));
        assert!(glob_match(
            "tool:github/delete_*",
            "tool:github/delete_file"
        ));
        assert!(glob_match("*", ""));
        assert!(!glob_match("GET /a", "GET /ab"));
    }
}
