//! SQLite storage for leases, approvals and the activity timeline.
//! Several tollbar processes (the server and MCP gateways) can share one file.

use anyhow::{Result, bail};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::Serialize;
use std::sync::Mutex;
use std::time::Duration;

use crate::util::{now_ms, random_hex, sha256_hex};

pub struct Store {
    conn: Mutex<Connection>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Lease {
    pub id: String,
    pub agent: String,
    /// Upstream and MCP server names this lease may use.
    pub scopes: Vec<String>,
    pub task: String,
    pub created_at: i64,
    pub expires_at: i64,
    pub revoked_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Approval {
    pub id: String,
    pub created_at: i64,
    pub agent: String,
    pub lease_id: String,
    pub subject: String,
    pub detail: String,
    pub status: String,
    pub decided_at: Option<i64>,
    pub decided_by: Option<String>,
}

/// One line in the activity timeline.
#[derive(Debug, Clone, Serialize, Default)]
pub struct Event {
    pub seq: i64,
    pub ts: i64,
    pub agent: String,
    pub lease_id: String,
    /// "http", "mcp", "lease" or "approval".
    pub kind: String,
    /// What was attempted, e.g. "POST /github/repos/a/b/issues".
    pub subject: String,
    /// "allowed", "denied", "approved", "leak_blocked", "unauthorized", ...
    pub decision: String,
    pub status: i64,
    pub detail: String,
    pub prev_hash: String,
    pub hash: String,
}

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS leases (
    id TEXT PRIMARY KEY,
    token_hash TEXT NOT NULL UNIQUE,
    agent TEXT NOT NULL,
    scopes TEXT NOT NULL,
    task TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    revoked_at INTEGER
);
CREATE TABLE IF NOT EXISTS approvals (
    id TEXT PRIMARY KEY,
    created_at INTEGER NOT NULL,
    agent TEXT NOT NULL,
    lease_id TEXT NOT NULL,
    subject TEXT NOT NULL,
    detail TEXT NOT NULL,
    status TEXT NOT NULL,
    decided_at INTEGER,
    decided_by TEXT
);
CREATE TABLE IF NOT EXISTS events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL,
    agent TEXT NOT NULL,
    lease_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    subject TEXT NOT NULL,
    decision TEXT NOT NULL,
    status INTEGER NOT NULL,
    detail TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    hash TEXT NOT NULL
);
";

const LEASE_COLUMNS: &str = "id, agent, scopes, task, created_at, expires_at, revoked_at";
const APPROVAL_COLUMNS: &str =
    "id, created_at, agent, lease_id, subject, detail, status, decided_at, decided_by";
const EVENT_COLUMNS: &str =
    "seq, ts, agent, lease_id, kind, subject, decision, status, detail, prev_hash, hash";

impl Store {
    pub fn open(path: &str) -> Result<Store> {
        let conn = Connection::open(path)?;
        conn.busy_timeout(Duration::from_secs(5))?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.execute_batch(SCHEMA)?;
        Ok(Store {
            conn: Mutex::new(conn),
        })
    }

    // ---------- leases ----------

    /// Creates a lease and returns it with its one-time token.
    /// Only a hash of the token is stored.
    pub fn create_lease(
        &self,
        agent: &str,
        scopes: &[String],
        task: &str,
        ttl_ms: i64,
    ) -> Result<(Lease, String)> {
        let token = format!("tb_{}", random_hex(24));
        let token_hash = sha256_hex(token.as_bytes());
        let now = now_ms();
        let lease = Lease {
            id: format!("ls_{}", &token_hash[..10]),
            agent: agent.to_string(),
            scopes: scopes.to_vec(),
            task: task.to_string(),
            created_at: now,
            expires_at: now + ttl_ms,
            revoked_at: None,
        };
        self.conn.lock().unwrap().execute(
            "INSERT INTO leases (id, token_hash, agent, scopes, task, created_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                lease.id,
                token_hash,
                lease.agent,
                scopes.join(","),
                lease.task,
                lease.created_at,
                lease.expires_at
            ],
        )?;
        Ok((lease, token))
    }

    pub fn lease_by_token(&self, token: &str) -> Result<Option<Lease>> {
        let sql = format!("SELECT {LEASE_COLUMNS} FROM leases WHERE token_hash = ?1");
        let conn = self.conn.lock().unwrap();
        Ok(conn
            .query_row(&sql, [sha256_hex(token.as_bytes())], row_to_lease)
            .optional()?)
    }

    pub fn lease_by_id(&self, id: &str) -> Result<Option<Lease>> {
        let sql = format!("SELECT {LEASE_COLUMNS} FROM leases WHERE id = ?1");
        let conn = self.conn.lock().unwrap();
        Ok(conn.query_row(&sql, [id], row_to_lease).optional()?)
    }

    pub fn list_leases(&self, limit: i64) -> Result<Vec<Lease>> {
        let sql = format!("SELECT {LEASE_COLUMNS} FROM leases ORDER BY created_at DESC LIMIT ?1");
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map([limit], row_to_lease)?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Returns false if the lease does not exist or was already revoked.
    pub fn revoke_lease(&self, id: &str) -> Result<bool> {
        let changed = self.conn.lock().unwrap().execute(
            "UPDATE leases SET revoked_at = ?1 WHERE id = ?2 AND revoked_at IS NULL",
            params![now_ms(), id],
        )?;
        Ok(changed == 1)
    }

    // ---------- approvals ----------

    pub fn create_approval(
        &self,
        agent: &str,
        lease_id: &str,
        subject: &str,
        detail: &str,
    ) -> Result<Approval> {
        let approval = Approval {
            id: format!("ap_{}", random_hex(5)),
            created_at: now_ms(),
            agent: agent.to_string(),
            lease_id: lease_id.to_string(),
            subject: subject.to_string(),
            detail: detail.to_string(),
            status: "pending".into(),
            decided_at: None,
            decided_by: None,
        };
        self.conn.lock().unwrap().execute(
            "INSERT INTO approvals (id, created_at, agent, lease_id, subject, detail, status)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'pending')",
            params![
                approval.id,
                approval.created_at,
                agent,
                lease_id,
                subject,
                detail
            ],
        )?;
        Ok(approval)
    }

    pub fn approval(&self, id: &str) -> Result<Option<Approval>> {
        let sql = format!("SELECT {APPROVAL_COLUMNS} FROM approvals WHERE id = ?1");
        let conn = self.conn.lock().unwrap();
        Ok(conn.query_row(&sql, [id], row_to_approval).optional()?)
    }

    pub fn list_approvals(&self, only_pending: bool, limit: i64) -> Result<Vec<Approval>> {
        let filter = if only_pending {
            "WHERE status = 'pending'"
        } else {
            ""
        };
        let sql = format!(
            "SELECT {APPROVAL_COLUMNS} FROM approvals {filter} ORDER BY created_at DESC LIMIT ?1"
        );
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map([limit], row_to_approval)?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Moves a pending approval to "approved", "denied" or "expired".
    /// Returns false if it was already decided.
    pub fn decide_approval(&self, id: &str, status: &str, by: &str) -> Result<bool> {
        if !["approved", "denied", "expired"].contains(&status) {
            bail!("unknown approval status {status}");
        }
        let changed = self.conn.lock().unwrap().execute(
            "UPDATE approvals SET status = ?1, decided_at = ?2, decided_by = ?3
             WHERE id = ?4 AND status = 'pending'",
            params![status, now_ms(), by, id],
        )?;
        Ok(changed == 1)
    }

    // ---------- timeline ----------

    /// Appends an event. Each event carries the hash of the one before it,
    /// so editing or deleting history breaks the chain (see `verify_chain`).
    pub fn record(&self, mut event: Event) -> Result<Event> {
        event.ts = now_ms();
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        event.prev_hash = tx
            .query_row(
                "SELECT hash FROM events ORDER BY seq DESC LIMIT 1",
                [],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or_default();
        event.hash = event_hash(&event);
        tx.execute(
            "INSERT INTO events (ts, agent, lease_id, kind, subject, decision, status, detail, prev_hash, hash)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![event.ts, event.agent, event.lease_id, event.kind, event.subject,
                    event.decision, event.status, event.detail, event.prev_hash, event.hash],
        )?;
        event.seq = tx.last_insert_rowid();
        tx.commit()?;
        Ok(event)
    }

    /// Newest first.
    pub fn list_events(&self, limit: i64, agent: Option<&str>) -> Result<Vec<Event>> {
        let sql = format!(
            "SELECT {EVENT_COLUMNS} FROM events WHERE (?2 IS NULL OR agent = ?2) ORDER BY seq DESC LIMIT ?1"
        );
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(params![limit, agent], row_to_event)?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Checks the whole hash chain. Returns the number of events checked,
    /// or the sequence number where the chain breaks.
    pub fn verify_chain(&self) -> Result<std::result::Result<i64, i64>> {
        let sql = format!("SELECT {EVENT_COLUMNS} FROM events ORDER BY seq ASC");
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(&sql)?;
        let mut rows = stmt.query([])?;
        let mut prev = String::new();
        let mut count = 0;
        while let Some(row) = rows.next()? {
            let event = row_to_event(row)?;
            if event.prev_hash != prev || event.hash != event_hash(&event) {
                return Ok(Err(event.seq));
            }
            prev = event.hash;
            count += 1;
        }
        Ok(Ok(count))
    }
}

fn event_hash(e: &Event) -> String {
    let fields = serde_json::json!([
        e.prev_hash,
        e.ts,
        e.agent,
        e.lease_id,
        e.kind,
        e.subject,
        e.decision,
        e.status,
        e.detail
    ]);
    sha256_hex(fields.to_string().as_bytes())
}

fn row_to_lease(r: &rusqlite::Row) -> rusqlite::Result<Lease> {
    let scopes: String = r.get(2)?;
    Ok(Lease {
        id: r.get(0)?,
        agent: r.get(1)?,
        scopes: scopes
            .split(',')
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect(),
        task: r.get(3)?,
        created_at: r.get(4)?,
        expires_at: r.get(5)?,
        revoked_at: r.get(6)?,
    })
}

fn row_to_approval(r: &rusqlite::Row) -> rusqlite::Result<Approval> {
    Ok(Approval {
        id: r.get(0)?,
        created_at: r.get(1)?,
        agent: r.get(2)?,
        lease_id: r.get(3)?,
        subject: r.get(4)?,
        detail: r.get(5)?,
        status: r.get(6)?,
        decided_at: r.get(7)?,
        decided_by: r.get(8)?,
    })
}

fn row_to_event(r: &rusqlite::Row) -> rusqlite::Result<Event> {
    Ok(Event {
        seq: r.get(0)?,
        ts: r.get(1)?,
        agent: r.get(2)?,
        lease_id: r.get(3)?,
        kind: r.get(4)?,
        subject: r.get(5)?,
        decision: r.get(6)?,
        status: r.get(7)?,
        detail: r.get(8)?,
        prev_hash: r.get(9)?,
        hash: r.get(10)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_store() -> Store {
        Store::open(":memory:").unwrap()
    }

    #[test]
    fn lease_lifecycle() {
        let store = temp_store();
        let (lease, token) = store
            .create_lease("bot", &["github".into()], "triage", 60_000)
            .unwrap();
        let found = store.lease_by_token(&token).unwrap().unwrap();
        assert_eq!(found.id, lease.id);
        assert!(found.revoked_at.is_none() && found.expires_at > now_ms());
        assert!(store.lease_by_token("tb_wrong").unwrap().is_none());
        assert!(store.revoke_lease(&lease.id).unwrap());
        assert!(
            store
                .lease_by_token(&token)
                .unwrap()
                .unwrap()
                .revoked_at
                .is_some()
        );
    }

    #[test]
    fn approvals_decide_once() {
        let store = temp_store();
        let a = store
            .create_approval("bot", "ls_1", "POST /github/x", "")
            .unwrap();
        assert!(store.decide_approval(&a.id, "approved", "cli").unwrap());
        assert!(!store.decide_approval(&a.id, "denied", "cli").unwrap());
        assert_eq!(store.approval(&a.id).unwrap().unwrap().status, "approved");
    }

    #[test]
    fn chain_detects_tampering() {
        let store = temp_store();
        for i in 0..3 {
            store
                .record(Event {
                    agent: "bot".into(),
                    subject: format!("GET /x/{i}"),
                    ..Default::default()
                })
                .unwrap();
        }
        assert_eq!(store.verify_chain().unwrap(), Ok(3));
        store
            .conn
            .lock()
            .unwrap()
            .execute("UPDATE events SET decision = 'allowed' WHERE seq = 2", [])
            .unwrap();
        assert_eq!(store.verify_chain().unwrap(), Err(2));
    }
}
