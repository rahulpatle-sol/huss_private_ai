//! Tamper-evident audit log: each row's hash covers the previous hash and the exact stored event.
//! Editing, reordering or deleting any row in the middle breaks verification.

use crate::error::Result;
use rusqlite::{Connection, params};
use sha2::{Digest, Sha256};
use std::path::Path;

const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

pub struct AuditLog {
    conn: Connection,
    head: String,
}

fn link(prev: &str, event: &str) -> String {
    let mut h = Sha256::new();
    h.update(prev.as_bytes());
    h.update(event.as_bytes());
    hex::encode(h.finalize())
}

impl AuditLog {
    pub fn open(path: &Path) -> Result<Self> {
        let conn = Connection::open(path)?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             CREATE TABLE IF NOT EXISTS audit (
                 seq INTEGER PRIMARY KEY AUTOINCREMENT, event TEXT NOT NULL,
                 prev TEXT NOT NULL, hash TEXT NOT NULL);",
        )?;
        let head = conn
            .query_row(
                "SELECT hash FROM audit ORDER BY seq DESC LIMIT 1",
                [],
                |r| r.get::<_, String>(0),
            )
            .unwrap_or_else(|_| GENESIS.to_owned());
        Ok(Self { conn, head })
    }

    pub fn append(&mut self, event: &serde_json::Value) -> Result<()> {
        let event = serde_json::to_string(event)?;
        let hash = link(&self.head, &event);
        self.conn.execute(
            "INSERT INTO audit (event, prev, hash) VALUES (?1, ?2, ?3)",
            params![event, self.head, hash],
        )?;
        self.head = hash;
        Ok(())
    }

    pub fn len(&self) -> Result<u64> {
        let n: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM audit", [], |r| r.get(0))?;
        Ok(n as u64)
    }

    pub fn is_empty(&self) -> Result<bool> {
        Ok(self.len()? == 0)
    }

    /// Recompute the whole chain. Returns false on any mismatch.
    pub fn verify(&self) -> Result<bool> {
        let mut stmt = self
            .conn
            .prepare("SELECT event, prev, hash FROM audit ORDER BY seq")?;
        let mut rows = stmt.query([])?;
        let mut expected_prev = GENESIS.to_owned();
        while let Some(row) = rows.next()? {
            let (event, prev, hash): (String, String, String) =
                (row.get(0)?, row.get(1)?, row.get(2)?);
            if prev != expected_prev || link(&prev, &event) != hash {
                return Ok(false);
            }
            expected_prev = hash;
        }
        Ok(true)
    }

    /// Newest `n` entries, newest first.
    pub fn tail(&self, n: usize) -> Result<Vec<serde_json::Value>> {
        let mut st = self
            .conn
            .prepare("SELECT seq, event, hash FROM audit ORDER BY seq DESC LIMIT ?1")?;
        let rows = st.query_map(params![n as i64], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        })?;
        let mut out = vec![];
        for r in rows {
            let (seq, event, hash) = r?;
            out.push(serde_json::json!({"seq": seq, "event": serde_json::from_str::<serde_json::Value>(&event)?, "hash": hash}));
        }
        Ok(out)
    }
}
