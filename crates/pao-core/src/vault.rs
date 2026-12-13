//! M2: sealed record store on SQLite.
//! Every record is AES-256-GCM sealed under its own key (HKDF of the vault key + record id).
//! The record id and domain are bound as AAD, so a row moved to another id or domain
//! fails to open.

use crate::error::{Error, Result};
use crate::keys::{self, Key, SALT_LEN};
use aes_gcm::{
    Aes256Gcm,
    aead::{Aead, KeyInit, Payload},
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::{path::Path, str::FromStr};
use uuid::Uuid;
use zeroize::Zeroizing;

const NONCE_LEN: usize = 12;
const VERIFIER: &[u8] = b"pao-vault-v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Domain {
    Personal,
    Work,
}

impl Domain {
    pub fn as_str(self) -> &'static str {
        match self {
            Domain::Personal => "personal",
            Domain::Work => "work",
        }
    }
}

impl FromStr for Domain {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self> {
        match s {
            "personal" => Ok(Domain::Personal),
            "work" => Ok(Domain::Work),
            other => Err(Error::BadDomain(other.to_owned())),
        }
    }
}

fn seal(key: &Key, aad: &[u8], plain: &[u8]) -> Result<Vec<u8>> {
    let cipher =
        Aes256Gcm::new_from_slice(key.as_bytes()).map_err(|e| Error::Crypto(e.to_string()))?;
    let nonce_bytes = keys::random::<NONCE_LEN>()?;
    let ct = cipher
        .encrypt(&nonce_bytes.into(), Payload { msg: plain, aad })
        .map_err(|_| Error::Crypto("encrypt failed".into()))?;
    let mut out = Vec::with_capacity(NONCE_LEN + ct.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(out)
}

fn open(key: &Key, aad: &[u8], blob: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if blob.len() < NONCE_LEN {
        return Err(Error::Decrypt);
    }
    let (nonce, ct) = blob.split_at(NONCE_LEN);
    let nonce: [u8; NONCE_LEN] = nonce.try_into().map_err(|_| Error::Decrypt)?;
    let cipher =
        Aes256Gcm::new_from_slice(key.as_bytes()).map_err(|e| Error::Crypto(e.to_string()))?;
    cipher
        .decrypt(&nonce.into(), Payload { msg: ct, aad })
        .map(Zeroizing::new)
        .map_err(|_| Error::Decrypt)
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Row {
    pub id: String,
    pub domain: String,
    pub kind: String,
    pub blob: String, // hex ciphertext
}

#[derive(Serialize, Deserialize)]
pub struct Meta {
    pub salt: String,
    pub verifier: String,
}

const SCHEMA: &str = "PRAGMA journal_mode = WAL;
    CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v BLOB NOT NULL);
    CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v BLOB NOT NULL);
    CREATE TABLE IF NOT EXISTS records (
        id TEXT PRIMARY KEY, domain TEXT NOT NULL, kind TEXT NOT NULL,
        blob BLOB NOT NULL, created INTEGER NOT NULL DEFAULT (unixepoch()));";

pub struct Vault {
    conn: Connection,
    vault_key: Key,
}

impl Vault {
    /// Open (or create) a vault. A wrong passphrase fails here, not on first read.
    pub fn open(path: &Path, passphrase: &str) -> Result<Self> {
        let conn = Connection::open(path)?;
        conn.execute_batch(SCHEMA)?;
        let salt: [u8; SALT_LEN] = match conn
            .query_row("SELECT v FROM meta WHERE k='salt'", [], |r| {
                r.get::<_, Vec<u8>>(0)
            })
            .optional()?
        {
            Some(v) => v.try_into().map_err(|_| Error::BadPassphrase)?,
            None => {
                let s = keys::random::<SALT_LEN>()?;
                conn.execute(
                    "INSERT INTO meta (k, v) VALUES ('salt', ?1)",
                    params![s.as_slice()],
                )?;
                s
            }
        };
        let master = Key::from_passphrase(passphrase.as_bytes(), &salt)?;
        let vault_key = master.derive(b"vault/v1")?;
        match conn
            .query_row("SELECT v FROM meta WHERE k='verifier'", [], |r| {
                r.get::<_, Vec<u8>>(0)
            })
            .optional()?
        {
            Some(blob) => {
                if open(&vault_key, b"meta|verifier", &blob)
                    .map_err(|_| Error::BadPassphrase)?
                    .as_slice()
                    != VERIFIER
                {
                    return Err(Error::BadPassphrase);
                }
            }
            None => {
                let blob = seal(&vault_key, b"meta|verifier", VERIFIER)?;
                conn.execute(
                    "INSERT INTO meta (k, v) VALUES ('verifier', ?1)",
                    params![blob],
                )?;
            }
        }
        Ok(Self { conn, vault_key })
    }

    /// Purpose-bound key for other modules (e.g. the owner signing seed).
    pub fn derive_key(&self, label: &[u8]) -> Result<Key> {
        self.vault_key.derive(label)
    }

    pub fn put(&self, domain: Domain, kind: &str, plain: &[u8]) -> Result<String> {
        let id = Uuid::new_v4().to_string();
        let key = self.vault_key.derive(format!("record/{id}").as_bytes())?;
        let blob = seal(&key, format!("{id}|{}", domain.as_str()).as_bytes(), plain)?;
        self.conn.execute(
            "INSERT INTO records (id, domain, kind, blob) VALUES (?1, ?2, ?3, ?4)",
            params![id, domain.as_str(), kind, blob],
        )?;
        Ok(id)
    }

    pub fn get(&self, id: &str) -> Result<Zeroizing<Vec<u8>>> {
        let (domain, blob): (String, Vec<u8>) = self
            .conn
            .query_row(
                "SELECT domain, blob FROM records WHERE id=?1",
                params![id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?
            .ok_or_else(|| Error::NotFound(id.to_owned()))?;
        let key = self.vault_key.derive(format!("record/{id}").as_bytes())?;
        open(&key, format!("{id}|{domain}").as_bytes(), &blob)
    }

    pub fn kind_of(&self, id: &str) -> Result<String> {
        self.conn
            .query_row("SELECT kind FROM records WHERE id=?1", params![id], |r| {
                r.get(0)
            })
            .optional()?
            .ok_or_else(|| Error::NotFound(id.to_owned()))
    }

    pub fn list(&self) -> Result<Vec<(String, String, String)>> {
        let mut st = self
            .conn
            .prepare("SELECT id, domain, kind FROM records ORDER BY created, rowid")?;
        let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    }

    /// Sealed key-value settings (values, model configs, API keys, policy).
    pub fn kv_put(&self, name: &str, plain: &[u8]) -> Result<()> {
        let key = self.vault_key.derive(format!("kv/{name}").as_bytes())?;
        let blob = seal(&key, format!("kv|{name}").as_bytes(), plain)?;
        self.conn.execute(
            "INSERT INTO kv (k, v) VALUES (?1, ?2) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
            params![name, blob],
        )?;
        Ok(())
    }

    pub fn kv_get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let Some(blob) = self
            .conn
            .query_row("SELECT v FROM kv WHERE k=?1", params![name], |r| {
                r.get::<_, Vec<u8>>(0)
            })
            .optional()?
        else {
            return Ok(None);
        };
        let key = self.vault_key.derive(format!("kv/{name}").as_bytes())?;
        open(&key, format!("kv|{name}").as_bytes(), &blob).map(Some)
    }

    /// Ciphertext-only export for backup.
    pub fn export(&self) -> Result<(Meta, Vec<Row>)> {
        let get = |k: &str| -> Result<String> {
            Ok(hex::encode(self.conn.query_row(
                "SELECT v FROM meta WHERE k=?1",
                params![k],
                |r| r.get::<_, Vec<u8>>(0),
            )?))
        };
        let meta = Meta {
            salt: get("salt")?,
            verifier: get("verifier")?,
        };
        let mut st = self
            .conn
            .prepare("SELECT id, domain, kind, blob FROM records ORDER BY rowid")?;
        let rows = st.query_map([], |r| {
            Ok(Row {
                id: r.get(0)?,
                domain: r.get(1)?,
                kind: r.get(2)?,
                blob: hex::encode(r.get::<_, Vec<u8>>(3)?),
            })
        })?;
        Ok((meta, rows.collect::<std::result::Result<Vec<_>, _>>()?))
    }

    /// Rebuild a vault file from an export. Opening it still needs the passphrase.
    pub fn import(path: &Path, meta: &Meta, rows: &[Row]) -> Result<()> {
        let conn = Connection::open(path)?;
        conn.execute_batch(SCHEMA)?;
        let dec = |h: &str| hex::decode(h).map_err(|e| Error::Input(e.to_string()));
        conn.execute(
            "INSERT INTO meta (k, v) VALUES ('salt', ?1)",
            params![dec(&meta.salt)?],
        )?;
        conn.execute(
            "INSERT INTO meta (k, v) VALUES ('verifier', ?1)",
            params![dec(&meta.verifier)?],
        )?;
        for r in rows {
            conn.execute(
                "INSERT INTO records (id, domain, kind, blob) VALUES (?1, ?2, ?3, ?4)",
                params![r.id, r.domain, r.kind, dec(&r.blob)?],
            )?;
        }
        Ok(())
    }
}
