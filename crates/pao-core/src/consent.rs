//! M5: PCHP-style consent broker (aligned to the real spec once published).
//! Default deny. Grants are Ed25519-signed by the owner key, time-limited, scoped,
//! revocable, and every decision lands in the audit log.

use crate::{
    audit::AuditLog,
    error::{Error, Result},
    keys::Key,
};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rusqlite::{Connection, params};
use serde::Serialize;
use serde_json::json;
use std::{collections::HashMap, path::Path};
use uuid::Uuid;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Deny(DenyReason),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DenyReason {
    Unknown,
    Revoked,
    Expired,
    OutOfScope,
    BadSignature,
}

impl DenyReason {
    pub fn as_str(self) -> &'static str {
        match self {
            DenyReason::Unknown => "unknown grant (silence is no)",
            DenyReason::Revoked => "revoked",
            DenyReason::Expired => "expired",
            DenyReason::OutOfScope => "out of scope",
            DenyReason::BadSignature => "bad signature",
        }
    }
}

#[derive(Serialize)]
struct Signable<'a> {
    id: &'a str,
    requester: &'a str,
    scopes: &'a [String],
    purpose: &'a str,
    expires_at: i64,
}

#[derive(Debug, Clone)]
struct Request {
    requester: String,
    scopes: Vec<String>,
    purpose: String,
    ttl_s: i64,
}

#[derive(Debug, Clone)]
struct Grant {
    id: String,
    req: Request,
    expires_at: i64,
    sig: Signature,
    revoked: bool,
}

pub struct Broker {
    signing: SigningKey,
    pending: HashMap<String, Request>,
    grants: HashMap<String, Grant>,
    store: Option<Connection>,
    pub audit: AuditLog,
}

impl Broker {
    pub fn new(owner_seed: &Key, audit: AuditLog) -> Self {
        Self {
            signing: SigningKey::from_bytes(owner_seed.as_bytes()),
            pending: HashMap::new(),
            grants: HashMap::new(),
            store: None,
            audit,
        }
    }

    /// Grants survive restarts (so a revoke today still holds tomorrow).
    pub fn persistent(owner_seed: &Key, audit: AuditLog, path: &Path) -> Result<Self> {
        let conn = Connection::open(path)?;
        conn.execute_batch("CREATE TABLE IF NOT EXISTS grants (id TEXT PRIMARY KEY, requester TEXT NOT NULL, scopes TEXT NOT NULL, purpose TEXT NOT NULL, ttl_s INTEGER NOT NULL, expires_at INTEGER NOT NULL, sig TEXT NOT NULL, revoked INTEGER NOT NULL);")?;
        let mut b = Self::new(owner_seed, audit);
        {
            let mut st = conn.prepare("SELECT id, requester, scopes, purpose, ttl_s, expires_at, sig, revoked FROM grants")?;
            let rows = st.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, i64>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, i64>(7)?,
                ))
            })?;
            for row in rows {
                let (id, requester, scopes, purpose, ttl_s, expires_at, sig, revoked) = row?;
                let sig: [u8; 64] = hex::decode(sig)
                    .ok()
                    .and_then(|v| v.try_into().ok())
                    .unwrap_or([0; 64]);
                let req = Request {
                    requester,
                    scopes: serde_json::from_str(&scopes)?,
                    purpose,
                    ttl_s,
                };
                b.grants.insert(
                    id.clone(),
                    Grant {
                        id,
                        req,
                        expires_at,
                        sig: Signature::from_bytes(&sig),
                        revoked: revoked != 0,
                    },
                );
            }
        }
        b.store = Some(conn);
        Ok(b)
    }

    fn save(&self, g: &Grant) -> Result<()> {
        if let Some(c) = &self.store {
            c.execute(
                "INSERT INTO grants (id, requester, scopes, purpose, ttl_s, expires_at, sig, revoked) VALUES (?1,?2,?3,?4,?5,?6,?7,?8) ON CONFLICT(id) DO UPDATE SET revoked=excluded.revoked",
                params![g.id, g.req.requester, serde_json::to_string(&g.req.scopes)?, g.req.purpose, g.req.ttl_s, g.expires_at, hex::encode(g.sig.to_bytes()), i64::from(g.revoked)],
            )?;
        }
        Ok(())
    }

    pub fn pending_list(&self) -> Vec<serde_json::Value> {
        self.pending.iter().map(|(id, r)| json!({"id": id, "requester": r.requester, "scopes": r.scopes, "purpose": r.purpose, "ttl_s": r.ttl_s})).collect()
    }

    pub fn grants_list(&self, now: i64) -> Vec<serde_json::Value> {
        let mut v: Vec<_> = self.grants.values().collect();
        v.sort_by_key(|g| g.expires_at);
        v.iter().map(|g| {
            let status = if g.revoked { "revoked" } else if now >= g.expires_at { "expired" } else { "active" };
            json!({"id": g.id, "requester": g.req.requester, "scopes": g.req.scopes, "purpose": g.req.purpose, "expires_at": g.expires_at, "status": status})
        }).collect()
    }

    pub fn sign_bytes(&self, msg: &[u8]) -> Signature {
        self.signing.sign(msg)
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing.verifying_key()
    }

    /// A requester asks for exact scopes, purpose and duration. Nothing is granted yet.
    pub fn request(
        &mut self,
        requester: &str,
        scopes: Vec<String>,
        purpose: &str,
        ttl_s: i64,
        now: i64,
    ) -> Result<String> {
        let id = Uuid::new_v4().to_string();
        self.audit
            .append(&json!({"ts": now, "event": "request", "pending": id,
            "requester": requester, "scopes": scopes, "purpose": purpose, "ttl_s": ttl_s}))?;
        self.pending.insert(
            id.clone(),
            Request {
                requester: requester.into(),
                scopes,
                purpose: purpose.into(),
                ttl_s,
            },
        );
        Ok(id)
    }

    /// Owner approves the exact terms. Only this call can mint a grant.
    pub fn approve(&mut self, pending_id: &str, now: i64) -> Result<String> {
        let req = self
            .pending
            .remove(pending_id)
            .ok_or_else(|| Error::UnknownId(pending_id.into()))?;
        let id = Uuid::new_v4().to_string();
        let expires_at = now + req.ttl_s;
        let sig = self.sign(&id, &req, expires_at)?;
        self.audit
            .append(&json!({"ts": now, "event": "approve", "grant": id,
            "requester": req.requester, "scopes": req.scopes, "expires_at": expires_at}))?;
        self.grants.insert(
            id.clone(),
            Grant {
                id: id.clone(),
                req,
                expires_at,
                sig,
                revoked: false,
            },
        );
        Ok(id)
    }

    pub fn deny(&mut self, pending_id: &str, now: i64) -> Result<()> {
        self.pending
            .remove(pending_id)
            .ok_or_else(|| Error::UnknownId(pending_id.into()))?;
        self.audit
            .append(&json!({"ts": now, "event": "deny", "pending": pending_id}))
    }

    pub fn revoke(&mut self, grant_id: &str, now: i64) -> Result<()> {
        let g = self
            .grants
            .get_mut(grant_id)
            .ok_or_else(|| Error::UnknownId(grant_id.into()))?;
        g.revoked = true;
        let g = g.clone();
        self.save(&g)?;
        self.audit
            .append(&json!({"ts": now, "event": "revoke", "grant": grant_id}))
    }

    /// Default deny: unknown, revoked, expired, tampered or out-of-scope all refuse.
    pub fn check(&mut self, grant_id: &str, scope: &str, now: i64) -> Result<Decision> {
        let decision = self.decide(grant_id, scope, now);
        let verdict = match &decision {
            Decision::Allow => "allow".to_owned(),
            Decision::Deny(r) => format!("deny: {}", r.as_str()),
        };
        self.audit.append(&json!({"ts": now, "event": "check", "grant": grant_id, "scope": scope, "decision": verdict}))?;
        Ok(decision)
    }

    fn decide(&self, grant_id: &str, scope: &str, now: i64) -> Decision {
        let Some(g) = self.grants.get(grant_id) else {
            return Decision::Deny(DenyReason::Unknown);
        };
        if g.revoked {
            return Decision::Deny(DenyReason::Revoked);
        }
        if now >= g.expires_at {
            return Decision::Deny(DenyReason::Expired);
        }
        if !g.req.scopes.iter().any(|s| s == scope) {
            return Decision::Deny(DenyReason::OutOfScope);
        }
        match self.payload(&g.id, &g.req, g.expires_at) {
            Ok(msg) if self.verifying_key().verify(&msg, &g.sig).is_ok() => Decision::Allow,
            _ => Decision::Deny(DenyReason::BadSignature),
        }
    }

    fn payload(&self, id: &str, req: &Request, expires_at: i64) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(&Signable {
            id,
            requester: &req.requester,
            scopes: &req.scopes,
            purpose: &req.purpose,
            expires_at,
        })?)
    }

    fn sign(&self, id: &str, req: &Request, expires_at: i64) -> Result<Signature> {
        Ok(self.signing.sign(&self.payload(id, req, expires_at)?))
    }
}
