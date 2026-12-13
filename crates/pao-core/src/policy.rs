//! M10: guardian policy. A signed, machine-readable bundle that governs the WORK domain only.
//! Personal-domain actions always pass, so the one-way boundary is a property of the code.
use crate::error::{Error, Result};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
pub struct Rule {
    pub action: String,
    #[serde(default)]
    pub unless_recipient_domain_in: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub struct Bundle {
    pub domain: String,
    pub deny: Vec<Rule>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    Allow,
    Deny(String),
}

pub struct Action<'a> {
    pub domain: &'a str,
    pub name: &'a str,
    pub recipient_domain: &'a str,
}

impl Bundle {
    /// Verify the guardian's Ed25519 signature over the exact bundle bytes, then parse.
    pub fn load(bundle: &str, sig_hex: &str, guardian_pub_hex: &str) -> Result<Self> {
        let bad = |m: &str| Error::Policy(m.into());
        let pk: [u8; 32] = hex::decode(guardian_pub_hex)
            .map_err(|_| bad("bad guardian key"))?
            .try_into()
            .map_err(|_| bad("bad guardian key"))?;
        let sig: [u8; 64] = hex::decode(sig_hex)
            .map_err(|_| bad("bad signature"))?
            .try_into()
            .map_err(|_| bad("bad signature"))?;
        VerifyingKey::from_bytes(&pk)
            .map_err(|_| bad("bad guardian key"))?
            .verify(bundle.as_bytes(), &Signature::from_bytes(&sig))
            .map_err(|_| bad("signature does not match: bundle rejected"))?;
        let b: Bundle = serde_json::from_str(bundle)?;
        if b.domain != "work" {
            return Err(bad("a guardian bundle may only govern the work domain"));
        }
        Ok(b)
    }

    pub fn evaluate(&self, a: &Action) -> Verdict {
        if a.domain != self.domain {
            return Verdict::Allow; // personal life is never touched
        }
        for r in &self.deny {
            if r.action == a.name
                && !r
                    .unless_recipient_domain_in
                    .iter()
                    .any(|d| d == a.recipient_domain)
            {
                return Verdict::Deny(format!(
                    "Employer policy blocks {} to the external domain '{}'.",
                    a.name, a.recipient_domain
                ));
            }
        }
        Verdict::Allow
    }
}
