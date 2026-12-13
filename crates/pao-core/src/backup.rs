//! M13: ciphertext-only backup to a store the user owns (a folder, a synced drive, later S3).
//! Content-addressed chunks plus an owner-signed manifest. The store only ever sees ciphertext.
use crate::{
    error::{Error, Result},
    vault::{Meta, Row, Vault},
};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::{Path, PathBuf},
};

pub trait CloudStore {
    fn put(&self, name: &str, bytes: &[u8]) -> Result<()>;
    fn get(&self, name: &str) -> Result<Vec<u8>>;
}

pub struct LocalDirStore(pub PathBuf);

impl CloudStore for LocalDirStore {
    fn put(&self, name: &str, bytes: &[u8]) -> Result<()> {
        fs::create_dir_all(&self.0).map_err(|e| Error::Input(e.to_string()))?;
        fs::write(self.0.join(name), bytes).map_err(|e| Error::Input(e.to_string()))
    }
    fn get(&self, name: &str) -> Result<Vec<u8>> {
        fs::read(self.0.join(name)).map_err(|e| Error::Input(format!("{name}: {e}")))
    }
}

#[derive(Serialize, Deserialize)]
struct Manifest {
    created: i64,
    meta: Meta,
    chunks: Vec<String>,
}

fn sha(b: &[u8]) -> String {
    hex::encode(Sha256::digest(b))
}

/// Returns the manifest name. `sign` is the owner key's signature function.
pub fn snapshot(
    vault: &Vault,
    store: &dyn CloudStore,
    now: i64,
    sign: impl Fn(&[u8]) -> Signature,
) -> Result<String> {
    let (meta, rows) = vault.export()?;
    let mut chunks = vec![];
    for r in rows {
        let bytes = serde_json::to_vec(&r)?;
        let h = sha(&bytes);
        store.put(&h, &bytes)?;
        chunks.push(h);
    }
    let body = serde_json::to_vec(&Manifest {
        created: now,
        meta,
        chunks,
    })?;
    let name = format!("manifest-{now}-{}", &sha(&body)[..8]);
    store.put(&format!("{name}.json"), &body)?;
    store.put(
        &format!("{name}.sig"),
        hex::encode(sign(&body).to_bytes()).as_bytes(),
    )?;
    Ok(name)
}

/// Rebuilds `<target>/vault.db`, then proves the passphrase and the owner signature.
pub fn restore(
    store: &dyn CloudStore,
    name: &str,
    target: &Path,
    passphrase: &str,
) -> Result<usize> {
    let body = store.get(&format!("{name}.json"))?;
    let m: Manifest = serde_json::from_slice(&body)?;
    let mut rows = vec![];
    for h in &m.chunks {
        let b = store.get(h)?;
        if &sha(&b) != h {
            return Err(Error::Input(format!("chunk {h} is corrupted")));
        }
        rows.push(serde_json::from_slice::<Row>(&b)?);
    }
    fs::create_dir_all(target).map_err(|e| Error::Input(e.to_string()))?;
    let db = target.join("vault.db");
    Vault::import(&db, &m.meta, &rows)?;
    let check = (|| -> Result<()> {
        let v = Vault::open(&db, passphrase)?;
        let seed = v.derive_key(b"owner-sign/v1")?;
        let vk = VerifyingKey::from(&ed25519_dalek::SigningKey::from_bytes(seed.as_bytes()));
        let sig: [u8; 64] = hex::decode(store.get(&format!("{name}.sig"))?)
            .ok()
            .and_then(|v| v.try_into().ok())
            .ok_or(Error::Decrypt)?;
        vk.verify(&body, &Signature::from_bytes(&sig))
            .map_err(|_| Error::Input("manifest signature invalid".into()))
    })();
    if let Err(e) = check {
        let _ = fs::remove_file(&db);
        return Err(e);
    }
    Ok(rows.len())
}
