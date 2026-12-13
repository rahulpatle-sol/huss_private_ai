//! Private Agent One core. Modules map to the booklet: M1 keys, M2 vault, M3 index, M4 identity,
//! M5 consent + audit, M6 router, M7/M9 models, M8 gateway, M10 policy, M11 tools, M12 connectors,
//! M13 backup. `Core` is the single facade used by the Python bindings and the local UI server.
#![forbid(unsafe_code)]

pub mod api;
pub mod audit;
pub mod backup;
pub mod connectors;
pub mod consent;
pub mod error;
pub mod gateway;
pub mod identity;
pub mod index;
pub mod keys;
pub mod models;
pub mod policy;
pub mod router;
pub mod vault;

use connectors::Connector;
use consent::{Broker, Decision};
use error::{Error, Result};
use index::{Embedder, HashEmbedder, Index};
use models::{Model, ModelCfg};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;
use vault::{Domain, Vault};
use zeroize::Zeroizing;

pub const SCOPE_EGRESS: &str = "egress:cloud";
const TOKEN_TTL_S: i64 = 120;

pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn read_scope(kind: &str) -> String {
    format!("vault:read:{kind}")
}

pub struct ChatOut {
    pub route: String,
    pub why: String,
    pub model: String,
    pub answer: String,
    pub sources: Vec<(String, String)>,
    /// Exactly what left the device (cloud route only). Placeholders, never raw values.
    pub sent: Option<String>,
}

struct Proposal {
    tool: String,
    args: Value,
    domain: String,
    status: String,
}

pub struct Core {
    dir: PathBuf,
    vault: Vault,
    broker: Broker,
    releases: HashMap<String, gateway::TokenMap>,
    index: Index,
    embedder: HashEmbedder,
    values: router::Values,
    cfgs: Vec<ModelCfg>,
    policy: Option<policy::Bundle>,
    identities: identity::Identities,
    links: Vec<(String, String)>,
    proposals: HashMap<String, Proposal>,
    tokens: HashMap<String, (String, i64)>,
}

fn text_of(bytes: &[u8]) -> Option<String> {
    std::str::from_utf8(bytes).ok().map(str::to_owned)
}

impl Core {
    /// Opens `<dir>/vault.db`, `audit.db`, `grants.db`, creating them on first use.
    pub fn open(dir: &Path, passphrase: &str) -> Result<Self> {
        std::fs::create_dir_all(dir).map_err(|e| Error::Input(e.to_string()))?;
        let vault = Vault::open(&dir.join("vault.db"), passphrase)?;
        let audit = audit::AuditLog::open(&dir.join("audit.db"))?;
        let broker = Broker::persistent(
            &vault.derive_key(b"owner-sign/v1")?,
            audit,
            &dir.join("grants.db"),
        )?;
        let kv = |k: &str| -> Result<Option<Value>> {
            vault
                .kv_get(k)?
                .map(|b| Ok(serde_json::from_slice(&b)?))
                .transpose()
        };
        let values = kv("values")?
            .and_then(|v| serde_json::from_value(v).ok())
            .unwrap_or_default();
        let cfgs = kv("models")?
            .and_then(|v| serde_json::from_value(v).ok())
            .unwrap_or_default();
        let links: Vec<(String, String)> = kv("identity")?
            .and_then(|v| serde_json::from_value(v).ok())
            .unwrap_or_default();
        let policy = match kv("policy")? {
            Some(p) => policy::Bundle::load(
                p["bundle"].as_str().unwrap_or(""),
                p["sig"].as_str().unwrap_or(""),
                p["pub"].as_str().unwrap_or(""),
            )
            .ok(),
            None => None,
        };
        let mut identities = identity::Identities::default();
        links.iter().for_each(|(a, b)| identities.link(a, b));
        let mut core = Self {
            dir: dir.into(),
            vault,
            broker,
            releases: HashMap::new(),
            index: Index::default(),
            embedder: HashEmbedder::default(),
            values,
            cfgs,
            policy,
            identities,
            links,
            proposals: HashMap::new(),
            tokens: HashMap::new(),
        };
        for (id, _, kind) in core.vault.list()? {
            if let Some(t) = text_of(&core.vault.get(&id)?) {
                core.index.upsert(&id, &kind, core.embedder.embed(&t));
            }
        }
        Ok(core)
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    // ---- vault (M2) + index (M3) -------------------------------------------------------
    pub fn put(&mut self, domain: Domain, kind: &str, plain: &[u8]) -> Result<String> {
        let id = self.vault.put(domain, kind, plain)?;
        if let Some(t) = text_of(plain) {
            self.index.upsert(&id, kind, self.embedder.embed(&t));
        }
        Ok(id)
    }

    /// Owner path (the UI). No grant needed.
    pub fn get(&self, id: &str) -> Result<Zeroizing<Vec<u8>>> {
        self.vault.get(id)
    }

    pub fn records(&self) -> Result<Vec<(String, String, String)>> {
        self.vault.list()
    }

    pub fn search(&self, query: &str, k: usize) -> Vec<index::Hit> {
        self.index.search(&self.embedder.embed(query), k)
    }

    // ---- consent (M5) ----------------------------------------------------------------
    pub fn request_grant(
        &mut self,
        requester: &str,
        scopes: Vec<String>,
        purpose: &str,
        ttl_s: i64,
    ) -> Result<String> {
        self.broker
            .request(requester, scopes, purpose, ttl_s, now())
    }
    pub fn approve(&mut self, pending: &str) -> Result<String> {
        self.broker.approve(pending, now())
    }
    pub fn deny(&mut self, pending: &str) -> Result<()> {
        self.broker.deny(pending, now())
    }
    pub fn revoke(&mut self, grant: &str) -> Result<()> {
        self.broker.revoke(grant, now())
    }
    pub fn check(&mut self, grant: &str, scope: &str) -> Result<Decision> {
        self.broker.check(grant, scope, now())
    }
    pub fn pending(&self) -> Vec<Value> {
        self.broker.pending_list()
    }
    pub fn grants(&self) -> Vec<Value> {
        self.broker.grants_list(now())
    }
    pub fn audit_tail(&self, n: usize) -> Result<Vec<Value>> {
        self.broker.audit.tail(n)
    }
    pub fn verify_audit(&self) -> Result<bool> {
        self.broker.audit.verify()
    }

    /// Consent-scoped read: needs `vault:read:<kind>` and leaves a receipt.
    pub fn read(&mut self, grant: &str, id: &str) -> Result<Zeroizing<Vec<u8>>> {
        let kind = self.vault.kind_of(id)?;
        if let Decision::Deny(r) = self.broker.check(grant, &read_scope(&kind), now())? {
            return Err(Error::Denied(r.as_str().into()));
        }
        let data = self.vault.get(id)?;
        self.broker
            .audit
            .append(&json!({"ts": now(), "event": "read", "grant": grant, "record": id}))?;
        Ok(data)
    }

    // ---- gateway (M8) ----------------------------------------------------------------
    /// The only door out: consent check, redaction, receipt with payload hash only.
    pub fn release(&mut self, grant: &str, text: &str) -> Result<(String, String)> {
        if let Decision::Deny(r) = self.broker.check(grant, SCOPE_EGRESS, now())? {
            return Err(Error::Denied(r.as_str().into()));
        }
        let (redacted, map) = gateway::redact(text);
        let release_id = Uuid::new_v4().to_string();
        self.broker.audit.append(&json!({"ts": now(), "event": "egress", "grant": grant, "release": release_id, "payload_sha256": redacted.payload_hash}))?;
        self.releases.insert(release_id.clone(), map);
        Ok((release_id, redacted.text))
    }

    /// Single use: the token map is dropped (and zeroized) after rehydration.
    pub fn rehydrate(&mut self, release_id: &str, text: &str) -> Result<String> {
        let map = self
            .releases
            .remove(release_id)
            .ok_or_else(|| Error::UnknownId(release_id.into()))?;
        Ok(gateway::rehydrate(text, &map))
    }

    // ---- settings: values (M6), models (M7/M9), policy (M10), identity (M4) -----------
    pub fn values(&self) -> &router::Values {
        &self.values
    }
    pub fn set_values(&mut self, v: router::Values) -> Result<()> {
        self.vault.kv_put("values", &serde_json::to_vec(&v)?)?;
        self.values = v;
        Ok(())
    }

    pub fn models(&self) -> &[ModelCfg] {
        &self.cfgs
    }
    pub fn add_model(&mut self, cfg: ModelCfg) -> Result<()> {
        if !["local", "cloud"].contains(&cfg.role.as_str())
            || !["openai", "anthropic"].contains(&cfg.provider.as_str())
        {
            return Err(Error::Input(
                "role must be local|cloud and provider openai|anthropic".into(),
            ));
        }
        self.cfgs.retain(|c| c.name != cfg.name);
        self.cfgs.push(cfg);
        self.vault
            .kv_put("models", &serde_json::to_vec(&self.cfgs)?)
    }
    pub fn remove_model(&mut self, name: &str) -> Result<()> {
        self.cfgs.retain(|c| c.name != name);
        self.vault
            .kv_put("models", &serde_json::to_vec(&self.cfgs)?)
    }

    pub fn policy_load(&mut self, bundle: &str, sig: &str, guardian_pub: &str) -> Result<()> {
        let b = policy::Bundle::load(bundle, sig, guardian_pub)?;
        self.vault.kv_put(
            "policy",
            &serde_json::to_vec(&json!({"bundle": bundle, "sig": sig, "pub": guardian_pub}))?,
        )?;
        self.broker
            .audit
            .append(&json!({"ts": now(), "event": "policy_loaded", "domain": b.domain}))?;
        self.policy = Some(b);
        Ok(())
    }
    pub fn has_policy(&self) -> bool {
        self.policy.is_some()
    }

    pub fn identity_link(&mut self, a: &str, b: &str) -> Result<()> {
        self.identities.link(a, b);
        self.links.push((a.into(), b.into()));
        self.vault
            .kv_put("identity", &serde_json::to_vec(&self.links)?)
    }
    pub fn identity_resolve(&mut self, a: &str) -> String {
        self.identities.find(a)
    }

    // ---- skills: procedures the agent learns, stored sealed like any other record -----
    pub fn skill_save(&mut self, name: &str, description: &str, body: &str) -> Result<String> {
        self.put(
            Domain::Personal,
            "skill",
            format!("{name}\n{description}\n\n{body}").as_bytes(),
        )
    }
    pub fn skills(&self) -> Result<Vec<(String, String, String)>> {
        let mut out = vec![];
        for (id, _, kind) in self.vault.list()? {
            if kind == "skill" {
                let t = text_of(&self.vault.get(&id)?).unwrap_or_default();
                let mut l = t.lines();
                out.push((
                    id,
                    l.next().unwrap_or("").into(),
                    l.next().unwrap_or("").into(),
                ));
            }
        }
        Ok(out)
    }

    // ---- connectors (M12) --------------------------------------------------------------
    pub fn import_csv(&mut self, raw: &str) -> Result<usize> {
        let txns = connectors::CsvStatement.fetch(raw)?;
        for t in &txns {
            self.put(
                Domain::Personal,
                "statement",
                format!("{} | {} | {:.2}", t.date, t.description, t.amount).as_bytes(),
            )?;
        }
        self.broker.audit.append(&json!({"ts": now(), "event": "import", "connector": "csv-statement", "rows": txns.len()}))?;
        Ok(txns.len())
    }

    // ---- backup (M13) ------------------------------------------------------------------
    pub fn backup(&mut self, to_dir: &Path) -> Result<String> {
        let name = backup::snapshot(
            &self.vault,
            &backup::LocalDirStore(to_dir.into()),
            now(),
            |b| self.broker.sign_bytes(b),
        )?;
        self.broker
            .audit
            .append(&json!({"ts": now(), "event": "backup", "manifest": name}))?;
        Ok(name)
    }

    // ---- agent: route, retrieve, answer (M6 + M7 + M8 + M9) ---------------------------
    fn prompt(ctx: &[(String, String)], q: &str) -> String {
        let body: String = ctx
            .iter()
            .map(|(k, t)| format!("[{k}] {t}\n"))
            .collect::<Vec<_>>()
            .join("---\n");
        format!(
            "You are Private Agent One, a private assistant that works only for its owner. Answer using the CONTEXT. If it is not enough, say so briefly.\nCONTEXT:\n{body}\nQUESTION:\n{q}\n"
        )
    }

    fn context(
        &mut self,
        hits: &[index::Hit],
        grant: Option<&str>,
    ) -> Result<Vec<(String, String)>> {
        let mut ctx = vec![];
        for h in hits {
            if let Some(g) = grant
                && !matches!(
                    self.broker.check(g, &read_scope(&h.kind), now())?,
                    Decision::Allow
                )
            {
                continue; // minimal context: only kinds the grant covers may leave
            }
            if let Some(t) = text_of(&self.vault.get(&h.id)?) {
                ctx.push((h.kind.clone(), t.chars().take(600).collect()));
            }
        }
        Ok(ctx)
    }

    pub fn chat(&mut self, text: &str, grant: Option<&str>) -> Result<ChatOut> {
        let out = self.answer(text, grant)?;
        self.save_chat(text, &out)?;
        Ok(out)
    }

    /// Every exchange is sealed in the vault as a `chat` record, so history survives restarts.
    fn save_chat(&mut self, q: &str, out: &ChatOut) -> Result<()> {
        let rec = json!({
            "ts": now(),
            "q": q,
            "a": out.answer,
            "route": out.route,
            "model": out.model,
            "why": out.why,
            "sources": out.sources.iter().map(|(id, kind)| json!({"id": id, "kind": kind})).collect::<Vec<_>>(),
        });
        self.put(Domain::Personal, "chat", rec.to_string().as_bytes())?;
        Ok(())
    }

    /// Oldest first, newest `n` kept. Questions and answers are decrypted on demand.
    pub fn chat_history(&self, n: usize) -> Result<Vec<Value>> {
        let mut out = vec![];
        for (id, _, kind) in self.vault.list()? {
            if kind != "chat" {
                continue;
            }
            let Some(t) = text_of(&self.vault.get(&id)?) else {
                continue;
            };
            let Ok(v) = serde_json::from_str::<Value>(&t) else {
                continue;
            };
            out.push(json!({
                "id": id,
                "ts": v["ts"].clone(),
                "question": v["q"].as_str().unwrap_or(""),
                "answer": v["a"].as_str().unwrap_or(""),
                "route": v["route"].as_str().unwrap_or("local"),
                "model": v["model"].as_str().unwrap_or(""),
                "why": v["why"].as_str().unwrap_or(""),
                "sources": v["sources"].clone(),
            }));
        }
        let keep = n.min(out.len());
        Ok(out.split_off(out.len() - keep))
    }

    fn answer(&mut self, text: &str, grant: Option<&str>) -> Result<ChatOut> {
        let hits = self.search(text, 4);
        let sensitive = hits
            .iter()
            .any(|h| self.values.sensitive_kinds.contains(&h.kind))
            || gateway::redact(text).0.text != text;
        let cloud: Vec<Arc<dyn Model>> = self
            .cfgs
            .iter()
            .filter(|c| c.role == "cloud")
            .map(models::adapter)
            .collect();
        let route = router::route(&self.values, sensitive, grant.is_some(), cloud.len());
        let sources: Vec<(String, String)> = hits
            .iter()
            .map(|h| (h.id.clone(), h.kind.clone()))
            .collect();
        match route {
            router::Route::Local(_) => {
                let ctx = self.context(&hits, None)?;
                let prompt = Self::prompt(&ctx, text);
                let local = self
                    .cfgs
                    .iter()
                    .find(|c| c.role == "local")
                    .map(models::adapter);
                let (model, answer) = match local {
                    Some(m) => match m.complete(&prompt) {
                        Ok(a) => (m.name(), a),
                        Err(e) => (
                            "offline-stub".into(),
                            format!(
                                "{}\n\n(local model unreachable: {e})",
                                models::Stub.complete(&prompt)?
                            ),
                        ),
                    },
                    None => ("offline-stub".into(), models::Stub.complete(&prompt)?),
                };
                self.broker.audit.append(&json!({"ts": now(), "event": "chat", "route": "local", "model": model, "sources": sources.iter().map(|s| &s.0).collect::<Vec<_>>()}))?;
                Ok(ChatOut {
                    route: "local".into(),
                    why: route.why().into(),
                    model,
                    answer,
                    sources,
                    sent: None,
                })
            }
            router::Route::Cloud => {
                let grant = grant.ok_or_else(|| Error::Denied("no egress grant".into()))?;
                if let Decision::Deny(r) = self.broker.check(grant, SCOPE_EGRESS, now())? {
                    return Err(Error::Denied(r.as_str().into()));
                }
                let ctx = self.context(&hits, Some(grant))?;
                let (redacted, map) = gateway::redact(&Self::prompt(&ctx, text));
                let names: Vec<String> = cloud.iter().map(|m| m.name()).collect();
                self.broker.audit.append(&json!({"ts": now(), "event": "egress", "grant": grant, "providers": names, "payload_sha256": redacted.payload_hash}))?;
                let results = models::fan_out(&cloud, &redacted.text, Duration::from_secs(60));
                let (model, answer) = results
                    .into_iter()
                    .find_map(|(n, r)| r.ok().map(|a| (n, a)))
                    .ok_or_else(|| Error::Http("no cloud model answered".into()))?;
                let answer = gateway::rehydrate(&answer, &map);
                let sources = sources
                    .into_iter()
                    .filter(|(_, k)| ctx.iter().any(|(ck, _)| ck == k))
                    .collect();
                Ok(ChatOut {
                    route: "cloud".into(),
                    why: route.why().into(),
                    model,
                    answer,
                    sources,
                    sent: Some(redacted.text),
                })
            }
        }
    }

    // ---- tools + approval ceremony (M11 + M10) ----------------------------------------
    pub fn propose(&mut self, tool: &str, args: Value, domain: &str) -> Result<String> {
        if !["send_email", "transfer"].contains(&tool) {
            return Err(Error::Input(format!(
                "unknown tool '{tool}' (send_email | transfer)"
            )));
        }
        domain.parse::<Domain>()?;
        let id = Uuid::new_v4().to_string();
        self.broker.audit.append(&json!({"ts": now(), "event": "propose", "proposal": id, "tool": tool, "domain": domain}))?;
        self.proposals.insert(
            id.clone(),
            Proposal {
                tool: tool.into(),
                args,
                domain: domain.into(),
                status: "pending".into(),
            },
        );
        Ok(id)
    }

    pub fn proposals(&self) -> Vec<Value> {
        self.proposals.iter().map(|(id, p)| json!({"id": id, "tool": p.tool, "args": p.args, "domain": p.domain, "status": p.status})).collect()
    }

    /// UI only. Mints a single-use, short-lived token bound to this proposal.
    pub fn approve_proposal(&mut self, id: &str) -> Result<String> {
        let p = self
            .proposals
            .get_mut(id)
            .ok_or_else(|| Error::UnknownId(id.into()))?;
        if p.status != "pending" {
            return Err(Error::Input(format!("proposal is {}", p.status)));
        }
        p.status = "approved".into();
        let token = hex::encode(keys::random::<16>()?);
        self.tokens
            .insert(token.clone(), (id.into(), now() + TOKEN_TTL_S));
        self.broker
            .audit
            .append(&json!({"ts": now(), "event": "proposal_approved", "proposal": id}))?;
        Ok(token)
    }

    pub fn execute(&mut self, id: &str, token: &str) -> Result<Value> {
        // A token is consumed only by the proposal it was minted for (or by expiry).
        match self.tokens.get(token) {
            Some((pid, exp)) if pid == id && now() <= *exp => {
                self.tokens.remove(token);
            }
            Some((_, exp)) if now() > *exp => {
                self.tokens.remove(token);
                return Err(Error::Denied("approval expired".into()));
            }
            _ => {
                return Err(Error::Denied(
                    "approval required: missing, used, expired or wrong token".into(),
                ));
            }
        }
        let (tool, args, domain) = {
            let p = self
                .proposals
                .get(id)
                .ok_or_else(|| Error::UnknownId(id.into()))?;
            (p.tool.clone(), p.args.clone(), p.domain.clone())
        };
        let to = args["to"].as_str().unwrap_or("");
        if let Some(pol) = &self.policy
            && let policy::Verdict::Deny(why) = pol.evaluate(&policy::Action {
                domain: &domain,
                name: &tool,
                recipient_domain: to.rsplit('@').next().unwrap_or(""),
            })
        {
            self.set_status(id, "blocked");
            self.broker.audit.append(
                &json!({"ts": now(), "event": "policy_block", "proposal": id, "why": why}),
            )?;
            return Err(Error::Denied(why));
        }
        let (kind, line) = match tool.as_str() {
            "send_email" => (
                "outbox",
                format!(
                    "to: {} | subject: {} | {}",
                    to,
                    args["subject"].as_str().unwrap_or(""),
                    args["body"].as_str().unwrap_or("")
                ),
            ),
            _ => (
                "ledger",
                format!(
                    "transfer {} from {} to {}",
                    args["amount"],
                    args["from"].as_str().unwrap_or("?"),
                    args["to"].as_str().unwrap_or("?")
                ),
            ),
        };
        let receipt = self.put(domain.parse()?, kind, line.as_bytes())?;
        self.set_status(id, "executed");
        self.broker.audit.append(&json!({"ts": now(), "event": "execute", "proposal": id, "tool": tool, "receipt": receipt, "simulated": true}))?;
        Ok(json!({"receipt": receipt, "simulated": true, "undo_available": tool == "transfer"}))
    }

    pub fn undo(&mut self, id: &str) -> Result<Value> {
        let p = self
            .proposals
            .get(id)
            .ok_or_else(|| Error::UnknownId(id.into()))?;
        if p.tool != "transfer" || p.status != "executed" {
            return Err(Error::Input("only executed transfers can be undone".into()));
        }
        let line = format!(
            "REVERSAL of transfer {} from {} to {}",
            p.args["amount"],
            p.args["from"].as_str().unwrap_or("?"),
            p.args["to"].as_str().unwrap_or("?")
        );
        let domain: Domain = p.domain.parse()?;
        let receipt = self.put(domain, "ledger", line.as_bytes())?;
        self.set_status(id, "undone");
        self.broker
            .audit
            .append(&json!({"ts": now(), "event": "undo", "proposal": id, "receipt": receipt}))?;
        Ok(json!({"receipt": receipt}))
    }

    fn set_status(&mut self, id: &str, s: &str) {
        if let Some(p) = self.proposals.get_mut(id) {
            p.status = s.into();
        }
    }
}
