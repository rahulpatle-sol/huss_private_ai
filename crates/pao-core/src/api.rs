//! One JSON dispatcher used by both the local UI server and the Python bindings, so every
//! front end exercises exactly the same core paths.
use crate::{
    Core, SCOPE_EGRESS,
    error::{Error, Result},
    models::ModelCfg,
    router::Values,
};
use serde_json::{Value, json};
use std::path::Path;

fn st<'a>(p: &'a Value, k: &str) -> Result<&'a str> {
    p[k].as_str()
        .ok_or_else(|| Error::Input(format!("missing text field '{k}'")))
}

fn opt<'a>(p: &'a Value, k: &str) -> Option<&'a str> {
    p[k].as_str().filter(|s| !s.is_empty())
}

pub fn dispatch(c: &mut Core, method: &str, p: &Value) -> Result<Value> {
    Ok(match method {
        "status" => json!({"policy": c.has_policy(), "records": c.records()?.len(), "models": c.models().len(), "audit_ok": c.verify_audit()?, "egress_scope": SCOPE_EGRESS}),
        "put" => json!({"id": c.put(st(p, "domain")?.parse()?, st(p, "kind")?, st(p, "text")?.as_bytes())?}),
        "get" => json!({"text": String::from_utf8_lossy(&c.get(st(p, "id")?)?)}),
        "records" => json!(c.records()?.into_iter().map(|(id, domain, kind)| json!({"id": id, "domain": domain, "kind": kind})).collect::<Vec<_>>()),
        "search" => json!(c.search(st(p, "query")?, p["k"].as_u64().unwrap_or(5) as usize).into_iter().map(|h| json!({"id": h.id, "kind": h.kind, "score": h.score})).collect::<Vec<_>>()),
        "import_csv" => json!({"rows": c.import_csv(st(p, "text")?)?}),
        "skill_save" => json!({"id": c.skill_save(st(p, "name")?, st(p, "description")?, st(p, "body")?)?}),
        "skills" => json!(c.skills()?.into_iter().map(|(id, name, description)| json!({"id": id, "name": name, "description": description})).collect::<Vec<_>>()),
        "values_get" => serde_json::to_value(c.values())?,
        "values_set" => {
            c.set_values(serde_json::from_value::<Values>(p.clone())?)?;
            json!({"ok": true})
        }
        "models" => json!(c.models().iter().map(|m| json!({"name": m.name, "role": m.role, "provider": m.provider, "base_url": m.base_url, "model": m.model, "has_key": m.api_key.is_some()})).collect::<Vec<_>>()),
        "model_add" => {
            c.add_model(serde_json::from_value::<ModelCfg>(p.clone())?)?;
            json!({"ok": true})
        }
        "model_remove" => {
            c.remove_model(st(p, "name")?)?;
            json!({"ok": true})
        }
        "pending" => json!(c.pending()),
        "grants" => json!(c.grants()),
        "grant_request" => {
            let scopes = p["scopes"].as_array().map(|a| a.iter().filter_map(|s| s.as_str().map(String::from)).collect()).unwrap_or_default();
            json!({"pending": c.request_grant(st(p, "requester")?, scopes, st(p, "purpose")?, p["ttl_s"].as_i64().unwrap_or(600))?})
        }
        "approve" => json!({"grant": c.approve(st(p, "pending")?)?}),
        "deny" => {
            c.deny(st(p, "pending")?)?;
            json!({"ok": true})
        }
        "revoke" => {
            c.revoke(st(p, "grant")?)?;
            json!({"ok": true})
        }
        "audit" => json!({"entries": c.audit_tail(p["n"].as_u64().unwrap_or(50) as usize)?, "verified": c.verify_audit()?}),
        "chat" => {
            let o = c.chat(st(p, "text")?, opt(p, "grant"))?;
            json!({"route": o.route, "why": o.why, "model": o.model, "answer": o.answer, "sources": o.sources.iter().map(|(id, kind)| json!({"id": id, "kind": kind})).collect::<Vec<_>>(), "sent": o.sent})
        }
        "chat_history" => json!(c.chat_history(p["n"].as_u64().unwrap_or(50) as usize)?),
        "policy_load" => {
            c.policy_load(st(p, "bundle")?, st(p, "sig")?, st(p, "guardian_pub")?)?;
            json!({"ok": true})
        }
        "propose" => json!({"proposal": c.propose(st(p, "tool")?, p["args"].clone(), st(p, "domain")?)?}),
        "proposals" => json!(c.proposals()),
        "approve_proposal" => json!({"token": c.approve_proposal(st(p, "id")?)?}),
        "execute" => c.execute(st(p, "id")?, st(p, "token")?)?,
        "undo" => c.undo(st(p, "id")?)?,
        "identity_link" => {
            c.identity_link(st(p, "a")?, st(p, "b")?)?;
            json!({"ok": true})
        }
        "identity_resolve" => json!({"root": c.identity_resolve(st(p, "anchor")?)}),
        "backup" => json!({"manifest": c.backup(Path::new(st(p, "dir")?))?}),
        other => return Err(Error::Input(format!("unknown method '{other}'"))),
    })
}
