use ed25519_dalek::{Signer, SigningKey};
use pao_core::{Core, SCOPE_EGRESS, api::dispatch, error::Error, models::ModelCfg, vault::Domain};
use serde_json::{Value, json};
use std::{
    io::{Read, Write},
    net::TcpListener,
    sync::{Arc, Mutex},
    thread,
};

fn grant(c: &mut Core, scopes: Vec<String>) -> String {
    let p = c.request_grant("app", scopes, "p", 300).unwrap();
    c.approve(&p).unwrap()
}

fn open(dir: &tempfile_dir::Dir) -> Core {
    Core::open(dir.path(), "test-pass").unwrap()
}

/// Tiny temp dir helper (no extra dependency).
mod tempfile_dir {
    pub struct Dir(std::path::PathBuf);
    impl Dir {
        pub fn new() -> Self {
            let p = std::env::temp_dir().join(format!("pao-test-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&p).unwrap();
            Dir(p)
        }
        pub fn path(&self) -> &std::path::Path {
            &self.0
        }
    }
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
}

/// Mock provider: records every request body it receives and answers with `reply`.
fn mock_server(reply: &'static str) -> (String, Arc<Mutex<Vec<String>>>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(vec![]));
    let s2 = Arc::clone(&seen);
    thread::spawn(move || {
        for mut s in l.incoming().flatten() {
            let mut buf = vec![0u8; 65536];
            let mut n = 0;
            loop {
                let k = s.read(&mut buf[n..]).unwrap_or(0);
                n += k;
                let text = String::from_utf8_lossy(&buf[..n]).to_string();
                if let Some(h) = text.find("\r\n\r\n") {
                    let len = text
                        .to_lowercase()
                        .split("content-length:")
                        .nth(1)
                        .and_then(|r| r.split("\r\n").next())
                        .and_then(|v| v.trim().parse::<usize>().ok())
                        .unwrap_or(0);
                    if n >= h + 4 + len || k == 0 {
                        s2.lock().unwrap().push(text[h + 4..].to_string());
                        break;
                    }
                } else if k == 0 {
                    break;
                }
            }
            let body = reply.to_string();
            let _ = write!(
                s,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
        }
    });
    (url, seen)
}

#[test]
fn local_chat_without_any_model_uses_vault_only() {
    let d = tempfile_dir::Dir::new();
    let mut c = open(&d);
    c.put(Domain::Personal, "note", b"Wifi password is blue-heron-42")
        .unwrap();
    let out = c.chat("what is the wifi password", None).unwrap();
    assert_eq!(out.route, "local");
    assert!(out.answer.contains("blue-heron-42") && out.model == "offline-stub");
}

#[test]
fn chat_history_is_saved_and_survives_restart() {
    let d = tempfile_dir::Dir::new();
    {
        let mut c = open(&d);
        let out = c.chat("what is the wifi password", None).unwrap();
        let h = c.chat_history(50).unwrap();
        assert_eq!(h.len(), 1);
        assert_eq!(h[0]["question"], "what is the wifi password");
        assert_eq!(h[0]["answer"], out.answer);
    }
    let c = open(&d);
    let h = c.chat_history(50).unwrap();
    assert_eq!(h.len(), 1);
    assert_eq!(h[0]["question"], "what is the wifi password");
}

#[test]
fn sensitive_data_never_goes_to_cloud_even_with_a_grant() {
    let d = tempfile_dir::Dir::new();
    let mut c = open(&d);
    let (url, seen) = mock_server(r#"{"choices":[{"message":{"content":"x"}}]}"#);
    c.add_model(ModelCfg {
        name: "cloud1".into(),
        role: "cloud".into(),
        provider: "openai".into(),
        base_url: url,
        model: "m".into(),
        api_key: Some("k".into()),
    })
    .unwrap();
    c.import_csv("date,description,amount\n2026-11-01,Salary,50000\n")
        .unwrap();
    let g = grant(
        &mut c,
        vec![SCOPE_EGRESS.into(), "vault:read:statement".into()],
    );
    let out = c.chat("show my salary statement", Some(&g)).unwrap();
    assert_eq!(out.route, "local", "{}", out.why);
    assert!(
        seen.lock().unwrap().is_empty(),
        "nothing may reach the cloud"
    );
}

#[test]
fn cloud_route_sends_only_redacted_text_and_rehydrates() {
    let d = tempfile_dir::Dir::new();
    let mut c = open(&d);
    let (url, seen) =
        mock_server(r#"{"choices":[{"message":{"content":"Write to <EMAIL_0> soon"}}]}"#);
    c.add_model(ModelCfg {
        name: "cloud1".into(),
        role: "cloud".into(),
        provider: "openai".into(),
        base_url: url,
        model: "m".into(),
        api_key: Some("sk-secret".into()),
    })
    .unwrap();
    c.put(
        Domain::Personal,
        "note",
        b"Contact for the garden project is rita@example.com",
    )
    .unwrap();
    let g = grant(&mut c, vec![SCOPE_EGRESS.into(), "vault:read:note".into()]);
    let out = c
        .chat("who is the garden project contact", Some(&g))
        .unwrap();
    assert_eq!(out.route, "cloud");
    assert!(
        out.answer.contains("rita@example.com"),
        "rehydrated locally: {}",
        out.answer
    );
    let wire = seen.lock().unwrap().join("\n");
    assert!(
        !wire.contains("rita@example.com"),
        "raw email must not leave: {wire}"
    );
    assert!(wire.contains("<EMAIL_0>"));
    assert!(c.verify_audit().unwrap());
}

#[test]
fn anthropic_adapter_speaks_messages_api() {
    let d = tempfile_dir::Dir::new();
    let mut c = open(&d);
    let (url, seen) = mock_server(r#"{"content":[{"type":"text","text":"hello from claude"}]}"#);
    c.add_model(ModelCfg {
        name: "claude".into(),
        role: "cloud".into(),
        provider: "anthropic".into(),
        base_url: url,
        model: "claude-sonnet-5-5".into(),
        api_key: Some("k".into()),
    })
    .unwrap();
    c.put(Domain::Personal, "note", b"The garden meeting is on Friday")
        .unwrap();
    let g = grant(&mut c, vec![SCOPE_EGRESS.into(), "vault:read:note".into()]);
    assert_eq!(
        c.chat("when is the garden meeting", Some(&g))
            .unwrap()
            .answer,
        "hello from claude"
    );
    let wire = seen.lock().unwrap().join("\n");
    assert!(wire.contains("claude-sonnet-5-5") && wire.contains("max_tokens"));
}

#[test]
fn no_egress_grant_means_no_cloud() {
    let d = tempfile_dir::Dir::new();
    let mut c = open(&d);
    let (url, seen) = mock_server(r#"{"choices":[{"message":{"content":"x"}}]}"#);
    c.add_model(ModelCfg {
        name: "c".into(),
        role: "cloud".into(),
        provider: "openai".into(),
        base_url: url,
        model: "m".into(),
        api_key: None,
    })
    .unwrap();
    let out = c.chat("hello there", None).unwrap();
    assert_eq!(out.route, "local");
    assert!(seen.lock().unwrap().is_empty());
}

#[test]
fn revoked_grant_stops_cloud_and_survives_restart() {
    let d = tempfile_dir::Dir::new();
    let g;
    {
        let mut c = open(&d);
        g = grant(&mut c, vec!["x".into()]);
        c.revoke(&g).unwrap();
    }
    let mut c = open(&d);
    assert!(
        matches!(
            c.check(&g, "x").unwrap(),
            pao_core::consent::Decision::Deny(_)
        ),
        "revoke must hold after restart"
    );
}

#[test]
fn guardian_policy_blocks_external_work_email_but_not_personal() {
    let d = tempfile_dir::Dir::new();
    let mut c = open(&d);
    let key = SigningKey::from_bytes(&[7u8; 32]);
    let bundle = r#"{"domain":"work","deny":[{"action":"send_email","unless_recipient_domain_in":["corp.example"]}]}"#;
    let sig = hex::encode(key.sign(bundle.as_bytes()).to_bytes());
    let pubk = hex::encode(key.verifying_key().to_bytes());
    assert!(
        c.policy_load(bundle, &"00".repeat(64), &pubk).is_err(),
        "bad signature rejected"
    );
    c.policy_load(bundle, &sig, &pubk).unwrap();
    let run = |c: &mut Core, domain: &str, to: &str| {
        let p = c
            .propose(
                "send_email",
                json!({"to": to, "subject": "s", "body": "b"}),
                domain,
            )
            .unwrap();
        let t = c.approve_proposal(&p).unwrap();
        c.execute(&p, &t)
    };
    assert!(matches!(
        run(&mut c, "work", "bob@gmail.com"),
        Err(Error::Denied(_))
    ));
    assert!(run(&mut c, "work", "amy@corp.example").is_ok());
    assert!(
        run(&mut c, "personal", "bob@gmail.com").is_ok(),
        "policy never touches personal life"
    );
}

#[test]
fn approval_token_is_required_single_use_and_bound() {
    let d = tempfile_dir::Dir::new();
    let mut c = open(&d);
    let p = c
        .propose(
            "transfer",
            json!({"amount": 500, "from": "a", "to": "b"}),
            "personal",
        )
        .unwrap();
    assert!(matches!(c.execute(&p, "forged"), Err(Error::Denied(_))));
    let t = c.approve_proposal(&p).unwrap();
    let other = c
        .propose("transfer", json!({"amount": 1}), "personal")
        .unwrap();
    assert!(
        matches!(c.execute(&other, &t), Err(Error::Denied(_))),
        "token bound to its proposal"
    );
    c.execute(&p, &t).unwrap();
    assert!(
        matches!(c.execute(&p, &t), Err(Error::Denied(_))),
        "single use"
    );
    c.undo(&p).unwrap();
}

#[test]
fn backup_is_ciphertext_and_restores_with_passphrase_only() {
    let d = tempfile_dir::Dir::new();
    let (store, target) = (tempfile_dir::Dir::new(), tempfile_dir::Dir::new());
    let name = {
        let mut c = open(&d);
        c.put(Domain::Personal, "note", b"TOP-SECRET-PLAINTEXT")
            .unwrap();
        c.backup(store.path()).unwrap()
    };
    for f in std::fs::read_dir(store.path()).unwrap().flatten() {
        let bytes = std::fs::read(f.path()).unwrap();
        assert!(
            !String::from_utf8_lossy(&bytes).contains("TOP-SECRET-PLAINTEXT"),
            "store must hold ciphertext only"
        );
    }
    let ls = pao_core::backup::LocalDirStore(store.path().into());
    assert!(pao_core::backup::restore(&ls, &name, target.path(), "wrong").is_err());
    assert!(
        !target.path().join("vault.db").exists(),
        "failed restore leaves nothing behind"
    );
    assert_eq!(
        pao_core::backup::restore(&ls, &name, target.path(), "test-pass").unwrap(),
        1
    );
    let c2 = Core::open(target.path(), "test-pass").unwrap();
    let (id, _, _) = c2.records().unwrap().remove(0);
    assert_eq!(&*c2.get(&id).unwrap(), b"TOP-SECRET-PLAINTEXT");
}

#[test]
fn identity_skills_search_and_dispatch() {
    let d = tempfile_dir::Dir::new();
    let mut c = open(&d);
    c.identity_link("Rahul@Example.com", "98765 43210").unwrap();
    assert_eq!(
        c.identity_resolve("rahul@example.com"),
        c.identity_resolve("+919876543210")
    );
    c.skill_save(
        "monthly-budget",
        "Summarise spending by category",
        "1. read statements 2. group 3. total",
    )
    .unwrap();
    assert_eq!(c.skills().unwrap()[0].1, "monthly-budget");
    let hits = dispatch(
        &mut c,
        "search",
        &json!({"query": "summarise spending", "k": 3}),
    )
    .unwrap();
    assert_eq!(hits[0]["kind"], "skill");
    assert!(dispatch(&mut c, "nope", &Value::Null).is_err());
}

#[test]
fn csv_import_rejects_bad_files_and_index_survives_restart() {
    let d = tempfile_dir::Dir::new();
    {
        let mut c = open(&d);
        assert!(c.import_csv("a,b\n1,2\n").is_err());
        assert_eq!(
            c.import_csv("Date,Narration,Amount\n2026-11-02,Swiggy dinner,\"1,250.00\"\n")
                .unwrap(),
            1
        );
    }
    assert_eq!(open(&d).search("swiggy dinner", 3).len(), 1);
}
