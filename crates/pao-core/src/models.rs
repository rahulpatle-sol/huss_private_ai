//! M7 + M9: model adapters behind one trait. "Local" = any OpenAI-compatible server on this
//! machine (Ollama, llama.cpp server, LM Studio). Cloud = the user's own keys. Fan-out runs
//! providers in parallel with a timeout so one slow provider never blocks the answer.
use crate::error::{Error, Result};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    sync::{Arc, mpsc},
    time::Duration,
};

pub trait Model: Send + Sync {
    fn name(&self) -> String;
    fn complete(&self, prompt: &str) -> Result<String>;
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelCfg {
    pub name: String,
    pub role: String,     // "local" | "cloud"
    pub provider: String, // "openai" (OpenAI-compatible) | "anthropic"
    pub base_url: String,
    pub model: String,
    #[serde(default)]
    pub api_key: Option<String>,
}

fn post_json(
    url: &str,
    headers: &[(&str, String)],
    body: &Value,
    timeout: Duration,
) -> Result<Value> {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(timeout))
        .build()
        .into();
    let mut req = agent.post(url);
    for (k, v) in headers {
        req = req.header(*k, v.as_str());
    }
    let mut resp = req
        .send_json(body)
        .map_err(|e| Error::Http(e.to_string()))?;
    resp.body_mut()
        .read_json::<Value>()
        .map_err(|e| Error::Http(e.to_string()))
}

pub struct OpenAiCompat(pub ModelCfg);
pub struct Anthropic(pub ModelCfg);
pub struct Stub;

impl Model for OpenAiCompat {
    fn name(&self) -> String {
        self.0.name.clone()
    }
    fn complete(&self, prompt: &str) -> Result<String> {
        let c = &self.0;
        let mut h = vec![];
        if let Some(k) = &c.api_key {
            h.push(("authorization", format!("Bearer {k}")));
        }
        let url = format!("{}/chat/completions", c.base_url.trim_end_matches('/'));
        let v = post_json(
            &url,
            &h,
            &json!({"model": c.model, "messages": [{"role": "user", "content": prompt}]}),
            Duration::from_secs(120),
        )?;
        v["choices"][0]["message"]["content"]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| Error::Http(format!("unexpected reply: {v}")))
    }
}

impl Model for Anthropic {
    fn name(&self) -> String {
        self.0.name.clone()
    }
    fn complete(&self, prompt: &str) -> Result<String> {
        let c = &self.0;
        let h = [
            ("x-api-key", c.api_key.clone().unwrap_or_default()),
            ("anthropic-version", "2023-06-01".to_owned()),
        ];
        let url = format!("{}/v1/messages", c.base_url.trim_end_matches('/'));
        let v = post_json(
            &url,
            &h,
            &json!({"model": c.model, "max_tokens": 1024, "messages": [{"role": "user", "content": prompt}]}),
            Duration::from_secs(120),
        )?;
        v["content"][0]["text"]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| Error::Http(format!("unexpected reply: {v}")))
    }
}

/// Works with no model installed: returns the most relevant lines from your own vault.
impl Model for Stub {
    fn name(&self) -> String {
        "offline-stub".into()
    }
    fn complete(&self, prompt: &str) -> Result<String> {
        let ctx = prompt
            .split("CONTEXT:")
            .nth(1)
            .and_then(|s| s.split("QUESTION:").next())
            .unwrap_or("");
        let lines: Vec<&str> = ctx
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && *l != "---")
            .take(4)
            .collect();
        Ok(if lines.is_empty() {
            "I found nothing relevant in your vault. Add notes or import a statement, or connect a local model (Ollama) in Models.".into()
        } else {
            format!(
                "(offline mode, no model connected) Most relevant from your vault:\n{}",
                lines.join("\n")
            )
        })
    }
}

pub fn adapter(c: &ModelCfg) -> Arc<dyn Model> {
    if c.provider == "anthropic" {
        Arc::new(Anthropic(c.clone()))
    } else {
        Arc::new(OpenAiCompat(c.clone()))
    }
}

pub fn fan_out(
    models: &[Arc<dyn Model>],
    prompt: &str,
    timeout: Duration,
) -> Vec<(String, Result<String>)> {
    let (tx, rx) = mpsc::channel();
    for m in models {
        let (tx, m, prompt) = (tx.clone(), Arc::clone(m), prompt.to_owned());
        std::thread::spawn(move || {
            let _ = tx.send((m.name(), m.complete(&prompt)));
        });
    }
    drop(tx);
    let deadline = std::time::Instant::now() + timeout;
    let mut out = vec![];
    while out.len() < models.len() {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        match rx.recv_timeout(left) {
            Ok(r) => out.push(r),
            Err(_) => break,
        }
    }
    out
}
