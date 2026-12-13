//! M14: native desktop UI. Calls pao-core's JSON API in process (no HTTP).
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]
mod sound;
mod theme;

use gpui::{
    App, Application, Bounds, Context, Div, ElementInputHandler, Entity, EntityInputHandler,
    FocusHandle, FontWeight, KeyDownEvent, Pixels, ScrollHandle, SharedString, Stateful, TitlebarOptions,
    UTF16Selection, Window, WindowBounds, WindowOptions, canvas, div, fill, point, prelude::*, px,
    rgb, rgba, size,
};
use pao_core::{Core, api::dispatch};
use serde_json::{Value, json};
use sound::{Sfx, Sound};
use std::{collections::HashMap, ops::Range, path::Path, time::Instant};
use theme::*;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab { Chat, Consent, Vault, Skills, Actions, Models, Values, Audit }

const TABS: [(Tab, &str, &str); 8] = [
    (Tab::Chat, "Chat", "chat"),
    (Tab::Consent, "Consent", "shield"),
    (Tab::Vault, "Vault", "vault"),
    (Tab::Skills, "Skills", "spark"),
    (Tab::Actions, "Actions", "bolt"),
    (Tab::Models, "Models", "chip"),
    (Tab::Values, "Values", "sliders"),
    (Tab::Audit, "Audit", "list"),
];

const KINDS: [&str; 4] = ["note", "statement", "health", "identity"];
const DOMAINS: [&str; 2] = ["personal", "work"];
const TOOLS: [&str; 2] = ["send_email", "transfer"];
const ROLES: [&str; 2] = ["local", "cloud"];
const PROVIDERS: [&str; 2] = ["openai", "anthropic"];
const MULTILINE: [&str; 5] = ["note", "csv", "skill_body", "action_args", "policy_bundle"];

fn multiline(key: &str) -> bool { MULTILINE.contains(&key) }

struct PaoApp {
    core: Option<Core>,
    tab: Tab,
    status: String,
    failed: bool,
    /// Focused text field key ("chat", "note", "pass", …) and every form buffer, like the web UI.
    active: Option<&'static str>,
    fields: HashMap<&'static str, String>,
    kind: &'static str,
    domain: &'static str,
    tool: &'static str,
    action_domain: &'static str,
    model_role: &'static str,
    model_provider: &'static str,
    local_only: bool,
    allow_cloud: bool,
    hits: Vec<Value>,
    /// Data for the current tab, loaded on tab change and after actions (not every frame).
    data: Value,
    extra: Value,
    chat: Vec<(String, Value)>,
    grant: Option<String>,
    revealed: Option<(String, String)>,
    sound: Sound,
    focus: FocusHandle,
    scroll: ScrollHandle,
    start: Instant,
    pulse: Instant,
}

fn text(v: &Value) -> String { v.as_str().unwrap_or("").to_owned() }
fn list(v: &Value) -> Vec<Value> { v.as_array().cloned().unwrap_or_default() }
fn joined(v: &Value) -> String { list(v).iter().filter_map(|s| s.as_str()).collect::<Vec<_>>().join(", ") }
fn short(s: &str) -> String { s.chars().take(8).collect() }

impl PaoApp {
    fn val(&self, key: &'static str) -> String { self.fields.get(&key).cloned().unwrap_or_default() }
    fn set(&mut self, key: &'static str, v: impl Into<String>) { self.fields.insert(key, v.into()); }
    fn take(&mut self, key: &'static str) -> String { self.fields.remove(&key).unwrap_or_default() }

    fn call(&mut self, method: &str, params: Value) -> Result<Value, String> {
        let core = self.core.as_mut().ok_or("Vault is locked")?;
        dispatch(core, method, &params).map_err(|e| e.to_string())
    }

    fn report(&mut self, msg: impl Into<String>, failed: bool, sfx: Sfx) {
        self.status = msg.into();
        self.failed = failed;
        self.sound.play(sfx);
    }

    fn reload(&mut self) {
        let (a, b) = match self.tab {
            Tab::Chat => (Some(("grants", json!({}))), None),
            Tab::Consent => (Some(("pending", json!({}))), Some("grants")),
            Tab::Vault => (Some(("records", json!({}))), None),
            Tab::Skills => (Some(("skills", json!({}))), None),
            Tab::Actions => (Some(("proposals", json!({}))), None),
            Tab::Models => (Some(("models", json!({}))), None),
            Tab::Values => (Some(("values_get", json!({}))), None),
            Tab::Audit => (Some(("audit", json!({"n": 40}))), None),
        };
        let load = |this: &mut Self, m: &str, p: Value| this.call(m, p).unwrap_or_else(|e| {
            this.status = format!("Error: {e}");
            this.failed = true;
            Value::Null
        });
        self.data = match a { Some((m, p)) => load(self, m, p), None => Value::Null };
        self.extra = match b { Some(m) => load(self, m, json!({})), None => Value::Null };
        if self.tab == Tab::Chat {
            // Same sealed chat records as the web UI: restore them on unlock and tab switch.
            let hist = load(self, "chat_history", json!({"n": 50}));
            self.chat = list(&hist).into_iter().map(|h| (text(&h["question"]), h)).collect();
            if !self.chat.is_empty() { self.scroll.scroll_to_bottom(); }
        }
        if self.tab == Tab::Values {
            self.local_only = self.data["local_only"].as_bool().unwrap_or(false);
            self.allow_cloud = self.data["allow_cloud"].as_bool().unwrap_or(true);
            self.set("sensitive", joined(&self.data["sensitive_kinds"]));
        }
    }

    /// Run an action, show the result in the status bar, refresh the view.
    fn act(&mut self, method: &str, params: Value, ok_msg: &str, sfx: Sfx) {
        let result = self.call(method, params);
        self.reload();
        match result {
            Ok(_) => self.report(ok_msg, false, sfx),
            Err(e) => self.report(format!("Error: {e}"), true, Sfx::Error),
        }
    }

    fn go(&mut self, tab: Tab) {
        self.tab = tab;
        self.revealed = None;
        self.active = None;
        self.reload();
        self.sound.play(Sfx::Tick);
    }

    fn unlock(&mut self) {
        if self.val("pass").is_empty() { return; }
        let dir = std::env::var("PAO_DATA_DIR").unwrap_or_else(|_| "pao-data".into());
        let pass = self.take("pass");
        match Core::open(Path::new(&dir), &pass) {
            Ok(core) => {
                self.core = Some(core);
                self.tab = Tab::Chat;
                self.active = Some("chat");
                self.reload();
                self.pulse = Instant::now();
                self.report("Ready. Silence means no.", false, Sfx::Unlock);
            }
            Err(e) => self.report(format!("Cannot open the vault: {e}"), true, Sfx::Error),
        }
    }

    fn lock(&mut self) {
        self.core = None;
        self.fields.clear();
        self.active = Some("pass");
        self.chat.clear();
        self.hits.clear();
        self.grant = None;
        self.revealed = None;
        self.data = Value::Null;
        self.extra = Value::Null;
        self.report("", false, Sfx::Deny);
    }

    fn send(&mut self) {
        let q = self.take("chat").trim().to_owned();
        if q.is_empty() { return; }
        self.pulse = Instant::now();
        let grant = self.grant.clone().unwrap_or_default();
        match self.call("chat", json!({"text": q, "grant": grant})) {
            Ok(r) => {
                self.chat.push((q, r));
                self.scroll.scroll_to_bottom();
                self.report("Answered.", false, Sfx::Send);
            }
            Err(e) => {
                self.set("chat", q);
                self.report(format!("Error: {e}"), true, Sfx::Error);
            }
        }
    }

    fn store_note(&mut self) {
        let text = self.val("note");
        if text.trim().is_empty() { return self.report("Write a note first.", true, Sfx::Error); }
        let (kind, domain) = (self.kind, self.domain);
        match self.call("put", json!({"domain": domain, "kind": kind, "text": text})) {
            Ok(_) => { self.set("note", ""); self.reload(); self.report("Stored, sealed on this device.", false, Sfx::Ok); }
            Err(e) => self.report(format!("Error: {e}"), true, Sfx::Error),
        }
    }

    fn import_csv(&mut self) {
        let text = self.val("csv");
        if text.trim().is_empty() { return self.report("Paste a bank CSV first.", true, Sfx::Error); }
        match self.call("import_csv", json!({"text": text})) {
            Ok(v) => {
                let rows = v["rows"].as_u64().unwrap_or(0);
                self.set("csv", "");
                self.reload();
                self.report(format!("{rows} rows imported."), false, Sfx::Ok);
            }
            Err(e) => self.report(format!("Error: {e}"), true, Sfx::Error),
        }
    }

    fn run_search(&mut self) {
        let query = self.val("search");
        if query.trim().is_empty() { return self.report("Type a search query.", true, Sfx::Error); }
        match self.call("search", json!({"query": query, "k": 5})) {
            Ok(v) => {
                self.hits = list(&v);
                let n = self.hits.len();
                self.report(format!("{n} matches."), false, Sfx::Tick);
            }
            Err(e) => self.report(format!("Error: {e}"), true, Sfx::Error),
        }
    }

    fn do_backup(&mut self) {
        let dir = self.val("backup_dir");
        if dir.trim().is_empty() { return self.report("Enter a backup folder path.", true, Sfx::Error); }
        match self.call("backup", json!({"dir": dir})) {
            Ok(v) => self.report(format!("Saved {}", text(&v["manifest"])), false, Sfx::Ok),
            Err(e) => self.report(format!("Error: {e}"), true, Sfx::Error),
        }
    }

    fn save_skill(&mut self) {
        let (name, description, body) = (self.val("skill_name"), self.val("skill_desc"), self.val("skill_body"));
        if name.trim().is_empty() || body.trim().is_empty() {
            return self.report("Skill needs a name and steps.", true, Sfx::Error);
        }
        match self.call("skill_save", json!({"name": name, "description": description, "body": body})) {
            Ok(_) => {
                self.set("skill_name", "");
                self.set("skill_desc", "");
                self.set("skill_body", "");
                self.reload();
                self.report("Skill saved.", false, Sfx::Ok);
            }
            Err(e) => self.report(format!("Error: {e}"), true, Sfx::Error),
        }
    }

    fn propose_action(&mut self) {
        let raw = self.val("action_args");
        let args: Value = match serde_json::from_str(&raw) {
            Ok(v) => v,
            Err(e) => return self.report(format!("Invalid JSON: {e}"), true, Sfx::Error),
        };
        let (tool, domain) = (self.tool, self.action_domain);
        match self.call("propose", json!({"tool": tool, "domain": domain, "args": args})) {
            Ok(_) => {
                self.set("action_args", "");
                self.reload();
                self.report("Proposed. You decide.", false, Sfx::Ok);
            }
            Err(e) => self.report(format!("Error: {e}"), true, Sfx::Error),
        }
    }

    fn create_request(&mut self) {
        let (requester, purpose) = (self.val("grant_requester"), self.val("grant_purpose"));
        let scopes: Vec<String> = self.val("grant_scopes").split(',')
            .map(str::trim).filter(|s| !s.is_empty()).map(String::from).collect();
        let ttl: i64 = self.val("grant_ttl").trim().parse().unwrap_or(600);
        if requester.trim().is_empty() || purpose.trim().is_empty() {
            return self.report("Requester and purpose are required.", true, Sfx::Error);
        }
        match self.call("grant_request", json!({"requester": requester, "scopes": scopes, "purpose": purpose, "ttl_s": ttl})) {
            Ok(_) => { self.reload(); self.report("Request created. Silence means no.", false, Sfx::Tick); }
            Err(e) => self.report(format!("Error: {e}"), true, Sfx::Error),
        }
    }

    fn save_model(&mut self) {
        let (name, url, model) = (self.val("model_name"), self.val("model_url"), self.val("model_model"));
        let key = self.val("model_key");
        if name.trim().is_empty() || url.trim().is_empty() || model.trim().is_empty() {
            return self.report("Name, base URL and model are required.", true, Sfx::Error);
        }
        let (role, provider) = (self.model_role, self.model_provider);
        let api_key = if key.is_empty() { Value::Null } else { json!(key) };
        match self.call("model_add", json!({"name": name, "role": role, "provider": provider, "base_url": url, "model": model, "api_key": api_key})) {
            Ok(_) => {
                self.set("model_name", "");
                self.set("model_url", "");
                self.set("model_model", "");
                self.set("model_key", "");
                self.reload();
                self.report("Model saved.", false, Sfx::Ok);
            }
            Err(e) => self.report(format!("Error: {e}"), true, Sfx::Error),
        }
    }

    fn save_values(&mut self) {
        let kinds: Vec<String> = self.val("sensitive").split(',')
            .map(str::trim).filter(|s| !s.is_empty()).map(String::from).collect();
        match self.call("values_set", json!({"local_only": self.local_only, "allow_cloud": self.allow_cloud, "sensitive_kinds": kinds})) {
            Ok(_) => { self.reload(); self.report("Saved.", false, Sfx::Ok); }
            Err(e) => self.report(format!("Error: {e}"), true, Sfx::Error),
        }
    }

    fn load_policy(&mut self) {
        let (bundle, sig, guardian_pub) = (self.val("policy_bundle"), self.val("policy_sig"), self.val("policy_pub"));
        match self.call("policy_load", json!({"bundle": bundle, "sig": sig, "guardian_pub": guardian_pub})) {
            Ok(_) => { self.reload(); self.report("Policy verified and loaded.", false, Sfx::Ok); }
            Err(e) => self.report(format!("Error: {e}"), true, Sfx::Error),
        }
    }

    fn fill_model_preset(&mut self, name: &str, role: &'static str, provider: &'static str, url: &str, model: &str) {
        self.set("model_name", name);
        self.model_role = role;
        self.model_provider = provider;
        self.set("model_url", url);
        self.set("model_model", model);
        self.sound.play(Sfx::Tick);
    }

    fn submit(&mut self) {
        if self.core.is_none() { return self.unlock(); }
        match self.active {
            Some("chat") => self.send(),
            Some("note") => self.store_note(),
            Some("csv") => self.import_csv(),
            Some("search") => self.run_search(),
            Some("backup_dir") => self.do_backup(),
            Some("skill_name" | "skill_desc" | "skill_body") => self.save_skill(),
            Some("action_args") => self.propose_action(),
            Some("grant_requester" | "grant_scopes" | "grant_purpose" | "grant_ttl") => self.create_request(),
            Some("model_name" | "model_url" | "model_model" | "model_key") => self.save_model(),
            Some("sensitive") => self.save_values(),
            Some("policy_bundle" | "policy_sig" | "policy_pub") => self.load_policy(),
            _ => {}
        }
    }

    fn on_key(&mut self, ev: &KeyDownEvent, _: &mut Window, cx: &mut Context<Self>) {
        let Some(active) = self.active else { return; };
        let key = &ev.keystroke;
        match key.key.as_str() {
            "enter" if multiline(active) => {
                self.fields.entry(active).or_default().push('\n');
            }
            "enter" => self.submit(),
            "backspace" => { if let Some(buf) = self.fields.get_mut(active) { buf.pop(); } }
            "escape" => { self.fields.insert(active, String::new()); }
            "v" if key.modifiers.secondary() => {
                if let Some(t) = cx.read_from_clipboard().and_then(|c| c.text()) {
                    let keep_nl = multiline(active);
                    self.fields.entry(active).or_default()
                        .extend(t.chars().filter(|c| !c.is_control() || (*c == '\n' && keep_nl)));
                }
            }
            _ => return, // printable text arrives through EntityInputHandler
        }
        cx.stop_propagation();
        cx.notify();
    }

    // ───── building blocks ─────

    fn button(&self, id: impl Into<SharedString>, label: &str, kind: Kind,
        cx: &mut Context<Self>, f: impl Fn(&mut Self) + 'static) -> Stateful<Div> {
        let (bg, fg, border) = match kind {
            Kind::Solid => (rgb(INK).into(), rgb(BG), rgb(INK).into()),
            Kind::Ghost => (gpui::transparent_black(), rgb(INK), rgba(LINE).into()),
            Kind::Danger => (gpui::transparent_black(), rgb(BAD), rgba(0xff6b6b55).into()),
        };
        let bg: gpui::Hsla = bg;
        let border: gpui::Hsla = border;
        div().id(id.into()).flex_none().px_4().py_1p5().rounded_full().border_1()
            .border_color(border).bg(bg).text_color(fg).text_size(px(13.)).font_weight(FontWeight::MEDIUM)
            .cursor_pointer()
            .hover(|s| s.border_color(rgb(ACCENT)).opacity(0.9))
            .active(|s| s.opacity(0.6))
            .child(label.to_owned())
            .on_click(cx.listener(move |this, _, _, cx| { f(this); cx.notify(); }))
    }

    fn text_input(&self, key: &'static str, placeholder: &str, secret: bool, cx: &mut Context<Self>) -> Stateful<Div> {
        let focused = self.active == Some(key);
        let value = self.val(key);
        let empty = value.is_empty();
        let shown = if secret { "•".repeat(value.chars().count()) } else { value };
        // Keep the end of a long draft (and the caret) visible.
        let n = shown.chars().count();
        let tail: String = shown.chars().skip(n.saturating_sub(70)).collect();
        div().id(key).flex().flex_1().items_center().overflow_hidden().whitespace_nowrap()
            .px_3().py_2().rounded_lg().cursor_text()
            .border_1().border_color(if focused { rgb(ACCENT) } else { rgba(LINE) })
            .bg(rgb(if focused { RAISED } else { PANE }))
            .when(empty, |d| d.child(caret()))
            .child(div().text_color(rgb(if empty { FAINT } else { INK })).child(if empty { placeholder.to_owned() } else { tail }))
            .when(!empty && focused, |d| d.child(caret()))
            .on_click(cx.listener(move |t, _, window, cx| {
                t.active = Some(key);
                t.focus.focus(window);
                t.sound.play(Sfx::Tick);
                cx.notify();
            }))
    }

    fn text_area(&self, key: &'static str, placeholder: &str, cx: &mut Context<Self>) -> Stateful<Div> {
        let focused = self.active == Some(key);
        let value = self.val(key);
        let mut lines = div().flex().flex_col().gap_1();
        if value.is_empty() {
            lines = lines.child(div().text_color(rgb(FAINT)).child(placeholder.to_owned()));
            if focused { lines = lines.child(caret()); }
        } else {
            let parts: Vec<&str> = value.split('\n').collect();
            let last = parts.len().saturating_sub(1);
            for (i, line) in parts.into_iter().enumerate() {
                let mut row = div().flex().items_center().w_full().whitespace_normal().text_color(rgb(INK));
                row = row.child(if line.is_empty() { " ".to_owned() } else { line.to_owned() });
                if focused && i == last { row = row.child(caret()); }
                lines = lines.child(row);
            }
        }
        div().id(key).flex().flex_col().w_full().min_h(px(72.)).px_3().py_2()
            .rounded_lg().cursor_text()
            .border_1().border_color(if focused { rgb(ACCENT) } else { rgba(LINE) })
            .bg(rgb(if focused { RAISED } else { PANE }))
            .child(lines)
            .on_click(cx.listener(move |t, _, window, cx| {
                t.active = Some(key);
                t.focus.focus(window);
                t.sound.play(Sfx::Tick);
                cx.notify();
            }))
    }

    fn cycle_button(&self, id: impl Into<SharedString>, prefix: &str,
        options: &'static [&'static str], current: &'static str,
        cx: &mut Context<Self>, set: fn(&mut Self, &'static str)) -> Stateful<Div> {
        let label = format!("{prefix}: {current}");
        self.button(id, &label, Kind::Ghost, cx, move |t| {
            let next = options.iter().position(|o| *o == current).map_or(0, |p| (p + 1) % options.len());
            set(t, options[next]);
            t.sound.play(Sfx::Tick);
        })
    }

    /// Particle sphere. It stirs harder just after unlock and after each message.
    fn orb(&self, strength: f32) -> impl IntoElement {
        let t = self.start.elapsed().as_secs_f32() * 0.24;
        let energy = (-self.pulse.elapsed().as_secs_f32() * 1.4).exp();
        canvas(|_, _, _| (), move |b, _, window, _| {
            const N: usize = 1100;
            let (w, h) = (f32::from(b.size.width), f32::from(b.size.height));
            let (cx, cy) = (f32::from(b.origin.x) + w / 2., f32::from(b.origin.y) + h / 2.);
            let r = w.min(h) * 0.37;
            let (sn, cs) = (t + energy).sin_cos();
            for i in 0..N {
                let y = 1. - 2. * (i as f32 + 0.5) / N as f32;
                let ring = (1. - y * y).sqrt();
                let (sa, ca) = (i as f32 * 2.399963).sin_cos();
                let (x, z) = (ca * ring, sa * ring);
                let wave = 1. + (0.09 + energy * 0.14) * (y * 5. + t * 7.).sin() * (x * 4. - t * 5.).cos();
                let (rx, rz, ry) = ((x * cs - z * sn) * wave, (x * sn + z * cs) * wave, y * wave);
                let p = 1. / (1.6 - rz * 0.45);
                let depth = ((rz + 1.2) / 2.4).clamp(0., 1.);
                let alpha = ((0.18 + depth * depth * 0.75) * strength * 255.) as u32;
                let color = if rz > 0.55 { ACCENT } else { INK };
                let s = 0.6 + depth * 2.2;
                window.paint_quad(fill(
                    Bounds::new(point(px(cx + rx * r * p * 1.5), px(cy + ry * r * p * 1.5)), size(px(s), px(s))),
                    rgba((color << 8) | alpha.min(255)),
                ));
            }
        })
        .absolute().top_0().left_0().size_full()
    }

    // ───── screens ─────

    fn lock_view(&mut self, cx: &mut Context<Self>) -> Div {
        div().relative().size_full()
            .child(div().absolute().top_0().right_0().bottom_0().w_1_2().child(self.orb(1.)))
            .child(
                div().absolute().top_0().left_0().bottom_0().w(px(600.)).pl(px(64.)).flex().flex_col().justify_center().gap_4()
                    .child(div().flex().items_center().gap_2().child(icon("lock", ACCENT)).child("Private Agent One"))
                    .child(serif("Intelligence that", 68.).line_height(px(66.)))
                    .child(serif("answers to you.", 68.).line_height(px(66.)).italic().text_color(rgb(ACCENT)).mt(px(-16.)))
                    .child(muted("A private agent with a sealed memory. It thinks on your device and asks before anything leaves it.").max_w(px(400.)))
                    .child(
                        div().flex().items_center().w(px(400.)).p_1p5().rounded_full().border_1().border_color(rgb(ACCENT)).bg(rgb(PANE))
                            .child(self.text_input("pass", "Passphrase", true, cx))
                            .child(self.button("unlock", "Unlock →", Kind::Solid, cx, |t| t.unlock())),
                    )
                    .child(muted("First time? Your passphrase creates the vault. There is no recovery if you forget it.").max_w(px(400.)))
                    .child(div().h(px(20.)).text_size(px(13.)).text_color(rgb(BAD)).child(self.status.clone())),
            )
    }

    fn chat_view(&mut self, cx: &mut Context<Self>) -> Div {
        let mut col = column();
        if self.chat.is_empty() {
            let mut chips = div().flex().gap_2().justify_center().flex_wrap();
            for (i, q) in ["Summarize my recent notes", "Where did my money go?", "What do you know about me?"].into_iter().enumerate() {
                chips = chips.child(self.button(format!("chip{i}"), q, Kind::Ghost, cx, move |t| {
                    t.set("chat", q);
                    t.active = Some("chat");
                    t.sound.play(Sfx::Tick);
                }));
            }
            col = col.child(
                div().flex().flex_col().items_center().gap_3().pt(px(90.)).pb(px(40.))
                    .child(serif("What should we think about?", 52.))
                    .child(muted("Sensitive data stays local. Cloud needs a grant you approved."))
                    .child(chips),
            );
        }
        for (q, r) in &self.chat {
            let local = r["route"].as_str() == Some("local");
            let used = list(&r["sources"]).iter().map(|s| text(&s["kind"])).collect::<Vec<_>>().join(", ");
            let sent = text(&r["sent"]);
            col = col
                .child(div().flex().justify_end().child(div().max_w(px(520.)).px_4().py_2().rounded_xl().bg(rgb(INK)).text_color(rgb(BG)).child(q.clone())))
                .child(
                    card()
                        .child(div().flex().gap_2().child(pill(&text(&r["route"]), if local { OK } else { WARN })).child(muted(&text(&r["model"]))))
                        .child(text(&r["answer"]))
                        .child(muted(&format!("Why: {}", text(&r["why"]))))
                        .when(!used.is_empty(), |d| d.child(muted(&format!("Used: {used}"))))
                        .when(!sent.is_empty(), |d| d.child(muted("What left your device:")).child(div().text_size(px(12.)).child(sent))),
                );
        }
        col
    }

    fn composer(&mut self, cx: &mut Context<Self>) -> Div {
        let grants: Vec<Value> = list(&self.data).into_iter()
            .filter(|g| g["status"].as_str() == Some("active") && list(&g["scopes"]).iter().any(|s| s == "egress:cloud"))
            .collect();
        let ids: Vec<String> = grants.iter().map(|g| text(&g["id"])).collect();
        let label = self.grant.as_ref()
            .and_then(|id| grants.iter().find(|g| g["id"].as_str() == Some(id)))
            .map(|g| format!("Cloud grant: {} · {}", text(&g["requester"]), text(&g["purpose"])))
            .unwrap_or_else(|| "No cloud grant (stays on this device)".into());
        column().gap_2().p_2().rounded_xl().border_1().border_color(rgba(LINE)).bg(rgb(PANE))
            .child(div().flex().items_center().h(px(44.)).gap_2().child(self.text_input("chat", "Ask about your vault…", false, cx))
                .child(self.button("send", "Send", Kind::Solid, cx, |t| t.send())))
            .child(div().flex().child(self.button("grant", &label, Kind::Ghost, cx, move |t| {
                // Click cycles: none, then each active cloud grant, then none.
                let next = match &t.grant { None => 0, Some(g) => ids.iter().position(|i| i == g).map_or(ids.len(), |p| p + 1) };
                t.grant = ids.get(next).cloned();
                t.sound.play(Sfx::Tick);
            })))
    }

    fn consent_view(&mut self, cx: &mut Context<Self>) -> Div {
        let mut col = column().child(header("Consent inbox", "Silence means no. Approve exact terms or deny."));
        let pending = list(&self.data);
        if pending.is_empty() { col = col.child(muted("No pending requests.")); }
        for (i, p) in pending.iter().enumerate() {
            let (a, d) = (text(&p["id"]), text(&p["id"]));
            col = col.child(card()
                .child(strong(format!("{} wants: {}", text(&p["requester"]), joined(&p["scopes"]))))
                .child(muted(&format!("Purpose: {} · Duration: {} min", text(&p["purpose"]), p["ttl_s"].as_i64().unwrap_or(0) / 60)))
                .child(div().flex().gap_2()
                    .child(self.button(format!("approve{i}"), "Approve", Kind::Solid, cx, move |t| t.act("approve", json!({"pending": a}), "Approved.", Sfx::Ok)))
                    .child(self.button(format!("deny{i}"), "Deny", Kind::Ghost, cx, move |t| t.act("deny", json!({"pending": d}), "Denied.", Sfx::Deny)))));
        }
        col = col.child(serif("Grants", 28.).mt_3());
        for (i, g) in list(&self.extra).iter().rev().enumerate() {
            let active = g["status"].as_str() == Some("active");
            let id = text(&g["id"]);
            col = col.child(card().flex_row().items_center().justify_between()
                .child(div().flex().items_center().gap_2()
                    .child(pill(&text(&g["status"]), if active { OK } else { BAD }))
                    .child(strong(text(&g["requester"])))
                    .child(muted(&format!("{} · {}", joined(&g["scopes"]), text(&g["purpose"])))))
                .when(active, |row| row.child(self.button(format!("revoke{i}"), "Revoke", Kind::Danger, cx,
                    move |t| t.act("revoke", json!({"grant": id}), "Revoked. The next request with it is denied.", Sfx::Deny)))));
        }
        col.child(serif("Simulate an incoming request", 28.).mt_3())
            .child(card()
                .child(self.text_input("grant_requester", "Requester, e.g. app:budget", false, cx))
                .child(self.text_input("grant_scopes", "Scopes, comma separated", false, cx))
                .child(self.text_input("grant_purpose", "Purpose", false, cx))
                .child(self.text_input("grant_ttl", "Duration in seconds", false, cx))
                .child(self.button("simulate", "Create request", Kind::Solid, cx, |t| t.create_request())))
    }

    fn vault_view(&mut self, cx: &mut Context<Self>) -> Div {
        let recs = list(&self.data);
        let (kind, domain) = (self.kind, self.domain);
        let mut col = column()
            .child(header("Vault", &format!("{} sealed records", recs.len())))
            .child(card()
                .child(strong("New record".into()))
                .child(self.text_area("note", "Write a note or paste text to store (sealed on this device)", cx))
                .child(div().flex().items_center().gap_2()
                    .child(self.cycle_button("kind", "Kind", &KINDS, kind, cx, |t, v| t.kind = v))
                    .child(self.cycle_button("domain", "Domain", &DOMAINS, domain, cx, |t, v| t.domain = v))
                    .child(self.button("store", "Store", Kind::Solid, cx, |t| t.store_note()))))
            .child(card()
                .child(strong("Import statement (CSV)".into()))
                .child(self.text_area("csv", "Paste a bank CSV: date,description,amount", cx))
                .child(self.button("import", "Import", Kind::Solid, cx, |t| t.import_csv())))
            .child(card()
                .child(strong("Search".into()))
                .child(div().flex().items_center().gap_2()
                    .child(self.text_input("search", "Search your vault…", false, cx))
                    .child(self.button("search-go", "Search", Kind::Ghost, cx, |t| t.run_search()))))
            .child(card()
                .child(strong("Encrypted backup".into()))
                .child(muted("Writes ciphertext only to a folder you own (a synced drive works)."))
                .child(div().flex().items_center().gap_2()
                    .child(self.text_input("backup_dir", "Backup folder path, e.g. D:\\pao-backup", false, cx))
                    .child(self.button("backup", "Back up", Kind::Ghost, cx, |t| t.do_backup()))));
        for h in &self.hits {
            col = col.child(card()
                .child(pill(&text(&h["kind"]), INK))
                .child(muted(&format!("score {:.2} · {}", h["score"].as_f64().unwrap_or(0.), short(&text(&h["id"]))))));
        }
        col = col.child(serif(&format!("Records ({})", recs.len()), 28.).mt_3());
        for (i, r) in recs.iter().rev().take(60).enumerate() {
            let id = text(&r["id"]);
            let open = self.revealed.as_ref().filter(|(rid, _)| *rid == id).map(|(_, body)| body.clone());
            let is_open = open.is_some();
            col = col.child(card()
                .child(div().flex().items_center().justify_between()
                    .child(div().flex().items_center().gap_2().child(pill(&text(&r["kind"]), INK))
                        .child(muted(&format!("{} · {}", text(&r["domain"]), short(&id)))))
                    .child(self.button(format!("reveal{i}"), if is_open { "Hide" } else { "Reveal" }, Kind::Ghost, cx, move |t| {
                        if is_open { t.revealed = None; t.sound.play(Sfx::Tick); return; }
                        match t.call("get", json!({"id": id})) {
                            Ok(v) => { t.revealed = Some((id.clone(), text(&v["text"]))); t.sound.play(Sfx::Tick); }
                            Err(e) => t.report(format!("Error: {e}"), true, Sfx::Error),
                        }
                    })))
                .when_some(open, |d, body| d.child(div().text_size(px(13.)).child(body))));
        }
        col
    }

    fn skills_view(&mut self, cx: &mut Context<Self>) -> Div {
        let items = list(&self.data);
        let mut col = column()
            .child(header("Skills", "Procedures your agent can reuse. Stored sealed in your vault."))
            .child(card()
                .child(self.text_input("skill_name", "Name, e.g. monthly-budget", false, cx))
                .child(self.text_input("skill_desc", "When to use it", false, cx))
                .child(self.text_area("skill_body", "Steps", cx))
                .child(self.button("save-skill", "Save skill", Kind::Solid, cx, |t| t.save_skill())));
        if items.is_empty() { col = col.child(muted("No skills yet.")); }
        for s in items {
            col = col.child(card().child(strong(text(&s["name"]))).child(muted(&text(&s["description"]))));
        }
        col
    }

    fn actions_view(&mut self, cx: &mut Context<Self>) -> Div {
        let items = list(&self.data);
        let (tool, domain) = (self.tool, self.action_domain);
        let mut col = column()
            .child(header("Actions", "The agent proposes. You decide. (Simulated in this prototype.)"))
            .child(card()
                .child(strong("Propose an action".into()))
                .child(div().flex().items_center().gap_2()
                    .child(self.cycle_button("tool", "Tool", &TOOLS, tool, cx, |t, v| t.tool = v))
                    .child(self.cycle_button("act-domain", "Domain", &DOMAINS, domain, cx, |t, v| t.action_domain = v)))
                .child(self.text_area("action_args", "Arguments (JSON)", cx))
                .child(self.button("propose", "Propose", Kind::Solid, cx, |t| t.propose_action())));
        if items.is_empty() { col = col.child(muted("No proposals.")); }
        for (i, p) in items.iter().enumerate() {
            let id = text(&p["id"]);
            let status = text(&p["status"]);
            let undoable = status == "executed" && p["tool"].as_str() == Some("transfer");
            let undo_id = id.clone();
            col = col.child(card()
                .child(div().flex().items_center().gap_2().child(pill(&status, WARN)).child(strong(text(&p["tool"]))).child(muted(&text(&p["domain"]))))
                .child(div().text_size(px(12.)).text_color(rgb(MUTE)).child(p["args"].to_string()))
                .when(status == "pending", |d| d.child(div().flex().child(self.button(format!("run{i}"), "Approve and run", Kind::Solid, cx, move |t| {
                    let result = t.call("approve_proposal", json!({"id": id}))
                        .and_then(|tok| t.call("execute", json!({"id": id, "token": tok["token"]})));
                    t.reload();
                    match result {
                        Ok(_) => t.report("Done (simulated).", false, Sfx::Ok),
                        Err(e) => t.report(format!("Error: {e}"), true, Sfx::Error),
                    }
                }))))
                .when(undoable, |d| d.child(div().flex().child(self.button(format!("undo{i}"), "Undo", Kind::Ghost, cx,
                    move |t| t.act("undo", json!({"id": undo_id}), "Undone.", Sfx::Deny))))));
        }
        col
    }

    fn models_view(&mut self, cx: &mut Context<Self>) -> Div {
        let items = list(&self.data);
        let (role, provider) = (self.model_role, self.model_provider);
        let mut col = column()
            .child(header("Models", "Ollama or llama.cpp on this machine. Cloud models use your own keys."))
            .child(div().flex().items_center().gap_2().flex_wrap()
                .child(self.button("preset-ollama", "Ollama (local)", Kind::Ghost, cx, |t| t.fill_model_preset(
                    "Ollama (local)", "local", "openai", "http://127.0.0.1:11434/v1", "llama3.2")))
                .child(self.button("preset-openai", "OpenAI-compatible cloud", Kind::Ghost, cx, |t| t.fill_model_preset(
                    "OpenAI-compatible cloud", "cloud", "openai", "https://api.openai.com/v1", "")))
                .child(self.button("preset-anthropic", "Anthropic", Kind::Ghost, cx, |t| t.fill_model_preset(
                    "Anthropic", "cloud", "anthropic", "https://api.anthropic.com", ""))))
            .child(card()
                .child(self.text_input("model_name", "Name", false, cx))
                .child(div().flex().items_center().gap_2()
                    .child(self.cycle_button("m-role", "Role", &ROLES, role, cx, |t, v| t.model_role = v))
                    .child(self.cycle_button("m-prov", "Provider", &PROVIDERS, provider, cx, |t, v| t.model_provider = v)))
                .child(self.text_input("model_url", "Base URL", false, cx))
                .child(self.text_input("model_model", "Model name", false, cx))
                .child(self.text_input("model_key", "API key (cloud only)", true, cx))
                .child(self.button("save-model", "Save model", Kind::Solid, cx, |t| t.save_model())));
        if items.is_empty() { col = col.child(muted("No models yet. Chat works offline using only your vault.")); }
        for (i, m) in items.iter().enumerate() {
            let name = text(&m["name"]);
            let local = m["role"].as_str() == Some("local");
            col = col.child(card().flex_row().items_center().justify_between()
                .child(div().flex().items_center().gap_2().child(pill(&text(&m["role"]), if local { OK } else { WARN }))
                    .child(strong(name.clone())).child(muted(&format!("{} · {}", text(&m["model"]), text(&m["base_url"])))))
                .child(self.button(format!("rm{i}"), "Remove", Kind::Danger, cx,
                    move |t| t.act("model_remove", json!({"name": name}), "Removed.", Sfx::Deny))));
        }
        col
    }

    fn values_view(&mut self, cx: &mut Context<Self>) -> Div {
        let mut col = column().child(header("Your values", "These rules decide where your questions are answered."));
        if !self.data.is_object() { return col; }
        let (local, cloud) = (self.local_only, self.allow_cloud);
        col = col.child(card().flex_row().items_center().justify_between().child("Local-only mode (nothing ever leaves)")
            .child(div().id("local_only").w(px(42.)).h(px(24.)).p(px(3.)).flex().rounded_full().cursor_pointer()
                .bg(rgb(if local { ACCENT } else { RAISED }))
                .when(local, |d| d.justify_end())
                .child(div().size(px(18.)).rounded_full().bg(rgb(INK)))
                .on_click(cx.listener(|t, _, _, cx| {
                    t.local_only = !t.local_only;
                    t.sound.play(Sfx::Tick);
                    cx.notify();
                }))));
        col = col.child(card().flex_row().items_center().justify_between().child("Allow cloud models when safe")
            .child(div().id("allow_cloud").w(px(42.)).h(px(24.)).p(px(3.)).flex().rounded_full().cursor_pointer()
                .bg(rgb(if cloud { ACCENT } else { RAISED }))
                .when(cloud, |d| d.justify_end())
                .child(div().size(px(18.)).rounded_full().bg(rgb(INK)))
                .on_click(cx.listener(|t, _, _, cx| {
                    t.allow_cloud = !t.allow_cloud;
                    t.sound.play(Sfx::Tick);
                    cx.notify();
                }))));
        col = col
            .child(card()
                .child(muted("Kinds treated as sensitive (always local):"))
                .child(self.text_input("sensitive", "statement, health, identity, ledger, chat", false, cx))
                .child(self.button("save-values", "Save", Kind::Solid, cx, |t| t.save_values())))
            .child(serif("Employer policy", 28.).mt_3())
            .child(muted("A signed guardian bundle governs the work domain only. It can never touch personal data."))
            .child(card()
                .child(self.text_area("policy_bundle", "Guardian policy bundle (JSON)", cx))
                .child(self.text_input("policy_sig", "Signature (hex)", false, cx))
                .child(self.text_input("policy_pub", "Guardian public key (hex)", false, cx))
                .child(self.button("load-policy", "Load policy", Kind::Solid, cx, |t| t.load_policy())));
        col
    }

    fn audit_view(&mut self) -> Div {
        let ok = self.data["verified"].as_bool().unwrap_or(false);
        let mut col = column()
            .child(header("Audit trail", "Every action leaves a signed, hash-chained receipt."))
            .child(div().flex().child(pill(if ok { "Chain verified" } else { "TAMPERING DETECTED" }, if ok { OK } else { BAD })));
        for e in list(&self.data["entries"]) {
            col = col.child(card().flex_row().justify_between()
                .child(strong(text(&e["event"]["event"])))
                .child(muted(&format!("seq {}", e["seq"]))));
        }
        col
    }

    fn dock(&mut self, cx: &mut Context<Self>) -> Div {
        let mut bar = div().flex().items_center().gap_0p5().p_1().rounded_full().border_1().border_color(rgba(LINE)).bg(rgb(PANE));
        for (i, (tab, label, glyph)) in TABS.into_iter().enumerate() {
            let on = self.tab == tab;
            let color = if on { BG } else { MUTE };
            bar = bar.child(div().id(("tab", i)).flex().items_center().gap_1p5().px_3().py_1p5().rounded_full().cursor_pointer()
                .text_size(px(13.)).text_color(rgb(color))
                .when(on, |d| d.bg(rgb(INK)))
                .when(!on, |d| d.hover(|s| s.bg(rgb(RAISED))))
                .child(icon(glyph, color)).child(label)
                .on_click(cx.listener(move |t, _, _, cx| { t.go(tab); cx.notify(); })));
        }
        let speaker = if self.sound.muted { "mute" } else { "volume" };
        bar = bar
            .child(round_icon("sound", speaker).on_click(cx.listener(|t, _, _, cx| {
                t.sound.muted = !t.sound.muted;
                t.sound.play(Sfx::Tick);
                cx.notify();
            })))
            .child(round_icon("lock-now", "lock").on_click(cx.listener(|t, _, _, cx| { t.lock(); cx.notify(); })));
        div().flex().justify_center().pt_4().pb_2().child(bar)
    }
}

impl Render for PaoApp {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        // Animate only where the orb is shown, and only while the window is active.
        let orb_visible = self.core.is_none() || (self.tab == Tab::Chat && self.chat.is_empty());
        if orb_visible && window.is_window_active() { window.request_animation_frame(); }

        let focus = self.focus.clone();
        let view: Entity<Self> = cx.entity();
        let input = canvas(|_, _, _| (), move |bounds, _, window, cx| {
            window.handle_input(&focus, ElementInputHandler::new(bounds, view), cx);
        })
        .absolute().size_full();

        let root = div().track_focus(&self.focus).on_key_down(cx.listener(Self::on_key))
            .relative().size_full().bg(rgb(BG)).text_color(rgb(INK)).text_size(px(14.)).font_family("Geist")
            .child(input);

        if self.core.is_none() {
            return root.child(self.lock_view(cx));
        }
        let body = match self.tab {
            Tab::Chat => self.chat_view(cx),
            Tab::Consent => self.consent_view(cx),
            Tab::Vault => self.vault_view(cx),
            Tab::Skills => self.skills_view(cx),
            Tab::Actions => self.actions_view(cx),
            Tab::Models => self.models_view(cx),
            Tab::Values => self.values_view(cx),
            Tab::Audit => self.audit_view(),
        };
        root.child(
            div().relative().flex().flex_col().size_full()
                .when(orb_visible, |d| d.child(self.orb(0.45)))
                .child(self.dock(cx))
                // A distinct id per tab keeps each tab's scroll position separate.
                .child(div().id(("body", self.tab as usize)).flex_1().min_h_0().overflow_y_scroll().px_6().py_4()
                    .when(self.tab == Tab::Chat, |d| d.track_scroll(&self.scroll))
                    .child(div().flex().justify_center().child(body)))
                .when(self.tab == Tab::Chat, |d| d.child(div().flex().justify_center().px_6().child(self.composer(cx))))
                .child(div().h(px(32.)).flex().items_center().justify_center().text_size(px(12.))
                    .text_color(rgb(if self.failed { BAD } else { MUTE })).child(self.status.clone())),
        )
    }
}

/// Receives typed text (including IME and, on Windows, ordinary WM_CHAR input).
impl EntityInputHandler for PaoApp {
    fn text_for_range(&mut self, _: Range<usize>, _: &mut Option<Range<usize>>, _: &mut Window, _: &mut Context<Self>) -> Option<String> { None }
    fn selected_text_range(&mut self, _: bool, _: &mut Window, _: &mut Context<Self>) -> Option<UTF16Selection> {
        let end = self.active.and_then(|k| self.fields.get(&k)).map(|s| s.encode_utf16().count()).unwrap_or(0);
        Some(UTF16Selection { range: end..end, reversed: false })
    }
    fn marked_text_range(&self, _: &mut Window, _: &mut Context<Self>) -> Option<Range<usize>> { None }
    fn unmark_text(&mut self, _: &mut Window, _: &mut Context<Self>) {}
    fn replace_text_in_range(&mut self, _: Option<Range<usize>>, new: &str, _: &mut Window, cx: &mut Context<Self>) {
        let Some(active) = self.active else { return; };
        if self.core.is_none() && active != "pass" { return; }
        let keep_nl = multiline(active);
        self.fields.entry(active).or_default()
            .extend(new.chars().filter(|c| !c.is_control() || (*c == '\n' && keep_nl)));
        cx.notify();
    }
    // Composition previews are ignored; the committed text arrives via replace_text_in_range.
    fn replace_and_mark_text_in_range(&mut self, _: Option<Range<usize>>, _: &str, _: Option<Range<usize>>, _: &mut Window, _: &mut Context<Self>) {}
    fn bounds_for_range(&mut self, _: Range<usize>, bounds: Bounds<Pixels>, _: &mut Window, _: &mut Context<Self>) -> Option<Bounds<Pixels>> { Some(bounds) }
    fn character_index_for_point(&mut self, _: gpui::Point<Pixels>, _: &mut Window, _: &mut Context<Self>) -> Option<usize> { None }
}

fn main() {
    Application::new().with_assets(Icons).run(|cx: &mut App| {
        if let Err(e) = cx.text_system().add_fonts(fonts()) {
            eprintln!("Fonts not loaded, using system fonts: {e}");
        }
        cx.on_window_closed(|cx| if cx.windows().is_empty() { cx.quit() }).detach();
        let bounds = Bounds::centered(None, size(px(1120.), px(740.)), cx);
        cx.open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                window_min_size: Some(size(px(980.), px(660.))),
                titlebar: Some(TitlebarOptions { title: Some("Private Agent One".into()), ..Default::default() }),
                ..Default::default()
            },
            |window, cx| {
                cx.new(|cx| {
                    let focus = cx.focus_handle();
                    focus.focus(window);
                    PaoApp {
                        core: None, tab: Tab::Chat, status: String::new(), failed: false,
                        active: Some("pass"),
                        fields: HashMap::from([
                            ("action_args", r#"{"to":"amy@corp.example","subject":"Hi","body":"Hello"}"#.into()),
                            ("grant_requester", "app:budget".into()),
                            ("grant_scopes", "vault:read:note, egress:cloud".into()),
                            ("grant_purpose", "monthly budget".into()),
                            ("grant_ttl", "600".into()),
                        ]),
                        kind: "note", domain: "personal", tool: "send_email", action_domain: "personal",
                        model_role: "local", model_provider: "openai", local_only: false, allow_cloud: true,
                        hits: Vec::new(), data: Value::Null, extra: Value::Null,
                        chat: Vec::new(), grant: None, revealed: None, sound: Sound::new(),
                        focus, scroll: ScrollHandle::new(), start: Instant::now(), pulse: Instant::now(),
                    }
                })
            },
        )
        .expect("open window");
        cx.activate(true);
    });
}

