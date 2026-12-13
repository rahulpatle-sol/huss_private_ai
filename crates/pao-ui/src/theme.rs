//! Colors, fonts, icons and small shared elements.
use gpui::{AssetSource, Div, FontWeight, SharedString, Stateful, Svg, div, prelude::*, px, rgb, rgba, svg};
use std::borrow::Cow;

pub const BG: u32 = 0x060607;
pub const PANE: u32 = 0x111113;
pub const RAISED: u32 = 0x232326;
pub const INK: u32 = 0xece9e2;
pub const MUTE: u32 = 0x8d8a85;
pub const FAINT: u32 = 0x68655f;
/// RGBA
pub const LINE: u32 = 0xece9e21c;
pub const ACCENT: u32 = 0xff6a3d;
pub const OK: u32 = 0x7ddc9a;
pub const WARN: u32 = 0xffc061;
pub const BAD: u32 = 0xff6b6b;

#[derive(Clone, Copy)]
pub enum Kind { Solid, Ghost, Danger }

pub fn fonts() -> Vec<Cow<'static, [u8]>> {
    vec![
        Cow::Borrowed(include_bytes!("../assets/fonts/Geist_400Regular.ttf")),
        Cow::Borrowed(include_bytes!("../assets/fonts/Geist_500Medium.ttf")),
        Cow::Borrowed(include_bytes!("../assets/fonts/InstrumentSerif_400Regular.ttf")),
        Cow::Borrowed(include_bytes!("../assets/fonts/InstrumentSerif_400Regular_Italic.ttf")),
    ]
}

/// SVG icons compiled into the binary.
pub struct Icons;

impl AssetSource for Icons {
    fn load(&self, path: &str) -> anyhow::Result<Option<Cow<'static, [u8]>>> {
        let body = match path {
            "chat" => r#"<path d="M21 11.5a8.5 8 0 0 1-12.4 7.1L3 20l1.6-4.7A8 8 0 1 1 21 11.5z"/>"#,
            "shield" => r#"<path d="M12 3l8 3v6c0 4.5-3.4 7.8-8 9-4.6-1.2-8-4.5-8-9V6z"/><path d="M9 12l2 2 4-4"/>"#,
            "vault" => r#"<rect x="3" y="4" width="18" height="16" rx="3"/><circle cx="12" cy="12" r="3.5"/>"#,
            "spark" => r#"<path d="M12 3l2.3 6.7L21 12l-6.7 2.3L12 21l-2.3-6.7L3 12l6.7-2.3z"/>"#,
            "bolt" => r#"<path d="M13 3L5 14h6l-1 7 8-11h-6z"/>"#,
            "chip" => r#"<rect x="6" y="6" width="12" height="12" rx="2"/><path d="M9 3v3M15 3v3M9 18v3M15 18v3M3 9h3M3 15h3M18 9h3M18 15h3"/>"#,
            "sliders" => r#"<path d="M4 7h10M18 7h2M4 17h2M10 17h10"/><circle cx="16" cy="7" r="2"/><circle cx="8" cy="17" r="2"/>"#,
            "list" => r#"<path d="M8 6h12M8 12h12M8 18h12M4 6h.1M4 12h.1M4 18h.1"/>"#,
            "lock" => r#"<rect x="5" y="11" width="14" height="10" rx="2.5"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/>"#,
            "volume" => r#"<path d="M4 9h4l5-4v14l-5-4H4z"/><path d="M16 9a4 4 0 0 1 0 6M18.5 6.5a8 8 0 0 1 0 11"/>"#,
            "mute" => r#"<path d="M4 9h4l5-4v14l-5-4H4z"/><path d="M16 9l5 6M21 9l-5 6"/>"#,
            _ => return Ok(None),
        };
        let doc = format!(r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="#000" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round">{body}</svg>"##);
        Ok(Some(Cow::Owned(doc.into_bytes())))
    }

    fn list(&self, _path: &str) -> anyhow::Result<Vec<SharedString>> { Ok(Vec::new()) }
}

pub fn icon(name: &'static str, color: u32) -> Svg {
    svg().path(name).size(px(15.)).flex_none().text_color(rgb(color))
}

pub fn round_icon(id: &'static str, name: &'static str) -> Stateful<Div> {
    div().id(id).p_2().rounded_full().cursor_pointer().hover(|s| s.bg(rgb(RAISED))).child(icon(name, MUTE))
}

pub fn caret() -> Div { div().flex_none().w(px(1.5)).h(px(17.)).bg(rgb(ACCENT)) }

pub fn serif(s: &str, size: f32) -> Div {
    div().font_family("Instrument Serif").text_size(px(size)).child(s.to_owned())
}

pub fn muted(s: &str) -> Div { div().text_size(px(13.)).text_color(rgb(MUTE)).child(s.to_owned()) }

pub fn strong(s: String) -> Div { div().font_weight(FontWeight::MEDIUM).child(s) }

pub fn column() -> Div { div().flex().flex_col().gap_3().w_full().max_w(px(760.)) }

pub fn card() -> Div {
    div().flex().flex_col().gap_2().p_4().rounded_xl().border_1().border_color(rgba(LINE)).bg(rgb(PANE))
}

pub fn header(title: &str, sub: &str) -> Div {
    div().flex().flex_col().gap_1().pb_2().child(serif(title, 46.)).child(muted(sub))
}

pub fn pill(label: &str, color: u32) -> Div {
    div().flex_none().px_2().rounded_full().border_1().border_color(rgba((color << 8) | 0x88))
        .text_size(px(11.)).text_color(rgb(color)).child(label.to_owned())
}
