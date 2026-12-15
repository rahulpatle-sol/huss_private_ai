# pao-ui: native desktop app

The native front-end for Private Agent One, built on [GPUI](https://gpui.rs) 0.2.2. It is a thin
view layer over `pao-core`'s JSON API and has feature parity with the web UI in `pao-server`.

This crate is its own Cargo workspace on purpose: GPUI is heavy and pre-1.0, so it must never slow
down or break the core, server, or Python builds.

## Screenshot

> Placeholder. Drop a PNG at `docs/screenshots/native-chat.png` in the repo root (the path resolves
> to `../../docs/screenshots/native-chat.png` from here) and it renders automatically.

![Native UI](docs/screenshots/native-chat.png)

## What it does

- **Chat** with local, redacted cloud, or offline vault answers. History is loaded from the vault on
  unlock and saved after every exchange.
- **Consent**: pending requests, approve/deny, active grants, revoke, and a request simulator
  (requester, scopes, purpose, TTL).
- **Vault**: store notes by kind/domain, import bank CSV, search, reveal plaintext, write an
  encrypted backup to a directory, and browse recent records.
- **Skills**: save a skill as a vault record and list saved skills.
- **Actions**: propose a tool call with JSON args, approve, run with the single-use token, undo.
- **Models**: add OpenAI-compatible/Anthropic endpoints or Ollama, remove entries, apply presets.
- **Values**: local-only and cloud-allowed toggles, sensitive-kind list, guardian policy bundle.
- **Audit**: verify the hash chain.
- Native extras: synthesized UI sounds with a mute toggle, embedded Geist/Instrument Serif fonts,
  and a Windows icon compiled from `assets/icon.png`.

## Input model

GPUI gives the window one text input stream, so the app keeps a map of fields and a single active
field:

- Click a field to focus it. Typing, Backspace, and Ctrl+V go to the active field.
- Enter submits the tab's primary action (unlock, send, store, import, search, save, propose, load
  policy, ...). Esc clears the active field.
- Multi-line fields (vault note, CSV, skill steps, action JSON, policy bundle) insert a newline on
  Enter; use the button to submit those forms.
- Chat suggestion chips fill the composer and move focus there.

## Build and run

Prerequisite on Windows 11: the Windows 11 SDK (GPUI compiles shaders with `fxc.exe`) or set
`GPUI_FXC_PATH`.

```powershell
cargo run --release --manifest-path crates/pao-ui/Cargo.toml
# or, from the repo root:
.\run-ui.ps1
```

You can verify the crate compiles without running the window:

```powershell
cargo check --manifest-path crates/pao-ui/Cargo.toml
```

The app opens a lock screen and asks for the vault passphrase. It uses the same on-disk vault as the
web UI: `.\pao-data` by default, or the `PAO_DATA_DIR` environment variable.

## Source map

```
src/main.rs    app state, tab views, forms, keyboard/clipboard input, EntityInputHandler
src/theme.rs   palette, typography helpers, card/pill/header primitives
src/sound.rs   synthesized UI sounds (no audio files), mute support
src/build.rs   PNG -> ICO and Windows resource icon
assets/        icon.png and embedded fonts
```

## Testing

There are no automated UI tests. The UI is intentionally thin: every action goes through
`pao_core::api::dispatch`, which is covered by the workspace tests and the Python suite. For the UI
crate, `cargo check`/`cargo build` is the gate; CI does not build it because GPUI is heavy and
pre-1.0.

## License

Apache-2.0.
