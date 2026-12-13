//! Lite local UI: a tiny HTTP server bound to 127.0.0.1 that serves one HTML file and a JSON API
//! over pao-core. No Chromium bundled; it uses the browser you already have.
//! Protections: loopback only, Host header check (DNS rebinding), per-run secret token (CSRF).
use pao_core::{Core, api, error::Error, keys};
use serde_json::{Value, json};
use std::{io::Read, path::PathBuf, process::Command};
use tiny_http::{Header, Method, Response, Server, StatusCode};

const INDEX: &str = include_str!("../ui/index.html");

fn json_resp(code: u16, v: Value) -> Response<std::io::Cursor<Vec<u8>>> {
    Response::from_string(v.to_string())
        .with_status_code(StatusCode(code))
        .with_header(Header::from_bytes("Content-Type", "application/json").unwrap())
        .with_header(Header::from_bytes("Cache-Control", "no-store").unwrap())
}

fn open_browser(url: &str) {
    #[cfg(target_os = "windows")]
    let _ = Command::new("cmd").args(["/C", "start", "", url]).spawn();
    #[cfg(target_os = "macos")]
    let _ = Command::new("open").arg(url).spawn();
    #[cfg(all(unix, not(target_os = "macos")))]
    let _ = Command::new("xdg-open").arg(url).spawn();
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let arg = |name: &str, default: &str| {
        args.iter()
            .position(|a| a == name)
            .and_then(|i| args.get(i + 1))
            .cloned()
            .unwrap_or_else(|| default.into())
    };
    let port = arg("--port", "7878");
    let data_dir = PathBuf::from(arg("--data-dir", "pao-data"));
    let token = hex::encode(keys::random::<16>().expect("os randomness"));
    let server = Server::http(format!("127.0.0.1:{port}"))
        .unwrap_or_else(|e| panic!("cannot bind 127.0.0.1:{port}: {e}"));
    let url = format!("http://127.0.0.1:{port}/#{token}");
    println!(
        "Private Agent One is running.\nOpen: {url}\nData: {}\nStop: Ctrl+C",
        data_dir.display()
    );
    if !args.iter().any(|a| a == "--no-open") {
        open_browser(&url);
    }
    let mut core: Option<Core> = None;
    for mut req in server.incoming_requests() {
        let host_ok = req.headers().iter().any(|h| {
            h.field.equiv("Host")
                && [format!("127.0.0.1:{port}"), format!("localhost:{port}")]
                    .contains(&h.value.as_str().to_owned())
        });
        if !host_ok {
            let _ = req.respond(Response::from_string("forbidden").with_status_code(403));
            continue;
        }
        let path = req.url().split('#').next().unwrap_or("/").to_owned();
        if *req.method() == Method::Get && (path == "/" || path == "/index.html") {
            let _ = req.respond(Response::from_string(INDEX).with_header(
                Header::from_bytes("Content-Type", "text/html; charset=utf-8").unwrap(),
            ));
            continue;
        }
        let authed = req
            .headers()
            .iter()
            .any(|h| h.field.equiv("x-pao-token") && h.value.as_str() == token);
        let Some(method) = path
            .strip_prefix("/api/")
            .map(str::to_owned)
            .filter(|_| *req.method() == Method::Post)
        else {
            let _ = req.respond(Response::from_string("not found").with_status_code(404));
            continue;
        };
        if !authed {
            let _ = req.respond(json_resp(401, json!({"ok": false, "error": "missing or wrong session token. Open the URL printed in the terminal."})));
            continue;
        }
        let mut body = String::new();
        let _ = req.as_reader().take(8 << 20).read_to_string(&mut body);
        let params: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
        let result: Result<Value, Error> = match method.as_str() {
            "unlock" => {
                Core::open(&data_dir, params["passphrase"].as_str().unwrap_or("")).map(|c| {
                    core = Some(c);
                    json!({"unlocked": true})
                })
            }
            "lock" => {
                core = None;
                Ok(json!({"unlocked": false}))
            }
            "locked" => Ok(json!({"locked": core.is_none()})),
            m => match core.as_mut() {
                Some(c) => api::dispatch(c, m, &params),
                None => Err(Error::Denied("vault is locked".into())),
            },
        };
        let _ = req.respond(match result {
            Ok(v) => json_resp(200, json!({"ok": true, "data": v})),
            Err(e) => json_resp(
                if matches!(e, Error::Denied(_)) {
                    403
                } else {
                    400
                },
                json!({"ok": false, "error": e.to_string()}),
            ),
        });
    }
}
