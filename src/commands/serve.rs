//! `serve`: a small, single-threaded HTTP attestation service built on std only.
//! It exposes only safe operations: issue and verify JWTs, read the TPM clock, fetch the
//! certificate. State-changing TPM commands (nv, key delete, ...) are deliberately not served.

use super::Ctx;
use super::jwt::{load_cert, now, sign_token, verify_token};
use super::util::read_auth;
use super::webui::{self, Dashboard, Outcome};
use crate::cli::ServeArgs;
use crate::error::{Error, Result};
use crate::json::Json;
use crate::output::hex;
use crate::pem::pem;
use crate::tpm::command::{get_random, read_clock};
use crate::tpm::types::parse_handle;
use crate::x509::CertInfo;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::Duration;

struct Config {
    handle: u32,
    key_auth: Vec<u8>,
    cert: CertInfo,
    token: Vec<u8>,
    expires_in: u64,
    max_body: usize,
    key: String,
    kid: String,
    ui: bool,
}

/// In-memory browser sessions: (id, expiry unix seconds).
type Sessions = Vec<(String, u64)>;
const SESSION_SECS: u64 = 1800;

struct Request {
    method: String,
    path: String,
    bearer: Vec<u8>,
    body: Vec<u8>,
    host: String,
    origin: String,
    referer: String,
    cookie: String,
}

struct Response {
    status: u16,
    ctype: &'static str,
    body: String,
    /// Extra header lines without CRLF.
    extra: Vec<String>,
}

fn json(status: u16, j: Json) -> Response {
    Response {
        status,
        ctype: "application/json",
        body: j.pretty() + "\n",
        extra: vec![],
    }
}

fn err(status: u16, msg: &str) -> Response {
    json(status, Json::Obj(vec![("error".into(), Json::s(msg))]))
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
}

pub fn run(ctx: &Ctx, a: &ServeArgs) -> Result<()> {
    let token = read_auth(Some(&a.token_file))?;
    if token.len() < 16 {
        return Err(Error::Usage(
            "the bearer token must be at least 16 characters".into(),
        ));
    }
    let mut cfg = Config {
        handle: parse_handle(&a.key)?,
        key_auth: read_auth(a.auth_file.as_deref())?,
        cert: load_cert(&a.cert)?,
        token,
        expires_in: a.expires_in,
        max_body: a.max_body.min(1 << 20),
        key: format!("0x{:08x}", parse_handle(&a.key)?),
        kid: String::new(),
        ui: !a.no_ui,
    };
    // Fail now, not on the first request, if key and certificate do not fit together.
    {
        let mut t = ctx.transport()?;
        sign_token(&mut *t, cfg.handle, &cfg.key_auth, &cfg.cert, "{}", Some(1))?;
        cfg.kid = super::jwt::fingerprint(&mut *t, &cfg.cert)?;
    }
    let mut sessions: Sessions = Vec::new();
    let listener = TcpListener::bind(&a.listen)
        .map_err(|e| Error::Usage(format!("cannot listen on {}: {e}", a.listen)))?;
    if !a.listen.starts_with("127.")
        && !a.listen.starts_with("[::1]")
        && !a.listen.starts_with("localhost")
    {
        ctx.out
            .info("warning: not a loopback address and there is no TLS; put a TLS proxy in front");
    }
    ctx.out.info(&format!(
        "listening on http://{}  (Ctrl-C to stop)",
        a.listen
    ));
    for stream in listener.incoming() {
        let Ok(mut s) = stream else { continue };
        let _ = s.set_read_timeout(Some(Duration::from_secs(10)));
        let _ = s.set_write_timeout(Some(Duration::from_secs(10)));
        let resp = match read_request(&mut s, cfg.max_body) {
            Ok(req) => {
                let r = route(ctx, &cfg, &req, &mut sessions);
                ctx.out
                    .info(&format!("{} {} -> {}", req.method, req.path, r.status));
                r
            }
            Err(r) => r,
        };
        let _ = write_response(&mut s, &resp);
    }
    Ok(())
}

fn read_request(s: &mut TcpStream, max_body: usize) -> std::result::Result<Request, Response> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 2048];
    let head_end = loop {
        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break p;
        }
        if buf.len() > 16 * 1024 {
            return Err(err(431, "request headers too large"));
        }
        match s.read(&mut chunk) {
            Ok(0) | Err(_) => return Err(err(400, "incomplete request")),
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let mut lines = head.split("\r\n");
    let mut first = lines.next().unwrap_or("").split(' ');
    let (method, path) = (first.next().unwrap_or(""), first.next().unwrap_or(""));
    let (mut len, mut bearer) = (0usize, Vec::new());
    let (mut host, mut origin, mut referer, mut cookie) =
        (String::new(), String::new(), String::new(), String::new());
    for l in lines {
        let Some((k, v)) = l.split_once(':') else {
            continue;
        };
        let (k, v) = (k.trim().to_ascii_lowercase(), v.trim());
        match k.as_str() {
            "content-length" => len = v.parse().map_err(|_| err(400, "bad Content-Length"))?,
            "transfer-encoding" => return Err(err(501, "chunked bodies are not supported")),
            "authorization" => {
                bearer = v
                    .strip_prefix("Bearer ")
                    .unwrap_or("")
                    .trim()
                    .as_bytes()
                    .to_vec()
            }
            "host" => host = v.to_string(),
            "origin" => origin = v.to_string(),
            "referer" => referer = v.to_string(),
            "cookie" => cookie = v.to_string(),
            _ => {}
        }
    }
    if len > max_body {
        return Err(err(413, "request body too large"));
    }
    let mut body = buf[head_end + 4..].to_vec();
    while body.len() < len {
        match s.read(&mut chunk) {
            Ok(0) | Err(_) => return Err(err(400, "incomplete body")),
            Ok(n) => body.extend_from_slice(&chunk[..n]),
        }
    }
    body.truncate(len);
    Ok(Request {
        method: method.to_string(),
        path: path.split('?').next().unwrap_or("").to_string(),
        bearer,
        body,
        host,
        origin,
        referer,
        cookie,
    })
}

fn route(ctx: &Ctx, cfg: &Config, r: &Request, sessions: &mut Sessions) -> Response {
    if cfg.ui {
        if let Some(resp) = ui_route(ctx, cfg, r, sessions) {
            return resp;
        }
    }
    match (r.method.as_str(), r.path.as_str()) {
        ("GET", "/healthz") => {
            return Response {
                status: 200,
                ctype: "text/plain",
                body: "ok\n".into(),
                extra: vec![],
            };
        }
        ("GET", "/certificate") => {
            return Response {
                status: 200,
                ctype: "application/x-pem-file",
                body: pem("CERTIFICATE", &cfg.cert.der),
                extra: vec![],
            };
        }
        ("GET", "/clock") | ("POST", "/attest") | ("POST", "/verify") => {}
        (_, "/healthz" | "/certificate" | "/clock" | "/attest" | "/verify") => {
            return err(405, "method not allowed");
        }
        _ => return err(404, "not found"),
    }
    // API clients authenticate with the bearer token only (never the browser cookie).
    if !constant_time_eq(&r.bearer, &cfg.token) {
        return err(401, "missing or wrong bearer token");
    }
    let mut t = match ctx.transport() {
        Ok(t) => t,
        Err(e) => return err(503, &e.to_string()),
    };
    let t = &mut *t;
    let text = String::from_utf8_lossy(&r.body).into_owned();
    match r.path.as_str() {
        "/clock" => match read_clock(t) {
            Ok(c) => json(
                200,
                Json::Obj(vec![
                    ("time_ms".into(), Json::Int(c.time)),
                    ("clock_ms".into(), Json::Int(c.clock)),
                    ("reset_count".into(), Json::Int(c.reset_count as u64)),
                    ("restart_count".into(), Json::Int(c.restart_count as u64)),
                    ("clock_safe".into(), Json::Bool(c.safe)),
                ]),
            ),
            Err(e) => err(500, &e.to_string()),
        },
        "/attest" => match sign_token(
            t,
            cfg.handle,
            &cfg.key_auth,
            &cfg.cert,
            &text,
            Some(cfg.expires_in),
        ) {
            Ok(tok) => json(200, Json::Obj(vec![("token".into(), Json::s(tok))])),
            Err(Error::Usage(m)) => err(400, &m),
            Err(e) => err(500, &e.to_string()),
        },
        _ => match verify_token(t, &cfg.cert, &text, now()) {
            // payload was validated as a JSON object, so it can be embedded as is
            Ok(v) => Response {
                status: 200,
                ctype: "application/json",
                body: format!(
                    "{{\n  \"valid\": true,\n  \"alg\": {},\n  \"kid\": {},\n  \"payload\": {}\n}}\n",
                    Json::s(v.alg).pretty(),
                    Json::s(v.kid).pretty(),
                    v.payload
                ),
                extra: vec![],
            },
            Err(Error::Protocol(m)) => json(
                401,
                Json::Obj(vec![
                    ("valid".into(), Json::Bool(false)),
                    ("error".into(), Json::s(m)),
                ]),
            ),
            Err(e) => err(500, &e.to_string()),
        },
    }
}

fn write_response(s: &mut TcpStream, r: &Response) -> std::io::Result<()> {
    let reason = match r.status {
        200 => "OK",
        303 => "See Other",
        403 => "Forbidden",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        431 => "Request Header Fields Too Large",
        501 => "Not Implemented",
        503 => "Service Unavailable",
        _ => "Internal Server Error",
    };
    write!(
        s,
        "HTTP/1.1 {} {reason}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nContent-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'\r\n{}Connection: close\r\n\r\n{}",
        r.status,
        r.ctype,
        r.body.len(),
        r.extra
            .iter()
            .map(|h| format!("{h}\r\n"))
            .collect::<String>(),
        r.body
    )
}

// ---- web UI ----------------------------------------------------------------

fn html(status: u16, body: String, extra: Vec<String>) -> Response {
    Response {
        status,
        ctype: "text/html; charset=utf-8",
        body,
        extra,
    }
}

fn redirect(to: &str, extra: Vec<String>) -> Response {
    let mut h = vec![format!("Location: {to}")];
    h.extend(extra);
    html(303, String::new(), h)
}

fn session_cookie(r: &Request) -> Option<&str> {
    r.cookie
        .split(';')
        .filter_map(|c| c.trim().strip_prefix("r2tpm_session="))
        .next()
}

fn logged_in(r: &Request, sessions: &mut Sessions) -> bool {
    let t = now();
    sessions.retain(|(_, exp)| *exp > t);
    session_cookie(r).is_some_and(|c| {
        sessions
            .iter()
            .any(|(id, _)| constant_time_eq(id.as_bytes(), c.as_bytes()))
    })
}

/// Browsers send Origin on form POSTs; require it (or Referer) to match Host.
fn same_origin(r: &Request) -> bool {
    let host = r.host.as_str();
    if host.is_empty() {
        return false;
    }
    let strip = |u: &str| {
        u.strip_prefix("http://")
            .or_else(|| u.strip_prefix("https://"))
            .map(str::to_string)
    };
    if !r.origin.is_empty() {
        return strip(&r.origin).is_some_and(|o| o == host);
    }
    strip(&r.referer).is_some_and(|u| u.split('/').next() == Some(host))
}

fn render(
    ctx: &Ctx,
    cfg: &Config,
    sign_in: &str,
    verify_in: &str,
    s: Option<&Outcome>,
    v: Option<&Outcome>,
) -> Response {
    let clock = ctx
        .transport()
        .ok()
        .and_then(|mut t| read_clock(&mut *t).ok());
    html(
        200,
        webui::dashboard(&Dashboard {
            clock: clock.as_ref(),
            cert: &cfg.cert,
            kid: &cfg.kid,
            key: &cfg.key,
            sign_input: sign_in,
            verify_input: verify_in,
            sign_result: s,
            verify_result: v,
        }),
        vec![],
    )
}

const SAMPLE: &str = "{\"sub\": \"device-1\"}";

/// Returns None for paths the UI does not own, so the API routes handle them.
fn ui_route(ctx: &Ctx, cfg: &Config, r: &Request, sessions: &mut Sessions) -> Option<Response> {
    let m = r.method.as_str();
    match (m, r.path.as_str()) {
        ("GET", "/") => Some(if logged_in(r, sessions) {
            render(ctx, cfg, SAMPLE, "", None, None)
        } else {
            html(200, webui::login(None), vec![])
        }),
        ("POST", "/login" | "/logout" | "/ui/attest" | "/ui/verify") if !same_origin(r) => {
            Some(err(403, "cross-site request refused"))
        }
        ("POST", "/login") => {
            let form = String::from_utf8_lossy(&r.body).into_owned();
            let given = webui::form_get(&form, "token").unwrap_or_default();
            if !constant_time_eq(given.trim().as_bytes(), &cfg.token) {
                std::thread::sleep(Duration::from_millis(750)); // slow down guessing
                return Some(html(401, webui::login(Some("wrong token")), vec![]));
            }
            let id = match ctx.transport().and_then(|mut t| get_random(&mut *t, 24)) {
                Ok(b) => hex(&b),
                Err(e) => return Some(err(503, &e.to_string())),
            };
            sessions.push((id.clone(), now() + SESSION_SECS));
            Some(redirect(
                "/",
                vec![format!(
                    "Set-Cookie: r2tpm_session={id}; HttpOnly; SameSite=Strict; Path=/; Max-Age={SESSION_SECS}"
                )],
            ))
        }
        ("POST", "/logout") => {
            if let Some(c) = session_cookie(r) {
                sessions.retain(|(id, _)| id != c);
            }
            Some(redirect(
                "/",
                vec![
                    "Set-Cookie: r2tpm_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"
                        .into(),
                ],
            ))
        }
        ("POST", "/ui/attest" | "/ui/verify") => {
            if !logged_in(r, sessions) {
                return Some(redirect("/", vec![]));
            }
            let form = String::from_utf8_lossy(&r.body).into_owned();
            let mut t = match ctx.transport() {
                Ok(t) => t,
                Err(e) => return Some(err(503, &e.to_string())),
            };
            Some(if r.path == "/ui/attest" {
                let payload = webui::form_get(&form, "payload").unwrap_or_default();
                let out = match sign_token(
                    &mut *t,
                    cfg.handle,
                    &cfg.key_auth,
                    &cfg.cert,
                    &payload,
                    Some(cfg.expires_in),
                ) {
                    Ok(token) => {
                        let body = token
                            .split('.')
                            .nth(1)
                            .and_then(crate::pem::unbase64)
                            .map(|b| String::from_utf8_lossy(&b).into_owned())
                            .unwrap_or_default();
                        Outcome::Token {
                            token,
                            payload: body,
                        }
                    }
                    Err(e) => Outcome::Failed(e.to_string()),
                };
                drop(t);
                render(ctx, cfg, &payload, "", Some(&out), None)
            } else {
                let token = webui::form_get(&form, "token").unwrap_or_default();
                let out = match verify_token(&mut *t, &cfg.cert, &token, now()) {
                    Ok(v) => Outcome::Valid {
                        alg: v.alg,
                        kid: v.kid,
                        payload: v.payload,
                    },
                    Err(e) => Outcome::Failed(e.to_string()),
                };
                drop(t);
                render(ctx, cfg, SAMPLE, &token, None, Some(&out))
            })
        }
        _ => None,
    }
}
