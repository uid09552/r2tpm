//! Server-side rendered web UI for `serve`: plain HTML + one inline stylesheet, no JavaScript,
//! no framework. Dark terminal look with high-contrast controls. Every dynamic value goes
//! through `esc`, and the page is served with a strict Content-Security-Policy.

use crate::tpm::command::ClockInfo;
use crate::x509::CertInfo;

pub fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#39;"),
            c => o.push(c),
        }
    }
    o
}

/// Value of `key` in an application/x-www-form-urlencoded body.
pub fn form_get(body: &str, key: &str) -> Option<String> {
    body.split('&').find_map(|kv| {
        let (k, v) = kv.split_once('=')?;
        (url_decode(k) == key).then(|| url_decode(v))
    })
}

fn url_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' if b
                .get(i + 1..i + 3)
                .is_some_and(|h| h.iter().all(u8::is_ascii_hexdigit)) =>
            {
                let h = std::str::from_utf8(&b[i + 1..i + 3]).unwrap_or("00");
                out.push(u8::from_str_radix(h, 16).unwrap_or(b'?'));
                i += 2;
            }
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

const CSS: &str = "\
:root{color-scheme:dark}\
*{box-sizing:border-box}\
body{margin:0;background:#0b0e14;color:#e6edf3;font:15px/1.5 ui-monospace,SFMono-Regular,Menlo,Consolas,'Liberation Mono',monospace}\
main{max-width:980px;margin:0 auto;padding:20px}\
header{display:flex;justify-content:space-between;align-items:center;border-bottom:2px solid #3fb950;padding-bottom:10px;margin-bottom:20px}\
h1{margin:0;font-size:20px;color:#3fb950}h1 span{color:#8b949e}\
h2{margin:0 0 10px;font-size:15px;color:#58a6ff}h2:before{content:'$ ';color:#3fb950}\
section{background:#11161d;border:1px solid #3d444d;border-left:4px solid #58a6ff;border-radius:4px;padding:14px 16px;margin-bottom:18px}\
table{border-collapse:collapse;width:100%}\
th,td{text-align:left;padding:3px 14px 3px 0;vertical-align:top}\
th{color:#8b949e;font-weight:normal;white-space:nowrap;width:1%}\
td{word-break:break-all}\
textarea,input[type=password]{width:100%;background:#000;color:#e6edf3;border:1px solid #6e7681;border-radius:3px;padding:8px;font:inherit}\
textarea{min-height:110px;resize:vertical}\
textarea:focus,input:focus,button:focus-visible{outline:3px solid #f2cc60;outline-offset:1px}\
button{margin-top:8px;background:#3fb950;color:#04130a;border:2px solid #3fb950;border-radius:3px;padding:6px 16px;font:inherit;font-weight:bold;cursor:pointer}\
button:hover{background:#04130a;color:#3fb950}\
button.quiet{background:transparent;color:#e6edf3;border-color:#6e7681;margin:0}\
button.quiet:hover{border-color:#e6edf3;background:#e6edf3;color:#0b0e14}\
pre{background:#000;border:1px solid #3d444d;border-radius:3px;padding:10px;margin:10px 0 0;white-space:pre-wrap;word-break:break-all}\
.ok{color:#3fb950;font-weight:bold}.bad{color:#ff7b72;font-weight:bold}.warn{color:#f2cc60}.dim{color:#8b949e}\
.result{border-left:4px solid #3fb950;padding-left:10px;margin-top:10px}.result.fail{border-color:#ff7b72}\
label{display:block;color:#8b949e;margin-bottom:4px}\
";

fn page(body: &str) -> String {
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>r2tpm</title><style>{CSS}</style></head><body><main>{body}</main></body></html>"
    )
}

pub fn login(error: Option<&str>) -> String {
    let err = error.map_or(String::new(), |e| {
        format!("<p class=\"bad\">{}</p>", esc(e))
    });
    page(&format!(
        "<header><h1>r2tpm <span>attestation service</span></h1></header>\
         <section><h2>login</h2>{err}\
         <form method=\"post\" action=\"/login\"><label for=\"t\">bearer token (the content of --token-file)</label>\
         <input id=\"t\" name=\"token\" type=\"password\" autocomplete=\"off\" autofocus required>\
         <button type=\"submit\">log in</button></form></section>"
    ))
}

/// Outcome of a form action, shown under its panel.
pub enum Outcome {
    Token {
        token: String,
        payload: String,
    },
    Valid {
        alg: String,
        kid: String,
        payload: String,
    },
    Failed(String),
}

pub struct Dashboard<'a> {
    pub clock: Option<&'a ClockInfo>,
    pub cert: &'a CertInfo,
    pub kid: &'a str,
    pub key: &'a str,
    pub sign_input: &'a str,
    pub verify_input: &'a str,
    pub sign_result: Option<&'a Outcome>,
    pub verify_result: Option<&'a Outcome>,
}

fn row(k: &str, v: &str) -> String {
    format!("<tr><th>{}</th><td>{}</td></tr>", esc(k), esc(v))
}

fn outcome(o: Option<&Outcome>) -> String {
    match o {
        None => String::new(),
        Some(Outcome::Failed(m)) => format!(
            "<div class=\"result fail\"><span class=\"bad\">FAILED</span> {}</div>",
            esc(m)
        ),
        Some(Outcome::Token { token, payload }) => format!(
            "<div class=\"result\"><span class=\"ok\">ISSUED</span><pre>{}</pre><span class=\"dim\">payload</span><pre>{}</pre></div>",
            esc(token),
            esc(payload)
        ),
        Some(Outcome::Valid { alg, kid, payload }) => format!(
            "<div class=\"result\"><span class=\"ok\">VALID</span> <span class=\"dim\">{} kid {}</span><pre>{}</pre></div>",
            esc(alg),
            esc(kid),
            esc(payload)
        ),
    }
}

pub fn dashboard(d: &Dashboard) -> String {
    let clock = match d.clock {
        Some(c) => [
            row("time_ms", &c.time.to_string()),
            row("clock_ms", &c.clock.to_string()),
            row("reset_count", &c.reset_count.to_string()),
            row("restart_count", &c.restart_count.to_string()),
            row("clock_safe", &c.safe.to_string()),
        ]
        .concat(),
        None => "<tr><td class=\"bad\">clock unavailable</td></tr>".into(),
    };
    let cert = [
        row("key", d.key),
        row("subject", &d.cert.subject),
        row("issuer", &d.cert.issuer),
        row("not_after", &d.cert.not_after),
        row("key_alg", &d.cert.key_alg),
        row("kid (sha256)", d.kid),
    ]
    .concat();
    page(&format!(
        "<header><h1>r2tpm <span>attestation service</span></h1>\
         <form method=\"post\" action=\"/logout\"><button class=\"quiet\" type=\"submit\">log out</button></form></header>\
         <section><h2>r2tpm clock</h2><table>{clock}</table></section>\
         <section><h2>r2tpm cert</h2><table>{cert}</table><p><a href=\"/certificate\" style=\"color:#58a6ff\">download certificate (PEM)</a></p></section>\
         <section><h2>r2tpm jwt sign</h2>\
         <form method=\"post\" action=\"/ui/attest\"><label for=\"p\">payload (JSON object)</label>\
         <textarea id=\"p\" name=\"payload\" spellcheck=\"false\">{}</textarea>\
         <button type=\"submit\">sign with TPM key</button></form>{}</section>\
         <section><h2>r2tpm jwt verify</h2>\
         <form method=\"post\" action=\"/ui/verify\"><label for=\"v\">token</label>\
         <textarea id=\"v\" name=\"token\" spellcheck=\"false\">{}</textarea>\
         <button type=\"submit\">verify</button></form>{}</section>",
        esc(d.sign_input),
        outcome(d.sign_result),
        esc(d.verify_input),
        outcome(d.verify_result),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_html() {
        assert_eq!(
            esc("<script>\"a\"&'"),
            "&lt;script&gt;&quot;a&quot;&amp;&#39;"
        );
    }

    #[test]
    fn decodes_forms() {
        assert_eq!(
            form_get("a=1&payload=%7B%22x%22%3A+1%7D", "payload").unwrap(),
            "{\"x\": 1}"
        );
        assert_eq!(form_get("a=1", "b"), None);
        assert_eq!(url_decode("100%"), "100%");
    }

    #[test]
    fn login_page_escapes_errors() {
        assert!(login(Some("<b>")).contains("&lt;b&gt;"));
    }
}
