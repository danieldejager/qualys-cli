//! Connection test: one read-only call to the Qualys knowledge base.
//!
//! POST {url}/api/2.0/fo/knowledge_base/vuln/ with body action=list&ids=1.
//! The Authorization header and password are never logged or printed.

use crate::config::Settings;
use std::cell::{Cell, RefCell};
use std::time::Duration;

thread_local! {
    /// Per thread, so tests that run in parallel never change each other's flag.
    static VERBOSE: Cell<bool> = const { Cell::new(false) };
    /// Content-Type of the most recent response read by [`post_form_to`].
    static LAST_CONTENT_TYPE: RefCell<Option<String>> = const { RefCell::new(None) };
    /// Rate-limit headers of the most recent response read by [`post_form_to`].
    static LAST_RATE: RefCell<RateHeaders> = const { RefCell::new(RateHeaders::EMPTY) };
}

/// Qualys rate and concurrency headers of one response.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RateHeaders {
    /// X-RateLimit-ToWait-Sec.
    pub to_wait_sec: Option<u64>,
    /// X-RateLimit-Remaining.
    pub remaining: Option<String>,
    /// X-Concurrency-Limit-Running.
    pub concurrency_running: Option<String>,
}

impl RateHeaders {
    const EMPTY: RateHeaders = RateHeaders {
        to_wait_sec: None,
        remaining: None,
        concurrency_running: None,
    };
}

/// Rate-limit headers of the most recent response read on this thread.
pub fn last_rate_headers() -> RateHeaders {
    LAST_RATE.with(|c| c.borrow().clone())
}

/// Turn on request logging to stderr (URL and form parameters only; the
/// Authorization header and password are never printed). Body snippets in
/// error text are included only while this is on.
pub fn set_verbose(on: bool) {
    VERBOSE.set(on);
}

pub fn verbose() -> bool {
    VERBOSE.get()
}

/// Content-Type of the most recent response read on this thread.
pub fn last_content_type() -> String {
    LAST_CONTENT_TYPE
        .with(|c| c.borrow().clone())
        .unwrap_or_else(|| "unknown".into())
}

/// One line describing a response: status, content type, body length and the
/// first 200 characters of the body. Never includes request headers.
pub fn describe_response(status: u16, body: &str) -> String {
    let snippet: String = body.chars().take(200).collect();
    let snippet = snippet.replace(['\r', '\n'], " ");
    format!(
        "HTTP {status}, content type {}, body length {} bytes, body starts: {:?}",
        last_content_type(),
        body.len(),
        snippet.trim()
    )
}

/// Append [`describe_response`] only when [`verbose`] is on, so a host list
/// never lands in a default error message.
pub fn with_response_detail(msg: String, status: u16, body: &str) -> String {
    if !verbose() {
        return msg;
    }
    format!("{msg}\n  response: {}", describe_response(status, body))
}

pub const KB_PATH: &str = "/api/2.0/fo/knowledge_base/vuln/";
/// Host List Detection endpoint used by `qualys hosts`.
pub const DETECTION_PATH: &str = "/api/2.0/fo/asset/host/vm/detection/";

#[derive(Debug, PartialEq, Eq)]
pub enum TestError {
    AuthFailed,
    Forbidden,
    RateLimited,
    UnexpectedStatus(u16),
    Network(String),
}

impl std::fmt::Display for TestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TestError::AuthFailed => write!(
                f,
                "authentication failed (HTTP 401): check the username and password"
            ),
            TestError::Forbidden => write!(
                f,
                "authorised but forbidden (HTTP 403): check API access on the account"
            ),
            TestError::RateLimited => write!(
                f,
                "rate or concurrency limit reached (HTTP 429): wait and try again"
            ),
            TestError::UnexpectedStatus(s) => write!(f, "unexpected HTTP status {s} from the API"),
            TestError::Network(m) => write!(f, "could not reach the API: {m}"),
        }
    }
}

/// Map an HTTP status to the test outcome.
pub fn map_status(status: u16) -> Result<(), TestError> {
    match status {
        200 | 204 => Ok(()),
        401 => Err(TestError::AuthFailed),
        403 => Err(TestError::Forbidden),
        429 => Err(TestError::RateLimited),
        s => Err(TestError::UnexpectedStatus(s)),
    }
}

/// Signature of the connection tester, so callers can inject a fake.
pub type Tester = dyn Fn(&Settings, &str, &str) -> Result<(), TestError>;

/// Real tester against `settings.url` (which config validation keeps https).
pub fn test_connection(s: &Settings, username: &str, password: &str) -> Result<(), TestError> {
    request(&s.url, s, username, password)
}

/// Performs the request against `base_url`. Separate from [`test_connection`]
/// so tests can point it at a local plain-http mock server.
pub fn request(
    base_url: &str,
    s: &Settings,
    username: &str,
    password: &str,
) -> Result<(), TestError> {
    let (status, _body) = post_form(
        base_url,
        s,
        username,
        password,
        &[("action", "list"), ("ids", "1")],
    )?;
    map_status(status)
}

/// Largest response body read, in bytes (details=All for many QIDs is big).
pub const MAX_BODY_BYTES: u64 = 64 * 1024 * 1024;

/// Shared client: POST a form to the KB endpoint under `base_url` with Basic
/// auth and X-Requested-With, no redirects followed, rustls. Returns the
/// status and body text. Errors are scrubbed of the password.
pub fn post_form(
    base_url: &str,
    s: &Settings,
    username: &str,
    password: &str,
    form: &[(&str, &str)],
) -> Result<(u16, String), TestError> {
    post_form_to(base_url, KB_PATH, s, username, password, form)
}

/// Same as [`post_form`] but to `path` under `base_url`.
pub fn post_form_to(
    base_url: &str,
    path: &str,
    s: &Settings,
    username: &str,
    password: &str,
    form: &[(&str, &str)],
) -> Result<(u16, String), TestError> {
    let scrub = |m: String| scrub_secret(&m, password);
    let tls = ureq::tls::TlsConfig::builder()
        .disable_verification(!s.verify_tls)
        .build();
    let mut cfg = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .max_redirects(0)
        .timeout_global(Some(Duration::from_secs(s.timeout_secs)))
        .user_agent(concat!("qualys-cli/", env!("CARGO_PKG_VERSION")))
        .tls_config(tls);
    if let Some(p) = &s.proxy {
        let proxy = ureq::Proxy::new(p)
            .map_err(|e| TestError::Network(scrub(format!("invalid proxy: {e}"))))?;
        cfg = cfg.proxy(Some(proxy));
    }
    let agent: ureq::Agent = cfg.build().into();
    LAST_RATE.with(|c| *c.borrow_mut() = RateHeaders::default());
    let url = format!("{}{}", base_url.trim_end_matches('/'), path);
    if verbose() {
        let params: Vec<String> = form.iter().map(|(k, v)| format!("{k}={v}")).collect();
        eprintln!("debug: POST {url} form: {}", scrub(params.join("&")));
    }
    let auth = format!(
        "Basic {}",
        base64(format!("{username}:{password}").as_bytes())
    );
    let mut resp = agent
        .post(&url)
        .header("Authorization", &auth)
        .header("X-Requested-With", "qualys-cli")
        .send_form(form.iter().copied())
        .map_err(|e| TestError::Network(scrub(e.to_string())))?;
    let status = resp.status().as_u16();
    let ctype = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    LAST_CONTENT_TYPE.with(|c| *c.borrow_mut() = ctype.clone());
    let header = |name: &str| {
        resp.headers()
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(|v| v.trim().to_string())
    };
    let rate = RateHeaders {
        to_wait_sec: header("x-ratelimit-towait-sec").and_then(|v| v.parse().ok()),
        remaining: header("x-ratelimit-remaining"),
        concurrency_running: header("x-concurrency-limit-running"),
    };
    LAST_RATE.with(|c| *c.borrow_mut() = rate);
    // Read bytes, not a string: a read error (timeout, size cap, dropped
    // connection) must be reported, never turned into an empty body that
    // later looks like a parse failure.
    let bytes = resp
        .body_mut()
        .with_config()
        .limit(MAX_BODY_BYTES)
        .read_to_vec()
        .map_err(|e| {
            TestError::Network(scrub(format!(
                "HTTP {status} received but reading the response body failed: {e} \
                 (if this is a timeout, raise it with QUALYS_TIMEOUT=300 or narrow with --ips or --ids)"
            )))
        })?;
    if verbose() {
        eprintln!(
            "debug: HTTP {status}, content type {}, {} bytes",
            ctype.as_deref().unwrap_or("unknown"),
            bytes.len()
        );
    }
    let body = String::from_utf8_lossy(&bytes).into_owned();
    Ok((status, scrub(body)))
}

/// Belt and braces: remove the password from any text before display.
pub fn scrub_secret(text: &str, secret: &str) -> String {
    if secret.is_empty() {
        text.to_string()
    } else {
        text.replace(secret, "[redacted]")
    }
}

pub fn base64(input: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(T[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

#[cfg(test)]
pub mod mock {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::sync::mpsc;
    use std::thread;

    /// Tiny one-shot HTTP server on 127.0.0.1. Returns base URL and a
    /// receiver for the raw request text.
    pub fn serve_once(status: u16) -> (String, mpsc::Receiver<String>) {
        serve_with(status, "ok")
    }

    /// Like [`serve_once`] but replies with `body`.
    pub fn serve_with(status: u16, body: &str) -> (String, mpsc::Receiver<String>) {
        serve_seq(vec![(status, body.to_string())])
    }

    /// Serves one connection per entry in `replies`, in order. Each raw
    /// request is sent on the receiver.
    pub fn serve_seq(replies: Vec<(u16, String)>) -> (String, mpsc::Receiver<String>) {
        serve_typed(
            replies
                .into_iter()
                .map(|(s, b)| (s, "text/xml".to_string(), b))
                .collect(),
        )
    }

    /// Like [`serve_seq`] with a Content-Type per reply.
    pub fn serve_typed(replies: Vec<(u16, String, String)>) -> (String, mpsc::Receiver<String>) {
        serve_full(
            replies
                .into_iter()
                .map(|(s, t, b)| (s, t, Vec::new(), b))
                .collect(),
        )
    }

    /// Status, extra headers and body for one mocked reply.
    pub type HeaderReply = (u16, Vec<(String, String)>, String);

    /// Like [`serve_seq`] with extra response headers per reply.
    pub fn serve_headers(replies: Vec<HeaderReply>) -> (String, mpsc::Receiver<String>) {
        serve_full(
            replies
                .into_iter()
                .map(|(s, h, b)| (s, "text/xml".to_string(), h, b))
                .collect(),
        )
    }

    type Full = (u16, String, Vec<(String, String)>, String);

    fn serve_full(replies: Vec<Full>) -> (String, mpsc::Receiver<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            for (status, ctype, extra, reply_body) in replies {
                let Ok((stream, _)) = listener.accept() else {
                    return;
                };
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut head = String::new();
                let mut len = 0usize;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap() == 0 {
                        break;
                    }
                    if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        len = v.trim().parse().unwrap_or(0);
                    }
                    head.push_str(&line);
                    if line == "\r\n" {
                        break;
                    }
                }
                let mut body = vec![0u8; len];
                reader.read_exact(&mut body).unwrap();
                head.push_str(&String::from_utf8_lossy(&body));
                let mut stream = stream;
                let extra: String = extra.iter().map(|(k, v)| format!("{k}: {v}\r\n")).collect();
                let reply = format!(
                    "HTTP/1.1 {status} X\r\nContent-Type: {ctype}\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{reply_body}",
                    reply_body.len()
                );
                let _ = stream.write_all(reply.as_bytes());
                let _ = tx.send(head);
            }
        });
        (format!("http://{addr}"), rx)
    }

    /// Reads the request, advertises a body, then closes. The client must
    /// report a read or connection failure, never an empty parse.
    pub fn serve_short_body() -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            let Ok((stream, _)) = listener.accept() else {
                return;
            };
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut len = 0usize;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    break;
                }
                if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    len = v.trim().parse().unwrap_or(0);
                }
                if line == "\r\n" {
                    break;
                }
            }
            let mut body = vec![0u8; len];
            let _ = reader.read_exact(&mut body);
            let mut stream = stream;
            let reply = b"HTTP/1.1 200 X\r\nContent-Type: text/xml\r\nContent-Length: 1000\r\nConnection: close\r\n\r\n";
            let _ = stream.write_all(reply);
            let _ = stream.flush();
        });
        format!("http://{addr}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PW: &str = "Zebra-Quokka-7731-NotARealPassword";

    fn settings() -> Settings {
        Settings {
            profile: "default".into(),
            url: "https://unused.invalid".into(),
            username: Some("alice".into()),
            timeout_secs: 5,
            verify_tls: true,
            proxy: None,
        }
    }

    #[test]
    fn base64_known_values() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
        assert_eq!(
            base64(b"Aladdin:open sesame"),
            "QWxhZGRpbjpvcGVuIHNlc2FtZQ=="
        );
    }

    #[test]
    fn status_mapping_against_mock_server() {
        let cases = [
            (200, Ok(())),
            (204, Ok(())),
            (401, Err(TestError::AuthFailed)),
            (403, Err(TestError::Forbidden)),
            (429, Err(TestError::RateLimited)),
            (500, Err(TestError::UnexpectedStatus(500))),
        ];
        for (status, want) in cases {
            let (base, rx) = mock::serve_once(status);
            let got = request(&base, &settings(), "alice", PW);
            assert_eq!(got, want, "status {status}");
            if let Err(e) = &got {
                assert!(!e.to_string().contains(PW));
            }
            let req = rx.recv().unwrap();
            assert!(
                req.starts_with("POST /api/2.0/fo/knowledge_base/vuln/ HTTP/1.1"),
                "{req}"
            );
            let lower = req.to_ascii_lowercase();
            assert!(lower.contains("x-requested-with: qualys-cli"));
            assert!(lower.contains(&format!(
                "user-agent: qualys-cli/{}",
                env!("CARGO_PKG_VERSION")
            )));
            assert!(lower.contains("authorization: basic "));
            assert!(req.ends_with("action=list&ids=1"), "{req}");
            // Password travels only base64 encoded in the header, never plain.
            assert!(!req.contains(PW));
        }
    }

    #[test]
    fn short_read_is_a_read_error_not_a_parse_error() {
        let base = mock::serve_short_body();
        let err = post_form(&base, &settings(), "alice", PW, &[("action", "list")])
            .unwrap_err()
            .to_string();
        // Windows may abort the socket (10053) instead of surfacing a short
        // read. Either way it must not look like an empty XML document.
        assert!(
            err.contains("reading the response body failed")
                || err.contains("aborted")
                || err.contains("reset")
                || err.contains("connection"),
            "{err}"
        );
        assert!(!err.contains("could not parse"), "{err}");
        assert!(!err.contains("root node"), "{err}");
        assert!(!err.contains(PW), "{err}");
    }

    #[test]
    fn response_detail_is_hidden_unless_verbose() {
        struct Quiet;
        impl Drop for Quiet {
            fn drop(&mut self) {
                set_verbose(false);
            }
        }
        let _quiet = Quiet;
        let body = "<html>not xml</html>";
        set_verbose(false);
        assert_eq!(with_response_detail("bad".into(), 200, body), "bad");
        set_verbose(true);
        let detailed = with_response_detail("bad".into(), 200, body);
        assert!(detailed.contains("body length"), "{detailed}");
        assert!(detailed.contains("<html>"), "{detailed}");
        assert!(!detailed.contains(PW));
    }

    #[test]
    fn network_error_has_no_password() {
        // Bind then drop to get a closed local port.
        let port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let err = request(
            &format!("http://127.0.0.1:{port}"),
            &settings(),
            "alice",
            PW,
        )
        .unwrap_err();
        assert!(matches!(err, TestError::Network(_)));
        assert!(!err.to_string().contains(PW));
        assert!(!format!("{err:?}").contains(PW));
    }

    #[test]
    fn scrub_removes_secret() {
        assert_eq!(scrub_secret(&format!("x {PW} y"), PW), "x [redacted] y");
    }
}
