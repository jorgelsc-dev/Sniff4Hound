//! Security-code authentication, same contract as the Python runtime:
//! `Authorization: Bearer <code>` (or `X-Security-Code`) with an 8-character
//! alphanumeric code, and a per-source backoff on wrong codes.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use wsbuilder::crypto::{constant_time_eq, random_bytes};
use wsbuilder::{obj, Request, Response};

pub const SECURITY_CODE_LENGTH: usize = 8;
pub const WS_AUTH_CLOSE_CODE: u16 = 4401;
const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const MAX_FAILURES: u32 = 5;
const FAILURE_WINDOW: Duration = Duration::from_secs(60);
const LOCKOUT: Duration = Duration::from_secs(30);
const WWW_AUTHENTICATE: &str = "Bearer realm=\"Sniff4Hound\"";

pub fn is_valid_code(code: &str) -> bool {
    code.len() == SECURITY_CODE_LENGTH && code.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// Uniform random code (rejection sampling, no modulo bias).
pub fn generate_code() -> String {
    let mut out = String::with_capacity(SECURITY_CODE_LENGTH);
    let limit = 256 - (256 % ALPHABET.len());
    while out.len() < SECURITY_CODE_LENGTH {
        let mut buf = [0u8; 16];
        random_bytes(&mut buf);
        for b in buf {
            if (b as usize) < limit && out.len() < SECURITY_CODE_LENGTH {
                out.push(ALPHABET[b as usize % ALPHABET.len()] as char);
            }
        }
    }
    out
}

/// Token sent by the client, if any.
pub fn request_token(request: &Request) -> Option<String> {
    if let Some(value) = request.header("authorization") {
        let value = value.trim();
        if value.len() > 7 && value[..7].eq_ignore_ascii_case("bearer ") {
            return Some(value[7..].trim().to_string()).filter(|t| !t.is_empty());
        }
    }
    request
        .header("x-security-code")
        .map(|v| v.trim().to_string())
        .filter(|t| !t.is_empty())
}

/// Methods that change state: only these are refused from a foreign origin.
const STATE_CHANGING_METHODS: [&str; 4] = ["POST", "PUT", "PATCH", "DELETE"];

/// `(scheme, host, port)` of an `Origin` or `Referer` value (Python
/// `_origin_tuple`); `None` for `null`, an opaque origin or anything that is
/// not http(s).
pub fn origin_tuple(value: &str) -> Option<(String, String, u16)> {
    let text = value.trim();
    let (scheme, rest) = text.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    let default_port = match scheme.as_str() {
        "https" => 443,
        "http" => 80,
        _ => return None,
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let authority = authority.rsplit('@').next().unwrap_or("");
    let (host, port) = if let Some(inner) = authority.strip_prefix('[') {
        let (host, after) = inner.split_once(']')?;
        (format!("[{host}]"), after.strip_prefix(':'))
    } else {
        match authority.rsplit_once(':') {
            Some((host, port)) => (host.to_string(), Some(port)),
            None => (authority.to_string(), None),
        }
    };
    if host.is_empty() || host == "[]" {
        return None;
    }
    let port = match port {
        None | Some("") => default_port,
        Some(p) if p.bytes().all(|b| b.is_ascii_digit()) => p.parse().ok()?,
        Some(_) => return None,
    };
    Some((scheme, host.to_ascii_lowercase(), port))
}

/// Whether a request comes from the console's own origin. A request with
/// no `Origin` (nor `Referer`) is a non-browser client and passes; one that
/// names another origin, or an opaque one, does not. The expected origin is
/// the `Host` this server was addressed by, always over https; forwarded
/// headers are never trusted (Python `_request_host_origin`).
pub fn same_origin(request: &Request) -> bool {
    let supplied = request
        .header("origin")
        .filter(|v| !v.trim().is_empty())
        .or_else(|| request.header("referer").filter(|v| !v.trim().is_empty()));
    let Some(supplied) = supplied else {
        return true;
    };
    let expected = request
        .header("host")
        .map(|host| host.split(',').next().unwrap_or("").trim().to_string())
        .and_then(|host| origin_tuple(&format!("https://{host}")));
    matches!((origin_tuple(supplied), expected), (Some(a), Some(b)) if a == b)
}

/// Python `_guard_request_origin`: refuses a state-changing request sent
/// from another origin.
pub fn guard_origin(request: &Request) -> Option<Response> {
    let method = request.method.to_ascii_uppercase();
    if !STATE_CHANGING_METHODS.contains(&method.as_str()) || same_origin(request) {
        return None;
    }
    Some(bad_origin())
}

pub fn bad_origin() -> Response {
    Response::json(&obj! {
        "status" => "error",
        "code" => "bad_origin",
        "message" => "No se permiten cambios desde este origen.",
    })
    .status(403)
}

struct Failures {
    count: u32,
    first: Instant,
    locked_until: Option<Instant>,
}

pub struct Auth {
    code: String,
    require_auth: bool,
    failures: Mutex<HashMap<IpAddr, Failures>>,
}

pub enum Decision {
    Allowed,
    Missing,
    Invalid,
    RateLimited(u64),
}

impl Auth {
    pub fn new(code: String, require_auth: bool) -> Auth {
        Auth {
            code,
            require_auth,
            failures: Mutex::new(HashMap::new()),
        }
    }

    pub fn code(&self) -> &str {
        &self.code
    }

    pub fn require_auth(&self) -> bool {
        self.require_auth
    }

    fn retry_after(&self, ip: IpAddr) -> Option<u64> {
        let now = Instant::now();
        let failures = self.failures.lock().unwrap_or_else(|e| e.into_inner());
        let until = failures.get(&ip)?.locked_until?;
        (until > now).then(|| (until - now).as_secs().max(1))
    }

    fn register_failure(&self, ip: IpAddr) {
        let now = Instant::now();
        let mut failures = self.failures.lock().unwrap_or_else(|e| e.into_inner());
        if failures.len() > 4096 {
            failures.retain(|_, f| {
                f.locked_until.is_some_and(|u| u > now) || now - f.first < FAILURE_WINDOW
            });
        }
        let entry = failures.entry(ip).or_insert(Failures {
            count: 0,
            first: now,
            locked_until: None,
        });
        if now - entry.first > FAILURE_WINDOW {
            entry.count = 0;
            entry.first = now;
        }
        entry.count += 1;
        if entry.count >= MAX_FAILURES {
            entry.locked_until = Some(now + LOCKOUT);
            entry.count = 0;
            entry.first = now;
        }
    }

    fn register_success(&self, ip: IpAddr) {
        self.failures
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&ip);
    }

    pub fn check(&self, request: &Request) -> Decision {
        self.check_token(request.client.ip(), request_token(request).as_deref())
    }

    /// [`Auth::check`] for a token that did not come in a header (the one
    /// behind a realtime ticket).
    pub fn check_token(&self, ip: IpAddr, token: Option<&str>) -> Decision {
        if !self.require_auth {
            return Decision::Allowed;
        }
        let Some(token) = token else {
            return Decision::Missing;
        };
        if let Some(seconds) = self.retry_after(ip) {
            return Decision::RateLimited(seconds);
        }
        if constant_time_eq(token.as_bytes(), self.code.as_bytes()) {
            self.register_success(ip);
            Decision::Allowed
        } else {
            self.register_failure(ip);
            Decision::Invalid
        }
    }

    /// `None` when allowed; otherwise the Python-shaped 401/429 to send.
    ///
    /// Unlike the Python runtime, a locked-out source is refused even with
    /// the right code: otherwise guessing during the lockout costs nothing.
    pub fn guard(&self, request: &Request) -> Option<Response> {
        match self.check(request) {
            Decision::Allowed => None,
            Decision::Missing | Decision::Invalid => Some(self.unauthorized()),
            Decision::RateLimited(seconds) => Some(self.rate_limited(seconds)),
        }
    }

    fn unauthorized(&self) -> Response {
        Response::json(&obj! {
            "status" => "error",
            "code" => "auth_required",
            "message" => "Código de seguridad incorrecto o ausente",
            "authenticated" => false,
            "require_auth" => self.require_auth,
        })
        .status(401)
        .header("WWW-Authenticate", WWW_AUTHENTICATE)
    }

    fn rate_limited(&self, seconds: u64) -> Response {
        Response::json(&obj! {
            "status" => "error",
            "code" => "auth_rate_limited",
            "message" => format!(
                "Demasiados intentos de autenticación fallidos. Reintenta en {seconds} s."
            ),
            "authenticated" => false,
            "require_auth" => self.require_auth,
            "retry_after" => seconds,
        })
        .status(429)
        .header("Retry-After", &seconds.to_string())
        .header("WWW-Authenticate", WWW_AUTHENTICATE)
    }

    /// Body of `GET /api/auth/session`.
    pub fn session(&self, request: &Request) -> Response {
        let base = |authenticated: bool, message: &str| {
            obj! {
                "require_auth" => self.require_auth,
                "authenticated" => authenticated,
                "message" => message,
                "security_code_label" => "Código de seguridad",
                "security_code_length" => SECURITY_CODE_LENGTH as i64,
                "ws_auth_close_code" => WS_AUTH_CLOSE_CODE as i64,
            }
        };
        if !self.require_auth {
            return Response::json(&base(true, "Autenticación no requerida"));
        }
        match self.check(request) {
            Decision::Allowed => Response::json(&base(true, "Autenticado")),
            Decision::Missing => Response::json(&base(false, "Código de seguridad requerido")),
            Decision::Invalid => Response::json(&base(false, "Código de seguridad incorrecto")),
            Decision::RateLimited(seconds) => self.rate_limited(seconds),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origin_tuples() {
        let t = |v: &str| origin_tuple(v);
        assert_eq!(
            t("https://127.0.0.1:9443"),
            Some(("https".into(), "127.0.0.1".into(), 9443))
        );
        assert_eq!(
            t("HTTPS://Sensor.Local/x?y"),
            Some(("https".into(), "sensor.local".into(), 443))
        );
        assert_eq!(
            t("http://[::1]:8080/"),
            Some(("http".into(), "[::1]".into(), 8080))
        );
        assert_eq!(t("null"), None);
        assert_eq!(t("app://shell"), None);
        assert_eq!(t("https://host:port"), None);
    }

    #[test]
    fn origin_guard() {
        let req = |method: &str, origin: Option<&str>| {
            let mut r = Request::new(method, "/api/runtime/").with_header("Host", "127.0.0.1:9443");
            if let Some(origin) = origin {
                r = r.with_header("Origin", origin);
            }
            r
        };
        assert!(guard_origin(&req("POST", None)).is_none());
        assert!(guard_origin(&req("POST", Some("https://127.0.0.1:9443"))).is_none());
        assert!(guard_origin(&req("GET", Some("https://evil.example"))).is_none());
        let denied = guard_origin(&req("POST", Some("https://evil.example"))).unwrap();
        assert_eq!(denied.status, 403);
        assert!(guard_origin(&req("DELETE", Some("http://127.0.0.1:9443"))).is_some());
        assert!(guard_origin(&req("POST", Some("null"))).is_some());
        let referer = Request::new("POST", "/api/runtime/")
            .with_header("Host", "127.0.0.1:9443")
            .with_header("Referer", "https://evil.example/page");
        assert!(guard_origin(&referer).is_some());
    }

    #[test]
    fn generated_codes_are_valid_and_differ() {
        let a = generate_code();
        let b = generate_code();
        assert!(is_valid_code(&a) && is_valid_code(&b));
        assert_ne!(a, b);
    }

    #[test]
    fn rejects_bad_codes() {
        assert!(!is_valid_code("short"));
        assert!(!is_valid_code("abc-1234"));
        assert!(is_valid_code("Ab3dEf7h"));
    }

    #[test]
    fn locks_out_after_repeated_failures() {
        let auth = Auth::new("Ab3dEf7h".into(), true);
        let bad = Request::new("GET", "/api/x").with_header("Authorization", "Bearer wrong000");
        for _ in 0..MAX_FAILURES {
            assert!(matches!(auth.check(&bad), Decision::Invalid));
        }
        let good = Request::new("GET", "/api/x").with_header("Authorization", "Bearer Ab3dEf7h");
        assert!(matches!(auth.check(&good), Decision::RateLimited(_)));
    }

    #[test]
    fn accepts_header_variants() {
        let auth = Auth::new("Ab3dEf7h".into(), true);
        let bearer = Request::new("GET", "/").with_header("Authorization", "bearer Ab3dEf7h");
        let code = Request::new("GET", "/").with_header("X-Security-Code", "Ab3dEf7h");
        assert!(matches!(auth.check(&bearer), Decision::Allowed));
        assert!(matches!(auth.check(&code), Decision::Allowed));
        assert!(matches!(
            auth.check(&Request::new("GET", "/")),
            Decision::Missing
        ));
    }
}
