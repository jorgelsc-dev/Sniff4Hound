//! Serves the built Vue console (`desktop/frontend/dist`) from disk.
//!
//! The SPA uses hash history, so only real files exist on the server: `/`
//! maps to `index.html` and anything that does not resolve to a file under
//! the web root is a 404. Paths are resolved by components, never joined
//! raw, and the result must stay inside the canonical root.

use std::fs;
use std::path::{Component, Path, PathBuf};

use wsbuilder::{Request, Response};

pub const CONTENT_SECURITY_POLICY: &str = "default-src 'self'; script-src 'self'; \
style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; \
connect-src 'self'; worker-src 'self' blob:; object-src 'none'; base-uri 'none'; \
form-action 'self'; frame-ancestors 'none'";

pub struct WebRoot {
    root: PathBuf,
}

pub fn content_type(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase()
        .as_str()
    {
        "html" => "text/html; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" | "map" => "application/json",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "ico" => "image/x-icon",
        "woff" => "font/woff",
        "woff2" => "font/woff2",
        "ttf" => "font/ttf",
        "eot" => "application/vnd.ms-fontobject",
        "txt" => "text/plain; charset=utf-8",
        "webmanifest" => "application/manifest+json",
        "wasm" => "application/wasm",
        _ => "application/octet-stream",
    }
}

/// Security headers shared by every response of the console.
pub fn secure(response: Response) -> Response {
    response
        .header("X-Content-Type-Options", "nosniff")
        .header("Referrer-Policy", "no-referrer")
        .header("X-Frame-Options", "DENY")
        .header("Cross-Origin-Opener-Policy", "same-origin")
        .header("Strict-Transport-Security", "max-age=31536000")
}

/// Relative path inside the root for a request path, or `None` if it tries
/// to leave it (`..`, absolute segments, NUL, backslashes).
pub fn relative_path(request_path: &str) -> Option<PathBuf> {
    let decoded = wsbuilder::http::percent_decode(request_path, false);
    if decoded.contains('\0') || decoded.contains('\\') {
        return None;
    }
    let trimmed = decoded.trim_start_matches('/');
    let mut out = PathBuf::new();
    for component in Path::new(trimmed).components() {
        match component {
            Component::Normal(part) => {
                // Dotfiles are never part of a Vite build.
                if part.to_str().map_or(true, |p| p.starts_with('.')) {
                    return None;
                }
                out.push(part);
            }
            Component::CurDir => {}
            _ => return None,
        }
    }
    if out.as_os_str().is_empty() {
        out.push("index.html");
    }
    Some(out)
}

impl WebRoot {
    pub fn new(root: &Path) -> Result<WebRoot, String> {
        let root = fs::canonicalize(root).map_err(|e| format!("{}: {e}", root.display()))?;
        if !root.join("index.html").is_file() {
            return Err(format!(
                "{} no contiene index.html (¿falta `npm run build`?)",
                root.display()
            ));
        }
        Ok(WebRoot { root })
    }

    pub fn resolve(&self, request_path: &str) -> Option<PathBuf> {
        let candidate = self.root.join(relative_path(request_path)?);
        let real = fs::canonicalize(&candidate).ok()?;
        (real.starts_with(&self.root) && real.is_file()).then_some(real)
    }

    pub fn serve(&self, request: &Request) -> Response {
        if request.method != "GET" && request.method != "HEAD" {
            return secure(
                Response::text("Method Not Allowed")
                    .status(405)
                    .header("Allow", "GET, HEAD"),
            );
        }
        let Some(path) = self.resolve(&request.path) else {
            return secure(Response::text("Not Found").status(404));
        };
        let body = match fs::read(&path) {
            Ok(body) => body,
            Err(_) => return secure(Response::text("Not Found").status(404)),
        };
        let is_html = path.extension().is_some_and(|e| e == "html");
        // Vite fingerprints everything under assets/; index.html must always revalidate.
        let cache = if path
            .strip_prefix(&self.root)
            .is_ok_and(|p| p.starts_with("assets"))
        {
            "public, max-age=31536000, immutable"
        } else {
            "no-cache"
        };
        let mut response =
            Response::bytes(200, body, content_type(&path)).header("Cache-Control", cache);
        if is_html {
            response = response.header("Content-Security-Policy", CONTENT_SECURITY_POLICY);
        }
        secure(response)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_traversal() {
        for bad in [
            "/../etc/passwd",
            "/assets/../../x",
            "/%2e%2e/secret",
            "/a\\b",
            "/.env",
            "/x%00.js",
        ] {
            assert!(relative_path(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn maps_root_to_index() {
        assert_eq!(relative_path("/").unwrap(), PathBuf::from("index.html"));
        assert_eq!(
            relative_path("/assets/app.js").unwrap(),
            PathBuf::from("assets/app.js")
        );
    }

    #[test]
    fn serves_only_inside_root() {
        let base = std::env::temp_dir().join(format!("s4h-web-{}", std::process::id()));
        let root = base.join("dist");
        fs::create_dir_all(root.join("assets")).unwrap();
        fs::write(root.join("index.html"), "<html></html>").unwrap();
        fs::write(root.join("assets/app.js"), "1").unwrap();
        fs::write(base.join("secret.txt"), "no").unwrap();
        std::os::unix::fs::symlink(base.join("secret.txt"), root.join("leak.txt")).unwrap();
        let web = WebRoot::new(&root).unwrap();
        assert!(web.resolve("/assets/app.js").is_some());
        assert!(
            web.resolve("/leak.txt").is_none(),
            "symlink out of the root"
        );
        assert!(web.resolve("/missing.js").is_none());
        let index = web.serve(&Request::new("GET", "/"));
        assert_eq!(index.status, 200);
        assert!(index.headers.get("content-security-policy").is_some());
        fs::remove_dir_all(base).unwrap();
    }
}
