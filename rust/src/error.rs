//! Error contract of the retired Python API, kept so the console reads
//! Rust errors the same way:
//! `{"status":"error","code":"invalid_request"|"invalid_json"|"not_found"|"internal_error","message":...}`.

use wsbuilder::sqlite::DbError;
use wsbuilder::{obj, Json, Request, Response};

#[derive(Debug, PartialEq)]
pub enum ApiError {
    /// 400 `invalid_request`: the Python handlers' `raise ValueError(...)`.
    Invalid(String),
    /// 400 `invalid_json`: the body is not a JSON object.
    InvalidJson(String),
    /// 404 `not_found`.
    NotFound(String),
    /// 500 `internal_error`: the database failed; the detail goes to the log.
    Internal(String),
    /// 501 `not_implemented`: not ported to the Rust runtime yet.
    NotImplemented(String),
}

pub type ApiResult = Result<Json, ApiError>;

pub fn invalid(message: impl Into<String>) -> ApiError {
    ApiError::Invalid(message.into())
}

impl From<DbError> for ApiError {
    fn from(err: DbError) -> ApiError {
        ApiError::Internal(err.to_string())
    }
}

impl ApiError {
    pub fn into_response(self) -> Response {
        match self {
            ApiError::Invalid(message) => error_response(400, "invalid_request", &message),
            ApiError::InvalidJson(message) => error_response(400, "invalid_json", &message),
            ApiError::NotFound(message) => error_response(404, "not_found", &message),
            ApiError::NotImplemented(message) => error_response(501, "not_implemented", &message),
            ApiError::Internal(detail) => {
                eprintln!("[sniff4hound] error interno: {detail}");
                error_response(500, "internal_error", "Error interno del runtime")
            }
        }
    }
}

pub fn error_response(status: u16, code: &str, message: &str) -> Response {
    Response::json(&obj! { "status" => "error", "code" => code, "message" => message })
        .status(status)
}

/// Body as a JSON object; an empty body is `{}` (Python `_read_json_body`).
pub fn read_json_body(request: &Request) -> Result<Json, ApiError> {
    let text = request.text();
    let text = text.trim();
    if text.is_empty() {
        return Ok(Json::object());
    }
    match Json::parse(text) {
        Ok(value @ Json::Object(_)) => Ok(value),
        Ok(_) => Err(ApiError::InvalidJson(
            "Request body must be a JSON object".into(),
        )),
        Err(_) => Err(ApiError::InvalidJson(
            "Request body is not valid JSON".into(),
        )),
    }
}

/// Python `str(payload.get(key) or "")`.
pub fn text_field(payload: &Json, key: &str) -> String {
    match payload.get(key) {
        None | Some(Json::Null) | Some(Json::Bool(false)) => String::new(),
        Some(Json::Bool(true)) => "True".into(),
        Some(Json::Str(s)) => s.clone(),
        Some(Json::Int(0)) => String::new(),
        Some(Json::Int(n)) => n.to_string(),
        Some(Json::Float(f)) if *f == 0.0 => String::new(),
        Some(Json::Float(f)) => format!("{f:?}"),
        Some(Json::Array(a)) if a.is_empty() => String::new(),
        Some(Json::Object(o)) if o.is_empty() => String::new(),
        Some(other) => other.dump(),
    }
}

/// Booleans from JSON/API input; `"false"` is false (Python `coerce_bool`).
pub fn coerce_bool(value: &Json, field: &str) -> Result<bool, ApiError> {
    match value {
        Json::Bool(b) => Ok(*b),
        Json::Int(0) => Ok(false),
        Json::Int(1) => Ok(true),
        Json::Str(s) => match s.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => Ok(true),
            "0" | "false" | "no" | "off" => Ok(false),
            _ => Err(invalid(format!("{field} must be a boolean"))),
        },
        _ => Err(invalid(format!("{field} must be a boolean"))),
    }
}

pub fn optional_bool(payload: &Json, field: &str, default: bool) -> Result<bool, ApiError> {
    match payload.get(field) {
        None => Ok(default),
        Some(value) => coerce_bool(value, field),
    }
}

pub fn required_bool(payload: &Json, field: &str) -> Result<bool, ApiError> {
    match payload.get(field) {
        None => Err(invalid(format!("{field} is required"))),
        Some(value) => coerce_bool(value, field),
    }
}

/// Python `str(value)` for a JSON value.
pub fn py_str(value: &Json) -> String {
    match value {
        Json::Null => "None".into(),
        Json::Bool(true) => "True".into(),
        Json::Bool(false) => "False".into(),
        Json::Int(n) => n.to_string(),
        Json::Float(f) => format!("{f:?}"),
        Json::Str(s) => s.clone(),
        other => other.dump(),
    }
}

/// Python `int(value)` for a JSON number or string: floats truncate, strings
/// must hold a whole number (surrounding spaces allowed). `None` otherwise.
pub fn py_int(value: &Json) -> Option<i64> {
    match value {
        Json::Int(n) => Some(*n),
        Json::Float(f) if f.is_finite() => Some(f.trunc() as i64),
        Json::Str(s) => {
            let t = s.trim().replace('_', "");
            t.strip_prefix('+')
                .unwrap_or(&t)
                .parse::<i64>()
                .ok()
                .filter(|_| !t.is_empty())
        }
        Json::Bool(b) => Some(*b as i64),
        _ => None,
    }
}

/// The Python settings validators' `_bounded_int`: a bool or a non-number is
/// "must be an integer", out of range is "must be between low and high".
pub fn bounded_int(value: &Json, name: &str, low: i64, high: i64) -> Result<i64, ApiError> {
    let number = match value {
        Json::Bool(_) | Json::Null | Json::Array(_) | Json::Object(_) => None,
        other => py_int(other),
    }
    .ok_or_else(|| invalid(format!("{name} must be an integer")))?;
    if number < low || number > high {
        return Err(invalid(format!("{name} must be between {low} and {high}")));
    }
    Ok(number)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_field_follows_python_str_or_empty() {
        let payload = Json::parse(r#"{"a":"x","b":null,"c":0,"d":7,"e":true,"f":false}"#).unwrap();
        assert_eq!(text_field(&payload, "a"), "x");
        assert_eq!(text_field(&payload, "b"), "");
        assert_eq!(text_field(&payload, "c"), "");
        assert_eq!(text_field(&payload, "d"), "7");
        assert_eq!(text_field(&payload, "e"), "True");
        assert_eq!(text_field(&payload, "f"), "");
        assert_eq!(text_field(&payload, "missing"), "");
    }

    #[test]
    fn bounded_int_follows_python_int() {
        assert_eq!(bounded_int(&Json::Float(7.9), "x", 0, 10), Ok(7));
        assert_eq!(bounded_int(&Json::Str(" 5 ".into()), "x", 0, 10), Ok(5));
        assert!(bounded_int(&Json::Str("1.5".into()), "x", 0, 10).is_err());
        assert!(bounded_int(&Json::Bool(true), "x", 0, 10).is_err());
        assert_eq!(
            bounded_int(&Json::Int(11), "x", 0, 10),
            Err(invalid("x must be between 0 and 10"))
        );
    }

    #[test]
    fn coerce_bool_rejects_ambiguous_values() {
        assert_eq!(coerce_bool(&Json::Str("Off".into()), "x"), Ok(false));
        assert_eq!(coerce_bool(&Json::Int(1), "x"), Ok(true));
        assert!(coerce_bool(&Json::Int(2), "x").is_err());
        assert!(coerce_bool(&Json::Null, "x").is_err());
    }
}
