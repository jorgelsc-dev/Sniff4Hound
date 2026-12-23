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
    fn coerce_bool_rejects_ambiguous_values() {
        assert_eq!(coerce_bool(&Json::Str("Off".into()), "x"), Ok(false));
        assert_eq!(coerce_bool(&Json::Int(1), "x"), Ok(true));
        assert!(coerce_bool(&Json::Int(2), "x").is_err());
        assert!(coerce_bool(&Json::Null, "x").is_err());
    }
}
