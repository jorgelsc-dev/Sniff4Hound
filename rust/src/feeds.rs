//! Data feeds of the realtime stream (Python `WS_FEEDS`):
//! `/realtime/stream?feed=<name>&refresh=1000&limit=500&proto=arp` pushes,
//! every `refresh` milliseconds, the same rows the feed's HTTP listing
//! returns, wrapped as `feed_data`.
//!
//! Everything a feed serves is in its URL: changing what a view watches
//! means opening another stream, so a connection can never serve a slice
//! its URL does not describe. One pusher thread delivers every due
//! subscription in turn, so a room full of open dashboards cannot multiply
//! the aggregate queries.

use std::time::Duration;

use wsbuilder::{obj, Json};

use crate::error::ApiError;
use crate::listings::{self, Filter};
use crate::realtime::Subscription;
use crate::store::{utc_now, Store};

/// Feeds this runtime serves.
pub const FEEDS: &[&str] = &[
    "protocols",
    "ips",
    "ports",
    "banners",
    "tags",
    "targets",
    "domains",
    "paths",
    "ipcatalog",
];
/// Python feeds whose queries are not ported yet: answered `501`.
pub const DEFERRED_FEEDS: &[&str] = &["dashboard", "analytics", "map", "soc"];

pub const MIN_INTERVAL: Duration = Duration::from_secs(1);
pub const MAX_INTERVAL: Duration = Duration::from_secs(300);
pub const DEFAULT_INTERVAL: Duration = Duration::from_secs(1);
/// How often the pusher looks for due subscriptions.
pub const TICK: Duration = Duration::from_millis(500);

/// Python `_normalize_feed_params`: the accepted parameters, echoed to the
/// client in `feed_subscribed`. `since` stays relative here and becomes a
/// cutoff at every push, so the window keeps moving.
pub fn params_from<'a>(get: impl Fn(&str) -> Option<&'a str>) -> Result<Json, ApiError> {
    let text = |key: &str| get(key).unwrap_or("").trim().to_string();
    let since = text("since");
    listings::parse_since_window(&since)?;
    let limit = listings::parse_limit(get("limit"), 250, listings::API_MAX_LIMIT)?;
    let cycles = get("cycles")
        .and_then(|v| v.trim().parse::<i64>().ok())
        .unwrap_or(4)
        .clamp(1, 20);
    let threshold = get("threshold")
        .and_then(|v| v.trim().parse::<i64>().ok())
        .unwrap_or(50)
        .clamp(1, 99);
    Ok(obj! {
        "proto" => listings::proto_filter(&text("proto")),
        "mode" => text("mode").to_lowercase(),
        "interface" => text("interface"),
        "search" => text("search"),
        "since" => since,
        "limit" => limit,
        "scope" => text("scope").to_lowercase(),
        "cycles" => cycles,
        "threshold" => threshold,
    })
}

/// Python `_normalize_refresh`: milliseconds, clamped to 1 s – 300 s.
pub fn refresh(raw: Option<&str>) -> Duration {
    let raw = raw.unwrap_or("").trim();
    if raw.is_empty() {
        return DEFAULT_INTERVAL;
    }
    let ms = raw
        .parse::<f64>()
        .ok()
        .filter(|v| v.is_finite())
        .unwrap_or(DEFAULT_INTERVAL.as_millis() as f64);
    Duration::from_secs_f64(
        (ms / 1000.0).clamp(MIN_INTERVAL.as_secs_f64(), MAX_INTERVAL.as_secs_f64()),
    )
}

fn param<'a>(params: &'a Json, key: &str) -> &'a str {
    params.get(key).and_then(Json::as_str).unwrap_or("")
}

/// The listing filter of a subscription, with `since` resolved now.
pub fn filter(params: &Json) -> Result<Filter, ApiError> {
    Ok(Filter {
        proto: param(params, "proto").to_string(),
        mode: param(params, "mode").to_string(),
        interface: param(params, "interface").to_string(),
        search: param(params, "search").to_string(),
        since: listings::parse_since_window(param(params, "since"))?,
        scope: param(params, "scope").to_string(),
        ip: String::new(),
        limit: params.get("limit").and_then(Json::as_i64).unwrap_or(250),
        offset: 0,
    })
}

fn array(rows: Vec<Json>) -> Json {
    let mut out = Json::array();
    for row in rows {
        out.push(row);
    }
    out
}

/// The data of one feed: what its HTTP listing returns.
pub fn build(store: &Store, feed: &str, params: &Json) -> Result<Json, ApiError> {
    let f = filter(params)?;
    Ok(match feed {
        "protocols" => listings::protocol_snapshot(store, &f)?,
        "ips" | "ports" => array(
            listings::list_packets(store, &f)?
                .iter()
                .map(listings::port_row)
                .collect(),
        ),
        "banners" => array(
            listings::list_payloads(store, &f)?
                .iter()
                .map(listings::banner_row)
                .collect(),
        ),
        // The tags table has no interface/mode column.
        "tags" => array(
            listings::list_tags(store, &f)?
                .iter()
                .map(listings::tag_row)
                .collect(),
        ),
        "targets" => array(
            listings::list_sessions(store, &f)?
                .iter()
                .map(listings::session_row)
                .collect(),
        ),
        "domains" => array(listings::list_domains(store, &f)?),
        "paths" => array(listings::list_paths(store, &f)?),
        // The HTTP listing ships the scope breakdown in a header; a frame has
        // no such contract, so it travels inside. Counts are unfiltered by
        // scope, so the chips keep showing what the other scopes hold.
        "ipcatalog" => obj! {
            "rows" => array(listings::list_ip_catalog(store, &f)?),
            "scope_counts" => listings::ip_catalog_scope_counts(store, &f)?,
        },
        other => return Err(crate::error::invalid(format!("unknown feed '{other}'"))),
    })
}

fn error_text(err: ApiError) -> String {
    let message = match err {
        ApiError::Invalid(m)
        | ApiError::InvalidJson(m)
        | ApiError::NotFound(m)
        | ApiError::NotImplemented(m) => m,
        // The database detail goes to the log, never to the client.
        ApiError::Internal(detail) => {
            eprintln!("[sniff4hound] feed: error interno: {detail}");
            "Error interno del runtime".into()
        }
    };
    message.chars().take(200).collect()
}

fn protocol_of(params: &Json) -> String {
    let proto = param(params, "proto");
    if proto.is_empty() {
        "all".into()
    } else {
        proto.into()
    }
}

/// One delivery of a subscription: its data, or the error that stopped it,
/// so the client learns its slice stopped updating instead of seeing stale rows.
pub fn payload(store: &Store, sub: &Subscription) -> Json {
    if sub.legacy {
        return match build(store, "protocols", &sub.params) {
            Ok(snapshot) => obj! {
                "type" => "protocol_snapshot",
                "protocol" => protocol_of(&sub.params),
                "snapshot" => snapshot,
                "generated_at" => utc_now(),
            },
            Err(err) => obj! {
                "type" => "protocol_snapshot_error",
                "feed" => "protocols",
                "protocol" => protocol_of(&sub.params),
                "message" => error_text(err),
                "generated_at" => utc_now(),
            },
        };
    }
    match build(store, &sub.feed, &sub.params) {
        Ok(data) => obj! {
            "type" => "feed_data",
            "feed" => sub.feed.as_str(),
            "protocol" => protocol_of(&sub.params),
            "params" => sub.params.clone(),
            "data" => data,
            "generated_at" => utc_now(),
        },
        Err(err) => obj! {
            "type" => "feed_error",
            "feed" => sub.feed.as_str(),
            "protocol" => protocol_of(&sub.params),
            "message" => error_text(err),
            "generated_at" => utc_now(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<&'a str> + 'a {
        move |key| pairs.iter().find(|(k, _)| *k == key).map(|(_, v)| *v)
    }

    #[test]
    fn params_are_normalized_like_python() {
        let p = params_from(query(&[
            ("proto", "ALL"),
            ("limit", "99999999"),
            ("cycles", "90"),
        ]))
        .unwrap();
        assert_eq!(param(&p, "proto"), "");
        assert_eq!(
            p.get("limit").and_then(Json::as_i64),
            Some(listings::API_MAX_LIMIT)
        );
        assert_eq!(p.get("cycles").and_then(Json::as_i64), Some(20));
        assert!(params_from(query(&[("since", "1y")])).is_err());
        assert!(params_from(query(&[("limit", "0")])).is_err());
        assert_eq!(refresh(None), DEFAULT_INTERVAL);
        assert_eq!(refresh(Some("1")), MIN_INTERVAL);
        assert_eq!(refresh(Some("2500")), Duration::from_millis(2500));
        assert_eq!(refresh(Some("1e12")), MAX_INTERVAL);
        assert_eq!(refresh(Some("junk")), DEFAULT_INTERVAL);
    }

    #[test]
    fn every_feed_builds_on_an_empty_store() {
        let store = Store::memory();
        let params = params_from(query(&[("since", "1h"), ("search", "x")])).unwrap();
        for feed in FEEDS {
            build(&store, feed, &params).unwrap_or_else(|e| panic!("{feed}: {}", error_text(e)));
        }
        let sub = Subscription {
            feed: "nope".into(),
            params,
            interval: DEFAULT_INTERVAL,
            legacy: false,
        };
        let out = payload(&store, &sub);
        assert_eq!(out.get("type").and_then(Json::as_str), Some("feed_error"));
        assert!(out
            .get("message")
            .and_then(Json::as_str)
            .unwrap()
            .contains("unknown feed"));
    }
}
