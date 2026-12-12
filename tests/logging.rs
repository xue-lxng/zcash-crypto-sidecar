//! Separate test binary: `tracing` caches callsite interest per process, so a thread-local subscriber needs no concurrent tests.

mod common;

use std::{
    io::Write,
    sync::{Arc, Mutex},
};

use axum::http::StatusCode;
use common::{http::*, *};
use serde_json::{json, Value};

#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl Write for Captured {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Captured {
    type Writer = Captured;
    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

impl Captured {
    /// Every captured line, parsed as the production JSON log format.
    fn events(&self) -> Vec<Value> {
        String::from_utf8(self.0.lock().unwrap().clone())
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }
}

/// At production level and format, every request is logged with status, latency and id, and keys never reach the log.
#[tokio::test]
async fn requests_are_logged_at_info_with_request_id_and_without_keys() {
    let logs = Captured::default();
    let subscriber = tracing_subscriber::fmt()
        .json()
        .with_current_span(true)
        .with_env_filter("info")
        .with_writer(logs.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let app = app();
    let ufvk = ufvk_str(MERCHANT_SEED);

    // A caller-supplied id is kept and echoed.
    let mut req = post_request(
        "/v1/address/derive",
        "application/json",
        json!({"network": "mainnet", "ufvk": ufvk, "diversifier_index": 0}).to_string(),
    );
    req.headers_mut()
        .insert("x-request-id", "order-42-attempt-1".parse().unwrap());
    let res = call(&app, req).await;
    res.assert_error(StatusCode::BAD_REQUEST, "NETWORK_MISMATCH");
    assert_eq!(res.headers["x-request-id"], "order-42-attempt-1");

    // Otherwise a UUID is generated.
    let res = get(&app, "/health").await;
    res.assert_ok();
    let generated = res.headers["x-request-id"].to_str().unwrap().to_owned();
    assert_eq!(generated.len(), 36, "uuid: {generated}");

    let events = logs.events();
    let finished: Vec<&Value> = events
        .iter()
        .filter(|e| e["fields"]["message"] == "finished processing request")
        .collect();
    assert_eq!(
        finished.len(),
        2,
        "one access-log line per request: {events:#?}"
    );
    for (event, path, status, id) in [
        (finished[0], "/v1/address/derive", 400, "order-42-attempt-1"),
        (finished[1], "/health", 200, generated.as_str()),
    ] {
        assert_eq!(event["level"], "INFO");
        assert_eq!(event["fields"]["status"], status);
        assert!(event["fields"]["latency"].is_string());
        assert_eq!(event["span"]["path"], path);
        assert_eq!(event["span"]["request_id"], id);
    }
    let all = serde_json::to_string(&events).unwrap();
    assert!(!all.contains(&ufvk), "viewing key leaked into logs");
}
