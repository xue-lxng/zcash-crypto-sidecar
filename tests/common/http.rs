//! HTTP helpers: drive the real router (all middleware included) with `oneshot`.

use axum::{
    body::Body,
    http::{header, HeaderMap, Method, Request, StatusCode},
    Router,
};
use http_body_util::BodyExt;
use serde_json::Value;
use tower::ServiceExt;
use zcash_crypto_sidecar::{
    api::{router, AppState},
    config::Config,
};

#[derive(Debug)]
pub struct Resp {
    pub status: StatusCode,
    pub body: Value,
    pub headers: HeaderMap,
}

impl Resp {
    /// Asserts the standard error envelope with `status` and `code`.
    #[track_caller]
    pub fn assert_error(&self, status: StatusCode, code: &str) {
        assert_eq!(self.status, status, "{}", self.body);
        assert_eq!(self.body["error"]["code"], code, "{}", self.body);
        assert!(
            self.body["error"]["message"]
                .as_str()
                .is_some_and(|m| !m.is_empty()),
            "{}",
            self.body
        );
    }

    #[track_caller]
    pub fn assert_ok(&self) -> &Value {
        assert_eq!(self.status, StatusCode::OK, "{}", self.body);
        &self.body
    }

    pub fn error_message(&self) -> &str {
        self.body["error"]["message"].as_str().unwrap_or_default()
    }
}

pub fn app() -> Router {
    app_with(Config::default())
}

pub fn app_with(config: Config) -> Router {
    router(AppState::new(config))
}

/// Sends `req`; every response of this service must be JSON.
pub async fn call(app: &Router, req: Request<Body>) -> Resp {
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let headers = res.headers().clone();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(
        headers
            .get(header::CONTENT_TYPE)
            .map(|v| v.to_str().unwrap()),
        Some("application/json"),
        "status {status}: {bytes:?}"
    );
    let body = serde_json::from_slice(&bytes).unwrap();
    Resp {
        status,
        body,
        headers,
    }
}

pub fn post_request(path: &str, content_type: &str, body: String) -> Request<Body> {
    Request::builder()
        .method(Method::POST)
        .uri(path)
        .header(header::CONTENT_TYPE, content_type)
        .body(Body::from(body))
        .unwrap()
}

pub async fn post(app: &Router, path: &str, body: Value) -> Resp {
    call(
        app,
        post_request(path, "application/json", body.to_string()),
    )
    .await
}

pub async fn post_raw(app: &Router, path: &str, content_type: &str, body: &str) -> Resp {
    call(app, post_request(path, content_type, body.to_owned())).await
}

pub async fn get(app: &Router, path: &str) -> Resp {
    call(app, Request::get(path).body(Body::empty()).unwrap()).await
}
