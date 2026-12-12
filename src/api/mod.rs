pub mod dto;
pub mod handlers;

use std::{any::Any, sync::Arc};

use axum::{
    body::Body,
    extract::{DefaultBodyLimit, FromRequest, Request},
    http::{header, HeaderName, StatusCode},
    middleware,
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde::de::DeserializeOwned;
use tokio::sync::Semaphore;
use tower_http::{
    catch_panic::CatchPanicLayer,
    limit::RequestBodyLimitLayer,
    request_id::{MakeRequestUuid, PropagateRequestIdLayer, SetRequestIdLayer},
    timeout::TimeoutLayer,
    trace::{DefaultOnFailure, DefaultOnResponse, TraceLayer},
};
use tracing::Level;

use crate::{config::Config, crypto::keys::KeyCache, error::AppError};

/// Taken from the caller or generated, echoed in the response and every log line.
pub const REQUEST_ID_HEADER: HeaderName = HeaderName::from_static("x-request-id");
/// Longest caller-supplied request id written to the logs.
const MAX_LOGGED_REQUEST_ID: usize = 64;

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub keys: Arc<KeyCache>,
    /// Admission for heavy jobs (compact scan, tx decrypt, disclosure verification).
    pub heavy_permits: Arc<Semaphore>,
    /// Separate from heavy permits so light jobs never queue behind scans.
    pub light_permits: Arc<Semaphore>,
    /// `CRYPTO_CONCURRENCY` threads for parallel trial decryption.
    pub crypto_pool: Arc<rayon::ThreadPool>,
}

impl AppState {
    pub fn new(config: Config) -> Self {
        let threads = config.crypto_concurrency;
        let crypto_pool = rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .thread_name(|i| format!("crypto-{i}"))
            .build()
            .expect("failed to start the crypto thread pool");
        Self {
            keys: Arc::new(KeyCache::new(config.key_cache_size)),
            heavy_permits: Arc::new(Semaphore::new(threads)),
            light_permits: Arc::new(Semaphore::new(threads)),
            crypto_pool: Arc::new(crypto_pool),
            config: Arc::new(config),
        }
    }
}

/// Stops accepting on `shutdown`, then waits for in-flight requests.
pub async fn serve(
    listener: tokio::net::TcpListener,
    state: AppState,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> std::io::Result<()> {
    axum::serve(listener, router(state))
        .with_graceful_shutdown(shutdown)
        .await
}

pub fn router(state: AppState) -> Router {
    let config = Arc::clone(&state.config);
    let app = Router::new()
        .route("/health", get(handlers::health))
        .route("/v1/keys/validate", post(handlers::validate_key))
        .route("/v1/address/derive", post(handlers::derive_address))
        .route("/v1/compact/scan", post(handlers::compact_scan))
        .route("/v1/tx/decrypt", post(handlers::tx_decrypt))
        .route(
            "/v1/tx/verify-disclosure",
            post(handlers::verify_disclosure),
        )
        .route("/v1/zip321/build", post(handlers::zip321_build))
        .fallback(handlers::not_found)
        .with_state(state);
    apply_middleware(app, &config)
}

pub fn apply_middleware(app: Router, config: &Config) -> Router {
    let max_body = config.max_body_bytes;
    let timeout = config.request_timeout;
    app
        // `Json` has its own 2 MiB default limit; align it with MAX_BODY_MB.
        .layer(DefaultBodyLimit::max(max_body))
        .layer(RequestBodyLimitLayer::new(max_body))
        .layer(CatchPanicLayer::custom(panic_response))
        // 503, not 408: the server was too slow. Dropping the handler cancels its crypto work.
        .layer(TimeoutLayer::with_status_code(
            StatusCode::SERVICE_UNAVAILABLE,
            timeout,
        ))
        .layer(middleware::map_response(json_error_bodies))
        // Outermost to innermost: set id → trace (span carries the id) → propagate id.
        .layer(PropagateRequestIdLayer::new(REQUEST_ID_HEADER))
        .layer(
            TraceLayer::new_for_http()
                .make_span_with(request_span)
                .on_request(())
                .on_response(
                    DefaultOnResponse::new()
                        .level(Level::INFO)
                        .latency_unit(tower_http::LatencyUnit::Millis),
                )
                .on_failure(DefaultOnFailure::new().level(Level::ERROR)),
        )
        .layer(SetRequestIdLayer::new(REQUEST_ID_HEADER, MakeRequestUuid))
}

/// Method, path and request id only: the query, headers and body carry viewing keys.
fn request_span(req: &Request) -> tracing::Span {
    let request_id = req
        .headers()
        .get(&REQUEST_ID_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(|v| {
            v.chars()
                .filter(|c| c.is_ascii_graphic())
                .take(MAX_LOGGED_REQUEST_ID)
                .collect::<String>()
        })
        .unwrap_or_default();
    tracing::info_span!(
        "request",
        method = %req.method(),
        path = %req.uri().path(),
        request_id = %request_id,
    )
}

/// A panicking handler yields the standard JSON 500 instead of a dropped connection.
fn panic_response(_panic: Box<dyn Any + Send + 'static>) -> Response<Body> {
    AppError::internal("internal error while handling the request").into_response()
}

/// Wraps plain-text or empty bodies from middleware and axum (404, 405, 413, 503) in the JSON error envelope.
async fn json_error_bodies(res: Response) -> Response {
    let status = res.status();
    if !(status.is_client_error() || status.is_server_error()) {
        return res;
    }
    let is_json = res
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("application/json"));
    if is_json {
        res
    } else {
        AppError::from_status(status).into_response()
    }
}

/// Renders rejections as `AppError` (400, not axum's default 422).
pub struct ApiJson<T>(pub T);

impl<S, T> FromRequest<S> for ApiJson<T>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = AppError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        let Json(value) = Json::<T>::from_request(req, state).await?;
        Ok(ApiJson(value))
    }
}
