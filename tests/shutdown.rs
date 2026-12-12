//! Graceful shutdown over real TCP: new connections are refused, in-flight requests finish.

mod common;

use std::time::Duration;

use common::*;
use serde_json::{json, Value};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use zcash_crypto_sidecar::{
    api::{serve, AppState},
    config::Config,
};

/// A scan that takes on the order of a second on one crypto thread.
fn slow_scan_body() -> String {
    let (ua, _) = external_ua(MERCHANT_SEED, 0);
    let built = build_tx(
        &[OutputSpec {
            to: Recipient::Orchard(*ua.orchard().unwrap()),
            value: 1_000,
            memo: memo_bytes("inv:1"),
        }],
        41,
    );
    let mut ctx = built.compact_json();
    let action = ctx["orchard_actions"][0].clone();
    ctx["orchard_actions"] = (0..3_000)
        .map(|i| {
            let mut a = action.clone();
            a["index"] = json!(i);
            a
        })
        .collect();
    let mut keys: Vec<Value> = (0..8)
        .map(|i| json!({"key_id": format!("k{i}"), "ufvk": ufvk_str(nth_seed(i))}))
        .collect();
    keys.push(json!({"key_id": "merchant", "ufvk": ufvk_str(MERCHANT_SEED)}));
    json!({"network": "testnet", "keys": keys, "transactions": [ctx]}).to_string()
}

async fn read_response(mut stream: TcpStream) -> (String, Value) {
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let text = String::from_utf8(raw).unwrap();
    let (head, body) = text.split_once("\r\n\r\n").expect("complete HTTP response");
    let status_line = head.lines().next().unwrap().to_owned();
    (status_line, serde_json::from_str(body).unwrap())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn in_flight_request_completes_after_shutdown_signal() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = AppState::new(Config {
        crypto_concurrency: 1,
        max_scan_work: u64::MAX,
        ..Config::default()
    });
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(serve(listener, state.clone(), async {
        stopped.await.ok();
    }));

    // Start a slow request and wait until its crypto work is running.
    let body = slow_scan_body();
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let request = format!(
        "POST /v1/compact/scan HTTP/1.1\r\nHost: test\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    wait_until("the scan is running", Duration::from_secs(10), || {
        state.heavy_permits.available_permits() == 0
    })
    .await;

    // `serve` must not return before the response is written: `main` exits right after it.
    stop.send(()).unwrap();
    let response = read_response(stream);
    tokio::pin!(response);
    let mut server = Some(server);
    let (status_line, body) = tokio::select! {
        biased;
        r = &mut response => r,
        exited = server.as_mut().unwrap() => {
            exited.unwrap().unwrap();
            server = None;
            // Only acceptable if the response is already complete on the socket.
            tokio::time::timeout(Duration::from_millis(500), &mut response)
                .await
                .expect("serve() returned before the in-flight request finished")
        }
    };
    assert_eq!(status_line, "HTTP/1.1 200 OK");
    let matches = body["matches"].as_array().unwrap();
    assert_eq!(matches.len(), 3_000, "every action pays the merchant");
    assert!(matches.iter().all(|m| m["key_id"] == "merchant"));

    // Then the server exits cleanly.
    if let Some(server) = server {
        tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("server did not exit after its last request")
            .unwrap()
            .unwrap();
    }
    assert!(
        TcpStream::connect(addr).await.is_err(),
        "no longer accepting connections"
    );
}
