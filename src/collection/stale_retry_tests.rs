//! A keep-alive connection that the origin closes while idle must not make a page unreachable.

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use super::send_get;

/// Answers the first request on each connection, then swallows a second request on the same
/// connection and closes the socket without replying. That is the race a pooled keep-alive
/// connection hits when the origin's idle timeout fires just as the client reuses it.
async fn serve_once_then_drop_reused(listener: TcpListener) {
    loop {
        let Ok((mut socket, _)) = listener.accept().await else {
            return;
        };
        tokio::spawn(async move {
            let mut buf = [0_u8; 1024];
            let _ = socket.read(&mut buf).await;
            let _ = socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await;
            let _ = socket.read(&mut buf).await;
        });
    }
}

#[tokio::test]
async fn repeated_gets_survive_an_origin_that_closes_idle_connections() {
    let Ok(listener) = TcpListener::bind("127.0.0.1:0").await else {
        panic!("bind");
    };
    let Ok(addr) = listener.local_addr() else {
        panic!("addr");
    };
    tokio::spawn(serve_once_then_drop_reused(listener));
    let client = reqwest::Client::new();
    let url = format!("http://{addr}/");

    for attempt in 0..10 {
        let outcome = send_get(&client, &url).await;
        assert!(outcome.is_ok(), "attempt {attempt} failed: {outcome:?}");
        // Draining the body is what returns the connection to the pool for reuse.
        if let Ok(response) = outcome {
            let _ = response.bytes().await;
        }
    }
}
