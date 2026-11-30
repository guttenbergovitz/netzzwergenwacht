use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use super::*;

async fn spawn_mock_server(responses: Vec<&'static str>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        for response in responses {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut req_buf = [0_u8; 1024];
            let _ = socket.read(&mut req_buf).await;
            socket.write_all(response.as_bytes()).await.unwrap();
            let _ = socket.shutdown().await;
        }
    });

    addr
}

#[tokio::test]
async fn collects_html_response_within_budget() {
    let addr = spawn_mock_server(vec![
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 27\r\nConnection: close\r\n\r\n<html><title>Hi</title></html>",
    ])
    .await;

    let target =
        AuditTarget::parse(&format!("http://{addr}/"), TargetPolicy::AllowPrivate).unwrap();
    let snapshot = collect_http(
        &target,
        &ExecutionBudget::default(),
        TargetPolicy::AllowPrivate,
    )
    .await;

    match snapshot.http {
        CollectorOutcome::Captured { data } => {
            assert_eq!(data.status_code, 200);
            assert!(!data.body_truncated);
            assert!(data.body_text.contains("<title>Hi</title>"));
            assert!(matches!(data.elapsed_ms, Measurement::Measured { .. }));
        }
        other => panic!("expected Captured, got {other:?}"),
    }
}

#[tokio::test]
async fn follows_redirects_and_records_chain() {
    let addr = spawn_mock_server(vec![
        "HTTP/1.1 301 Moved Permanently\r\nLocation: /final\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
    ])
    .await;

    let target =
        AuditTarget::parse(&format!("http://{addr}/start"), TargetPolicy::AllowPrivate).unwrap();
    let snapshot = collect_http(
        &target,
        &ExecutionBudget::default(),
        TargetPolicy::AllowPrivate,
    )
    .await;

    match snapshot.http {
        CollectorOutcome::Captured { data } => {
            assert_eq!(data.status_code, 200);
            assert_eq!(data.redirect_chain.len(), 1);
            assert_eq!(data.redirect_chain[0].status_code, 301);
            assert!(data.final_url.ends_with("/final"));
        }
        other => panic!("expected Captured, got {other:?}"),
    }
}

#[tokio::test]
async fn truncates_body_at_max_response_bytes_as_partial() {
    let addr = spawn_mock_server(vec![
        "HTTP/1.1 200 OK\r\nContent-Length: 16\r\nConnection: close\r\n\r\n0123456789abcdef",
    ])
    .await;

    let target =
        AuditTarget::parse(&format!("http://{addr}/"), TargetPolicy::AllowPrivate).unwrap();
    let budget = ExecutionBudget {
        max_response_bytes: 5,
        ..ExecutionBudget::default()
    };

    let snapshot = collect_http(&target, &budget, TargetPolicy::AllowPrivate).await;
    match snapshot.http {
        CollectorOutcome::Partial { data, warnings } => {
            assert!(data.body_truncated);
            assert_eq!(data.body_bytes, 5);
            assert_eq!(data.body_text, "01234");
            assert_eq!(warnings.len(), 1);
        }
        other => panic!("expected Partial, got {other:?}"),
    }
}

#[tokio::test]
async fn enforces_redirect_limit() {
    let addr = spawn_mock_server(vec![
        "HTTP/1.1 302 Found\r\nLocation: /next\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    ])
    .await;

    let target =
        AuditTarget::parse(&format!("http://{addr}/"), TargetPolicy::AllowPrivate).unwrap();
    let budget = ExecutionBudget {
        max_redirects: 0,
        http_timeout: Duration::from_secs(5),
        ..ExecutionBudget::default()
    };

    let snapshot = collect_http(&target, &budget, TargetPolicy::AllowPrivate).await;
    assert!(matches!(snapshot.http, CollectorOutcome::Failed { .. }));
}

#[tokio::test]
async fn collect_batch_preserves_order_with_bounded_concurrency() {
    let addr = spawn_mock_server(vec![
        "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nConnection: close\r\n\r\na",
        "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nConnection: close\r\n\r\nb",
    ])
    .await;

    let t1 = AuditTarget::parse(&format!("http://{addr}/1"), TargetPolicy::AllowPrivate).unwrap();
    let t2 = AuditTarget::parse(&format!("http://{addr}/2"), TargetPolicy::AllowPrivate).unwrap();
    let budget = ExecutionBudget {
        max_concurrency: 1,
        ..ExecutionBudget::default()
    };

    let snaps = collect_batch(
        vec![t1.clone(), t2.clone()],
        &budget,
        TargetPolicy::AllowPrivate,
    )
    .await;
    assert_eq!(snaps.len(), 2);
    assert_eq!(snaps[0].target, t1);
    assert_eq!(snaps[1].target, t2);
}

#[tokio::test]
async fn check_if_unchanged_respects_304_and_missing_validators() {
    let addr = spawn_mock_server(vec![
        "HTTP/1.1 304 Not Modified\r\nConnection: close\r\n\r\n",
        "HTTP/1.1 200 OK\r\nETag: \"v2\"\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi",
    ])
    .await;
    let target =
        AuditTarget::parse(&format!("http://{addr}/page"), TargetPolicy::AllowPrivate).unwrap();
    let budget = ExecutionBudget::default();

    // No validators -> unverifiable without any HTTP request.
    assert_eq!(
        check_if_unchanged(&target, None, None, &budget, TargetPolicy::AllowPrivate).await,
        ConditionalCheckOutcome::ChangedOrUnverifiable
    );
    // 304 Not Modified -> Unchanged.
    assert_eq!(
        check_if_unchanged(
            &target,
            Some("\"v1\""),
            None,
            &budget,
            TargetPolicy::AllowPrivate
        )
        .await,
        ConditionalCheckOutcome::Unchanged
    );
    // Changed ETag -> ChangedOrUnverifiable.
    assert_eq!(
        check_if_unchanged(
            &target,
            Some("\"v1\""),
            None,
            &budget,
            TargetPolicy::AllowPrivate
        )
        .await,
        ConditionalCheckOutcome::ChangedOrUnverifiable
    );
}
