use std::time::Duration;

use super::{caa_outcome_for_dns_status, lookup_dns_caa_records};
use crate::domain::CaaLookupOutcome;

#[test]
fn dns_response_codes_map_to_explicit_caa_outcomes() {
    assert_eq!(
        caa_outcome_for_dns_status(Some(0)),
        CaaLookupOutcome::NoRecordsObserved
    );
    assert_eq!(
        caa_outcome_for_dns_status(Some(2)),
        CaaLookupOutcome::ServerFailure
    );
    assert_eq!(
        caa_outcome_for_dns_status(Some(3)),
        CaaLookupOutcome::NameDoesNotExist
    );
    assert_eq!(
        caa_outcome_for_dns_status(Some(5)),
        CaaLookupOutcome::Refused
    );
    assert_eq!(
        caa_outcome_for_dns_status(None),
        CaaLookupOutcome::InvalidResponse
    );
    assert_eq!(
        caa_outcome_for_dns_status(Some(99)),
        CaaLookupOutcome::InvalidResponse
    );
}

#[tokio::test]
async fn absent_resolver_configuration_is_not_attempted() {
    let (records, outcome) =
        lookup_dns_caa_records(None, "example.org", Duration::from_secs(1)).await;
    assert_eq!(records.len(), 0, "expected no CAA records");
    assert_eq!(outcome, CaaLookupOutcome::NotAttempted);
}

#[tokio::test]
async fn loopback_and_local_names_are_policy_blocked() {
    let (records, outcome) = lookup_dns_caa_records(
        Some("https://cloudflare-dns.com/dns-query"),
        "localhost",
        Duration::from_secs(1),
    )
    .await;
    assert_eq!(records.len(), 0, "expected no CAA records");
    assert_eq!(outcome, CaaLookupOutcome::PolicyBlocked);

    let (_, outcome) = lookup_dns_caa_records(
        Some("https://cloudflare-dns.com/dns-query"),
        "127.0.0.1",
        Duration::from_secs(1),
    )
    .await;
    assert_eq!(outcome, CaaLookupOutcome::Unsupported);

    for internal in ["db.internal", "intranet.corp", "printer.home.arpa"] {
        let (_, outcome) = lookup_dns_caa_records(
            Some("https://cloudflare-dns.com/dns-query"),
            internal,
            Duration::from_secs(1),
        )
        .await;
        assert_eq!(outcome, CaaLookupOutcome::PolicyBlocked, "{internal}");
    }

    let (_, outcome) = lookup_dns_caa_records(
        Some("https://127.0.0.1:8443/dns-query"),
        "example.org",
        Duration::from_secs(1),
    )
    .await;
    assert_eq!(outcome, CaaLookupOutcome::PolicyBlocked);
}

#[test]
fn audit_target_serde_defaults_to_public_only_and_blocks_teredo_and_ietf_range() {
    let private_json = r#"{"url":"http://127.0.0.1:8080/"}"#;
    assert!(serde_json::from_str::<crate::domain::AuditTarget>(private_json).is_err());

    let teredo = r#"{"url":"http://[2001:0000:4136:e378:8000:63bf:3fff:fdd2]/"}"#;
    assert!(serde_json::from_str::<crate::domain::AuditTarget>(teredo).is_err());

    let ietf = r#"{"url":"http://192.0.0.1/"}"#;
    assert!(serde_json::from_str::<crate::domain::AuditTarget>(ietf).is_err());

    let public_json = r#"{"url":"https://example.org/"}"#;
    assert!(serde_json::from_str::<crate::domain::AuditTarget>(public_json).is_ok());
}

#[tokio::test]
async fn collect_http_sends_accept_encoding_and_preserves_content_encoding() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    const GZIP_BODY: &[u8] = &[
        31, 139, 8, 0, 0, 0, 0, 0, 2, 255, 179, 201, 40, 201, 205, 177, 179, 73, 202, 79, 169, 180,
        75, 28, 5, 163, 96, 20, 140, 2, 42, 0, 27, 125, 112, 145, 98, 163, 15, 46, 95, 0, 83, 170,
        7, 45, 102, 4, 0, 0,
    ];

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let (tx, rx) = tokio::sync::oneshot::channel::<String>();

    tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.expect("accept");
        let mut buf = [0_u8; 4096];
        let n = sock.read(&mut buf).await.expect("read");
        let req = String::from_utf8_lossy(&buf[..n]).to_string();
        let _ = tx.send(req);

        let header = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            GZIP_BODY.len()
        );
        sock.write_all(header.as_bytes()).await.expect("write hdr");
        sock.write_all(GZIP_BODY).await.expect("write body");
        let _ = sock.shutdown().await;
    });

    let target = crate::domain::AuditTarget::parse(
        &format!("http://{addr}/"),
        crate::domain::TargetPolicy::AllowPrivate,
    )
    .expect("target");
    let budget = crate::domain::ExecutionBudget::default();
    let snapshot =
        super::collect_http(&target, &budget, crate::domain::TargetPolicy::AllowPrivate).await;

    let req_text = rx.await.expect("req");
    let lower_req = req_text.to_ascii_lowercase();
    assert!(
        lower_req.contains("accept-encoding:") && lower_req.contains("gzip"),
        "expected Accept-Encoding with gzip, got:\n{req_text}"
    );

    let crate::domain::CollectorOutcome::Captured { data } = snapshot.http else {
        panic!("expected captured HTTP, got: {:?}", snapshot.http);
    };
    assert!(
        data.body_text.contains("<html><body>"),
        "expected decompressed HTML body, got: {}",
        &data.body_text[..data.body_text.len().min(80)]
    );
    assert!(
        data.headers
            .iter()
            .any(|h| h.name == "content-encoding" && h.value.contains("gzip")),
        "expected content-encoding header to be preserved, got: {:?}",
        data.headers
    );
}

#[test]
fn decode_body_text_decodes_windows_1250_and_iso_8859_2() {
    let (encoded, _, _) = encoding_rs::WINDOWS_1250.encode("Zażółć gęślą jaźń");
    let headers = vec![crate::domain::HttpHeader {
        name: "content-type".to_owned(),
        value: "text/html; charset=windows-1250".to_owned(),
    }];
    let decoded = super::decode_body_text(&encoded, &headers);
    assert_eq!(decoded, "Zażółć gęślą jaźń");
}

#[test]
fn host_backoff_survives_a_poisoned_lock() {
    // A panic while the lock is held must not silently disable overload protection.
    let cache = std::sync::Arc::new(super::CrawlHttpCache::new(4));
    let poisoner = std::sync::Arc::clone(&cache);
    let joined = std::thread::spawn(move || {
        let _guard = poisoner.host_backoff.lock();
        std::panic::resume_unwind(Box::new("poison"));
    })
    .join();
    assert!(joined.is_err());
    assert!(cache.host_backoff.is_poisoned());

    cache.record_response_outcome(
        "api.example.com",
        429,
        Some("2"),
        Some(super::RefusalKind::RateLimited),
    );
    assert_eq!(
        cache.last_refusal_for_host("api.example.com"),
        Some(super::RefusalKind::RateLimited)
    );
}

#[test]
fn classifies_refusal_waf_and_tracks_per_host_backoff() {
    assert_eq!(super::parse_retry_after_secs("5"), Some(5));
    assert_eq!(super::parse_retry_after_secs("999"), Some(30));
    assert_eq!(super::parse_retry_after_secs("invalid"), None);

    let cf_headers = vec![crate::domain::HttpHeader {
        name: "cf-mitigated".to_owned(),
        value: "challenge".to_owned(),
    }];
    assert_eq!(
        super::classify_http_refusal(403, &cf_headers, "<html>Just a moment...</html>"),
        Some(super::RefusalKind::WafChallenge)
    );
    assert_eq!(
        super::classify_http_refusal(429, &[], ""),
        Some(super::RefusalKind::RateLimited)
    );
    assert_eq!(
        super::classify_http_refusal(503, &[], ""),
        Some(super::RefusalKind::UpstreamUnavailable)
    );

    let cache = super::CrawlHttpCache::new(4);
    cache.record_response_outcome(
        "api.example.com",
        429,
        Some("2"),
        Some(super::RefusalKind::RateLimited),
    );
    assert_eq!(
        cache.last_refusal_for_host("api.example.com"),
        Some(super::RefusalKind::RateLimited)
    );
    assert_eq!(cache.last_refusal_for_host("other.example.com"), None);

    cache.record_response_outcome("api.example.com", 200, None, None);
    assert_eq!(cache.last_refusal_for_host("api.example.com"), None);
}

#[tokio::test]
async fn probe_collector_captures_well_known_and_soft_404_baseline_within_bounds() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("local_addr");

    tokio::spawn(async move {
        for _ in 0..8 {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                let (status, body) = match path {
                    "/.well-known/security.txt" => ("200 OK", "Contact: mailto:sec@example.com\n"),
                    _ => ("404 Not Found", "not found"),
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });

    let target = crate::domain::AuditTarget::parse(
        &format!("http://{addr}/"),
        crate::domain::TargetPolicy::AllowPrivate,
    )
    .expect("target");
    let collector = super::ProbeCollector {
        max_well_known_probes: 2,
        max_preview_bytes: 512,
    };
    let probes = collector
        .collect_origin_probes(
            &target,
            crate::domain::TargetPolicy::AllowPrivate,
            &crate::domain::ExecutionBudget::default(),
            &["/.well-known/security.txt", "/llms.txt", "/humans.txt"],
        )
        .await;

    assert_eq!(probes.well_known.len(), 3);
    assert!(matches!(
        &probes.well_known[0].outcome,
        crate::domain::CollectorOutcome::Captured { data }
            if data.status_code == 200 && data.body_preview.contains("mailto:sec@example.com")
    ));
    assert!(matches!(
        &probes.well_known[1].outcome,
        crate::domain::CollectorOutcome::Captured { data } if data.status_code == 404
    ));
    assert!(matches!(
        &probes.well_known[2].outcome,
        crate::domain::CollectorOutcome::Skipped { .. }
    ));
    assert_eq!(
        probes.soft_404_baseline.as_ref().map(|b| b.probe_status),
        Some(404)
    );
}

#[test]
fn parses_alt_svc_protocols_and_classifies_transport_errors() {
    let http = crate::domain::HttpEvidence {
        final_url: "https://example.com/".to_owned(),
        status_code: 200,
        redirect_chain: Vec::new(),
        headers: vec![crate::domain::HttpHeader {
            name: "alt-svc".to_owned(),
            value: r#"h3=":443"; ma=86400, h2=":443""#.to_owned(),
        }],
        elapsed_ms: crate::domain::Measurement::Unavailable {
            reason: "unit test".to_owned(),
        },
        body_bytes: 0,
        body_truncated: false,
        body_text: String::new(),
    };
    assert_eq!(http.alt_svc_protocols(), vec!["h3", "h2"]);
    assert!(http.supports_http3_alt_svc());
    assert_eq!(
        super::http_version_label(reqwest::Version::HTTP_2),
        "HTTP/2"
    );

    assert_eq!(
        crate::domain::classify_transport_error_message("certificate expired"),
        crate::domain::TransportErrorKind::CertificateExpired
    );
    assert_eq!(
        crate::domain::classify_transport_error_message("unknown issuer in chain"),
        crate::domain::TransportErrorKind::CertificateUntrusted
    );
    assert_eq!(
        crate::domain::classify_transport_error_message("operation timed out"),
        crate::domain::TransportErrorKind::Timeout
    );
}

#[tokio::test]
async fn probes_user_agent_profiles_for_blocking_and_cloaking() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("local_addr");

    tokio::spawn(async move {
        for _ in 0..3 {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
                let (status, body) = if req.contains("gptbot") {
                    (
                        "403 Forbidden",
                        "<html><body>Access denied for AI crawlers</body></html>".to_owned(),
                    )
                } else if req.contains("googlebot") {
                    (
                        "200 OK",
                        format!(
                            "<html><body><main>{}</main></body></html>",
                            "seo keyword spam ".repeat(40)
                        ),
                    )
                } else {
                    (
                        "200 OK",
                        format!(
                            "<html><body><main>{}</main></body></html>",
                            "genuine human product description ".repeat(30)
                        ),
                    )
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });

    let target = crate::domain::AuditTarget::parse(
        &format!("http://{addr}/"),
        crate::domain::TargetPolicy::AllowPrivate,
    )
    .expect("target");
    let results = super::probe_user_agent_profiles(
        &target,
        &crate::domain::ExecutionBudget::default(),
        crate::domain::TargetPolicy::AllowPrivate,
        &[
            super::UserAgentProfile::DesktopBrowser,
            super::UserAgentProfile::AiAgent,
            super::UserAgentProfile::SearchCrawler,
        ],
    )
    .await;

    assert_eq!(results.len(), 3);
    assert_eq!(results[0].status_code, Some(200));
    assert!(!results[0].blocked_or_refused);
    assert!(!results[0].cloaking_suspected);

    assert_eq!(results[1].status_code, Some(403));
    assert!(results[1].blocked_or_refused);
    assert!(results[1].cloaking_suspected);

    assert_eq!(results[2].status_code, Some(200));
    assert!(!results[2].blocked_or_refused);
    assert!(results[2].cloaking_suspected);
}

#[test]
fn per_profile_budget_never_exceeds_remaining_parent_budget() {
    let parent = crate::domain::ExecutionBudget {
        audit_timeout: std::time::Duration::from_secs(12),
        http_timeout: std::time::Duration::from_secs(10),
        ..crate::domain::ExecutionBudget::default()
    };
    let mut remaining = parent.audit_timeout;
    let mut total = std::time::Duration::ZERO;
    for remaining_profiles in (1..=4).rev() {
        let sub = super::per_profile_budget(&parent, remaining, remaining_profiles);
        assert!(sub.audit_timeout <= remaining);
        assert!(sub.http_timeout <= sub.audit_timeout);
        total += sub.audit_timeout;
        remaining -= sub.audit_timeout;
    }
    assert!(total <= parent.audit_timeout);
}

#[tokio::test]
async fn checks_external_links_within_cap_and_distinguishes_broken_from_403() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("local_addr");

    tokio::spawn(async move {
        for _ in 0..3 {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                let status = match path {
                    "/ok" => "200 OK",
                    "/blocked" => "403 Forbidden",
                    _ => "404 Not Found",
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });

    let urls = vec![
        format!("http://{addr}/ok"),
        format!("http://{addr}/blocked"),
        format!("http://{addr}/missing"),
        format!("http://{addr}/ignored-by-cap"),
    ];
    let results = super::check_external_links(
        &urls,
        &crate::domain::ExecutionBudget::default(),
        crate::domain::TargetPolicy::AllowPrivate,
        3,
    )
    .await;

    assert_eq!(results.len(), 3);
    assert_eq!(results[0].status_code, Some(200));
    assert!(!results[0].broken);
    assert_eq!(results[1].status_code, Some(403));
    assert!(!results[1].broken);
    assert_eq!(results[2].status_code, Some(404));
    assert!(results[2].broken);
}

#[test]
fn parses_tls13_and_tls12_server_hello_protocol_and_cipher() {
    // Synthetic TLS 1.3 ServerHello: legacy 0x0303, cipher 0x1301, supported_versions=0x0304
    let mut tls13 = vec![0x16, 0x03, 0x03, 0x00, 0x30]; // record header
    tls13.extend_from_slice(&[0x02, 0x00, 0x00, 0x2c]); // ServerHello handshake header
    tls13.extend_from_slice(&[0x03, 0x03]); // legacy_version TLS 1.2
    tls13.extend_from_slice(&[0xAA; 32]); // random
    tls13.push(0x00); // session_id_len
    tls13.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
    tls13.push(0x00); // compression
    tls13.extend_from_slice(&[0x00, 0x06]); // extensions len
    tls13.extend_from_slice(&[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]); // supported_versions=TLSv1.3
    assert_eq!(
        super::parse_server_hello(&tls13),
        Some(("TLSv1.3".to_owned(), "TLS_AES_128_GCM_SHA256".to_owned()))
    );

    // Synthetic TLS 1.2 ServerHello: 0x0303, cipher 0xc02f, no extensions
    let mut tls12 = vec![0x16, 0x03, 0x03, 0x00, 0x2a];
    tls12.extend_from_slice(&[0x02, 0x00, 0x00, 0x26]);
    tls12.extend_from_slice(&[0x03, 0x03]);
    tls12.extend_from_slice(&[0xBB; 32]);
    tls12.push(0x00);
    tls12.extend_from_slice(&[0xc0, 0x2f]); // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
    tls12.push(0x00);
    assert_eq!(
        super::parse_server_hello(&tls12),
        Some((
            "TLSv1.2".to_owned(),
            "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256".to_owned()
        ))
    );

    let hello = super::build_client_hello("example.com");
    assert_eq!(hello[0], 0x16);
    assert_eq!(hello[5], 0x01);
}
