//! What the `ServerHello` probe makes of a server's first record, and how it behaves against
//! servers that answer badly. No real TLS server is needed: the records are built by hand and
//! replayed from a local socket, so every case is bounded and offline.

use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use super::tls::HELLO_RETRY_REQUEST_RANDOM;
use super::{ServerHelloObservation, parse_server_hello_observation, probe_tls_handshake};

/// A handshake record holding a `ServerHello`, with the lengths filled in.
fn server_hello(random: [u8; 32], cipher: u16, selected_version: Option<u16>) -> Vec<u8> {
    let mut body = vec![0x03, 0x03];
    body.extend_from_slice(&random);
    body.push(0x00); // session id length
    body.extend_from_slice(&cipher.to_be_bytes());
    body.push(0x00); // compression method
    if let Some(version) = selected_version {
        body.extend_from_slice(&[0x00, 0x06, 0x00, 0x2b, 0x00, 0x02]);
        body.extend_from_slice(&version.to_be_bytes());
    }
    let mut handshake = vec![0x02];
    handshake.extend_from_slice(&u32::try_from(body.len()).expect("small").to_be_bytes()[1..4]);
    handshake.extend_from_slice(&body);
    let mut record = vec![0x16, 0x03, 0x03];
    record.extend_from_slice(&u16::try_from(handshake.len()).expect("small").to_be_bytes());
    record.extend_from_slice(&handshake);
    record
}

fn seen(record: &[u8]) -> Option<ServerHelloObservation> {
    parse_server_hello_observation(record)
}

#[test]
fn a_tls13_server_that_wants_another_key_share_is_seen_as_a_hello_retry_request() {
    let record = server_hello(HELLO_RETRY_REQUEST_RANDOM, 0x1302, Some(0x0304));
    let observed = seen(&record).expect("a well-formed record");
    assert!(observed.hello_retry_request);
    assert_eq!(observed.protocol_version, "TLSv1.3");
    assert_eq!(observed.cipher_suite, "TLS_AES_256_GCM_SHA384");
    assert_eq!(
        observed.provenance(),
        "independent_tcp_hello_retry_request_probe"
    );
}

#[test]
fn an_ordinary_server_hello_is_not_taken_for_a_retry_request() {
    let record = server_hello([0xAA; 32], 0xc02f, None);
    let observed = seen(&record).expect("a well-formed record");
    assert!(!observed.hello_retry_request);
    assert_eq!(observed.protocol_version, "TLSv1.2");
    assert_eq!(observed.provenance(), "independent_tcp_server_hello_probe");
}

#[test]
fn a_cipher_or_version_this_build_does_not_know_is_shown_by_number_never_guessed() {
    let record = server_hello([0xAA; 32], 0x00ff, Some(0x7f1c));
    let observed = seen(&record).expect("a well-formed record");
    assert_eq!(observed.cipher_suite, "0x00ff");
    assert_eq!(observed.protocol_version, "0x7f1c");
}

#[test]
fn anything_that_is_not_a_complete_server_hello_record_is_nothing() {
    let whole = server_hello([0xAA; 32], 0x1301, Some(0x0304));
    // Cut anywhere short of the record's own length, and at every point before it.
    for cut in 0..whole.len() {
        assert_eq!(seen(&whole[..cut]), None, "cut at {cut}");
    }
    // An alert is what a server sends to refuse a hello.
    let mut alert = vec![0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28];
    alert.resize(64, 0);
    assert_eq!(seen(&alert), None);
    // A handshake record that is not a ServerHello.
    let mut other = whole;
    other[5] = 0x0b;
    assert_eq!(seen(&other), None);
    assert_eq!(seen(&[]), None);
}

#[test]
fn a_hostile_record_cannot_make_the_parser_read_past_it() {
    // A session id length and an extension length that both claim far more than the record has.
    let mut record = server_hello([0xAA; 32], 0x1301, Some(0x0304));
    record[9 + 2 + 32] = 0xff;
    assert_eq!(seen(&record), None);
    let mut long_extensions = server_hello([0xAA; 32], 0x1301, Some(0x0304));
    let ext_at = long_extensions.len() - 8;
    long_extensions[ext_at] = 0xff;
    long_extensions[ext_at + 1] = 0xff;
    // It must not panic; whether it recovers the version is not the point.
    let _ = seen(&long_extensions);
}

/// Serves one connection: reads the hello, then writes each chunk in turn with a pause between.
async fn serve(chunks: Vec<Vec<u8>>) -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    tokio::spawn(async move {
        if let Ok((mut socket, _)) = listener.accept().await {
            let mut hello = [0_u8; 1024];
            let _ = socket.read(&mut hello).await;
            for chunk in chunks {
                let _ = socket.write_all(&chunk).await;
                let _ = socket.flush().await;
                tokio::time::sleep(Duration::from_millis(30)).await;
            }
            // Keep the socket open a while, as a server that has nothing more to say would.
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    });
    address
}

const PATIENCE: Duration = Duration::from_millis(250);

#[tokio::test]
async fn a_record_that_arrives_in_pieces_is_read_whole() {
    let record = server_hello(HELLO_RETRY_REQUEST_RANDOM, 0x1301, Some(0x0304));
    let (head, tail) = record.split_at(20);
    let address = serve(vec![head.to_vec(), tail.to_vec()]).await;
    let observed = probe_tls_handshake(address, "example.test", PATIENCE).await;
    assert_eq!(
        observed.map(|o| (o.protocol_version, o.hello_retry_request)),
        Some(("TLSv1.3".to_owned(), true))
    );
}

#[tokio::test]
async fn a_server_that_answers_with_an_alert_gives_no_observation() {
    let mut alert = vec![0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28];
    alert.resize(64, 0);
    let address = serve(vec![alert]).await;
    assert_eq!(
        probe_tls_handshake(address, "example.test", PATIENCE).await,
        None
    );
}

#[tokio::test]
async fn a_server_that_never_answers_is_given_up_on_within_the_bound() {
    let address = serve(Vec::new()).await;
    let started = Instant::now();
    assert_eq!(
        probe_tls_handshake(address, "example.test", PATIENCE).await,
        None
    );
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "the probe waited {:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn a_server_that_sends_endless_garbage_is_read_only_up_to_the_cap() {
    let address = serve(vec![vec![0x41; 8192]]).await;
    assert_eq!(
        probe_tls_handshake(address, "example.test", PATIENCE).await,
        None
    );
}

const LOCALHOST_CERT_DER: &[u8] = &[
    0x30, 0x82, 0x01, 0x78, 0x30, 0x82, 0x01, 0x1e, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x14, 0x7c,
    0xdf, 0x6e, 0xc5, 0x17, 0x2a, 0x54, 0xec, 0xcd, 0x48, 0x1c, 0x28, 0x6f, 0xa5, 0x5e, 0x86, 0x1b,
    0xee, 0x16, 0x65, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x30,
    0x14, 0x31, 0x12, 0x30, 0x10, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x09, 0x6c, 0x6f, 0x63, 0x61,
    0x6c, 0x68, 0x6f, 0x73, 0x74, 0x30, 0x1e, 0x17, 0x0d, 0x32, 0x36, 0x31, 0x32, 0x31, 0x30, 0x32,
    0x30, 0x33, 0x35, 0x34, 0x33, 0x5a, 0x17, 0x0d, 0x33, 0x36, 0x31, 0x32, 0x30, 0x37, 0x32, 0x30,
    0x33, 0x35, 0x34, 0x33, 0x5a, 0x30, 0x14, 0x31, 0x12, 0x30, 0x10, 0x06, 0x03, 0x55, 0x04, 0x03,
    0x0c, 0x09, 0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x68, 0x6f, 0x73, 0x74, 0x30, 0x59, 0x30, 0x13, 0x06,
    0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03,
    0x01, 0x07, 0x03, 0x42, 0x00, 0x04, 0xf6, 0xd5, 0x17, 0x7d, 0x99, 0x8a, 0x6d, 0x30, 0x15, 0x8e,
    0x08, 0x23, 0xe4, 0x54, 0x9a, 0x00, 0x0d, 0x24, 0xb3, 0xd4, 0xff, 0xc4, 0x19, 0x43, 0x20, 0x81,
    0xe0, 0x56, 0x48, 0x64, 0x08, 0x0c, 0xa9, 0x96, 0xcc, 0xd8, 0x39, 0x3f, 0xbe, 0xce, 0xa0, 0xa2,
    0x3c, 0x23, 0x76, 0x63, 0x73, 0x1f, 0x04, 0x73, 0x76, 0x76, 0x9f, 0x7d, 0xc2, 0x2e, 0xc8, 0x91,
    0x45, 0x04, 0x01, 0x16, 0x5a, 0x3f, 0xa3, 0x4e, 0x30, 0x4c, 0x30, 0x1d, 0x06, 0x03, 0x55, 0x1d,
    0x0e, 0x04, 0x16, 0x04, 0x14, 0xc1, 0x6c, 0x8f, 0x8a, 0x37, 0x7b, 0x70, 0x96, 0xd3, 0x31, 0xb5,
    0x8d, 0x97, 0x5d, 0x78, 0xaf, 0xeb, 0x7b, 0x64, 0x53, 0x30, 0x0f, 0x06, 0x03, 0x55, 0x1d, 0x13,
    0x01, 0x01, 0xff, 0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0xff, 0x30, 0x1a, 0x06, 0x03, 0x55, 0x1d,
    0x11, 0x04, 0x13, 0x30, 0x11, 0x82, 0x09, 0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x68, 0x6f, 0x73, 0x74,
    0x87, 0x04, 0x7f, 0x00, 0x00, 0x01, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04,
    0x03, 0x02, 0x03, 0x48, 0x00, 0x30, 0x45, 0x02, 0x20, 0x01, 0xf4, 0x94, 0x81, 0x06, 0x59, 0xa1,
    0xec, 0x96, 0xf4, 0xb1, 0x99, 0x97, 0x3a, 0x41, 0x7b, 0x01, 0x67, 0x70, 0x65, 0x89, 0x87, 0x66,
    0x7a, 0xa4, 0xd8, 0xc8, 0xba, 0x28, 0xa5, 0x73, 0x26, 0x02, 0x21, 0x00, 0xea, 0xf7, 0xd4, 0xc9,
    0x3a, 0x2e, 0x0b, 0xda, 0x74, 0x1d, 0xff, 0x54, 0xbe, 0x6d, 0x04, 0x1a, 0x20, 0x26, 0xcd, 0xdf,
    0x2d, 0x37, 0xfe, 0x29, 0xa6, 0x95, 0x63, 0x52, 0x69, 0x94, 0xa3, 0x26,
];

const LOCALHOST_KEY_PKCS8_DER: &[u8] = &[
    0x30, 0x81, 0x87, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02,
    0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x04, 0x6d, 0x30, 0x6b, 0x02,
    0x01, 0x01, 0x04, 0x20, 0x05, 0x94, 0xac, 0x00, 0xdd, 0x3f, 0xf7, 0x98, 0x2e, 0xfa, 0xe6, 0x98,
    0xf6, 0xa6, 0x27, 0x76, 0xf0, 0x7d, 0xc4, 0x1d, 0xd3, 0xcb, 0x80, 0x51, 0xc2, 0xa7, 0xc6, 0x06,
    0x41, 0xd6, 0x74, 0x25, 0xa1, 0x44, 0x03, 0x42, 0x00, 0x04, 0xf6, 0xd5, 0x17, 0x7d, 0x99, 0x8a,
    0x6d, 0x30, 0x15, 0x8e, 0x08, 0x23, 0xe4, 0x54, 0x9a, 0x00, 0x0d, 0x24, 0xb3, 0xd4, 0xff, 0xc4,
    0x19, 0x43, 0x20, 0x81, 0xe0, 0x56, 0x48, 0x64, 0x08, 0x0c, 0xa9, 0x96, 0xcc, 0xd8, 0x39, 0x3f,
    0xbe, 0xce, 0xa0, 0xa2, 0x3c, 0x23, 0x76, 0x63, 0x73, 0x1f, 0x04, 0x73, 0x76, 0x76, 0x9f, 0x7d,
    0xc2, 0x2e, 0xc8, 0x91, 0x45, 0x04, 0x01, 0x16, 0x5a, 0x3f,
];

async fn spawn_live_tls_server(
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> std::net::SocketAddr {
    let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    let cert = rustls_pki_types::CertificateDer::from(LOCALHOST_CERT_DER);
    let key = rustls_pki_types::PrivateKeyDer::Pkcs8(rustls_pki_types::PrivatePkcs8KeyDer::from(
        LOCALHOST_KEY_PKCS8_DER,
    ));
    let server_config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .expect("supported protocol versions")
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .expect("valid cert and key");
    let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(server_config));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("local_addr");
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(mut tls_stream) = acceptor.accept(tcp).await {
                    let mut req_buf = [0_u8; 512];
                    let _ = tls_stream.read(&mut req_buf).await;
                    let _ = tls_stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 14\r\nConnection: close\r\n\r\n<h1>Secure</h1>",
                        )
                        .await;
                    let _ = tls_stream.shutdown().await;
                }
            });
        }
    });
    address
}

#[tokio::test]
async fn live_local_tls13_server_completes_rustls_handshake_and_records_negotiated_parameters() {
    let address = spawn_live_tls_server(&[&rustls::version::TLS13]).await;
    let observed = super::probe_rustls_handshake(address, "localhost", Duration::from_secs(2))
        .await
        .expect("completed TLS 1.3 handshake");
    assert_eq!(observed.0, "TLSv1.3");
    assert!(
        matches!(
            observed.1.as_str(),
            "TLS_AES_256_GCM_SHA384" | "TLS_AES_128_GCM_SHA256" | "TLS_CHACHA20_POLY1305_SHA256"
        ),
        "unexpected TLS 1.3 cipher: {}",
        observed.1
    );
}

#[tokio::test]
async fn live_local_tls12_server_completes_rustls_handshake_and_records_negotiated_parameters() {
    let address = spawn_live_tls_server(&[&rustls::version::TLS12]).await;
    let observed = super::probe_rustls_handshake(address, "localhost", Duration::from_secs(2))
        .await
        .expect("completed TLS 1.2 handshake");
    assert_eq!(observed.0, "TLSv1.2");
    assert!(
        observed.1.starts_with("TLS_ECDHE_ECDSA_"),
        "unexpected TLS 1.2 cipher: {}",
        observed.1
    );
}

#[tokio::test]
async fn collect_http_and_cached_collection_against_live_local_tls_server_capture_completed_handshake_and_dns_latency()
 {
    use crate::domain::{AuditTarget, CollectorOutcome, ExecutionBudget, TargetPolicy};

    let address = spawn_live_tls_server(&[&rustls::version::TLS13]).await;
    let url = format!("https://localhost:{}/", address.port());
    let target = AuditTarget::parse(&url, TargetPolicy::AllowPrivate).expect("valid local target");
    let budget = ExecutionBudget::default();

    // Unverified self-signed certificate triggers diagnostic capture (`Partial`) while still
    // recording the completed rustls handshake parameters.
    let snap = super::collect_http(&target, &budget, TargetPolicy::AllowPrivate).await;
    let CollectorOutcome::Partial {
        data: tls,
        warnings,
    } = &snap.tls
    else {
        panic!(
            "expected Partial TLS evidence for self-signed live server, got {:?}",
            snap.tls
        );
    };
    assert!(
        warnings
            .iter()
            .any(|w| w.contains("TLS verification failed")),
        "expected verification warning, got {warnings:?}"
    );
    assert_eq!(tls.protocol_version.as_deref(), Some("TLSv1.3"));
    assert!(tls.negotiated_cipher.is_some());
    assert!(tls.handshake_completed);
    assert_eq!(
        tls.probe_provenance.as_deref(),
        Some("rustls_completed_handshake")
    );
    assert_eq!(tls.subject, "CN=localhost");
    assert!(tls.self_signed);

    // Also verify that cached HTTP collection records `dns_elapsed_ms`.
    let http_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind http");
    let http_addr = http_listener.local_addr().expect("http addr");
    tokio::spawn(async move {
        if let Ok((mut socket, _)) = http_listener.accept().await {
            let mut buf = [0_u8; 512];
            let _ = socket.read(&mut buf).await;
            let _ = socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await;
        }
    });
    let http_target = AuditTarget::parse(
        &format!("http://localhost:{}/", http_addr.port()),
        TargetPolicy::AllowPrivate,
    )
    .expect("http target");
    let cache = super::CrawlHttpCache::new(8);
    let (_, _, dns_ms) = cache
        .client_for(
            &http_target,
            budget.http_timeout,
            TargetPolicy::AllowPrivate,
        )
        .await
        .expect("cached client");
    assert!(dns_ms < 5_000);
}
