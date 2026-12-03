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
