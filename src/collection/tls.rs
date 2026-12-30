//! TLS evidence: certificate probe, handshake probe and CAA lookups.

use crate::domain::{
    AuditTarget, CaaLookupOutcome, CollectorOutcome, EvidenceSnapshot, TargetScheme, TlsEvidence,
};
use reqwest::tls::TlsInfo;
use std::net::SocketAddr;
use std::time::{SystemTime, UNIX_EPOCH};
use url::Url;
use x509_parser::prelude::{FromDer, X509Certificate};

use super::{
    CollectionError, USER_AGENT, caa_outcome_for_dns_status, probe_tls_handshake,
    resolve_and_validate, strip_ipv6_brackets,
};

async fn build_pinned_doh_client(
    endpoint: &str,
    remaining: std::time::Duration,
) -> Result<reqwest::Client, CaaLookupOutcome> {
    let doh_target = AuditTarget::parse(endpoint, crate::domain::TargetPolicy::PublicOnly)
        .map_err(|_| CaaLookupOutcome::PolicyBlocked)?;
    let pinned_addrs = match tokio::time::timeout(
        remaining.min(std::time::Duration::from_secs(3)),
        resolve_and_validate(&doh_target, crate::domain::TargetPolicy::PublicOnly),
    )
    .await
    {
        Ok(Ok(addrs)) => addrs,
        Ok(Err(CollectionError::ForbiddenAddress { .. })) => {
            return Err(CaaLookupOutcome::PolicyBlocked);
        }
        Ok(Err(CollectionError::DnsLookup { source, .. }))
            if source.kind() == std::io::ErrorKind::TimedOut =>
        {
            return Err(CaaLookupOutcome::Timeout);
        }
        Ok(Err(_)) => return Err(CaaLookupOutcome::ServerFailure),
        Err(_) => return Err(CaaLookupOutcome::Timeout),
    };
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .resolve_to_addrs(strip_ipv6_brackets(doh_target.host()), &pinned_addrs)
        .timeout(remaining.min(std::time::Duration::from_secs(3)))
        .user_agent(USER_AGENT)
        .build()
        .map_err(|_| CaaLookupOutcome::Unsupported)
}

pub(super) async fn lookup_dns_caa_records(
    endpoint: Option<&str>,
    host: &str,
    remaining: std::time::Duration,
) -> (Vec<String>, CaaLookupOutcome) {
    let Some(endpoint) = endpoint else {
        return (Vec::new(), CaaLookupOutcome::NotAttempted);
    };
    if host.parse::<std::net::IpAddr>().is_ok() {
        return (Vec::new(), CaaLookupOutcome::Unsupported);
    }
    let lower = host.trim_end_matches('.').to_ascii_lowercase();
    if lower.is_empty() {
        return (Vec::new(), CaaLookupOutcome::Unsupported);
    }
    if [
        "localhost",
        "local",
        "invalid",
        "internal",
        "corp",
        "home.arpa",
    ]
    .iter()
    .any(|suffix| {
        lower == *suffix
            || lower
                .strip_suffix(suffix)
                .is_some_and(|prefix| prefix.ends_with('.'))
    }) {
        return (Vec::new(), CaaLookupOutcome::PolicyBlocked);
    }
    if remaining.is_zero() {
        return (Vec::new(), CaaLookupOutcome::Timeout);
    }
    let Ok(mut url) = Url::parse(endpoint) else {
        return (Vec::new(), CaaLookupOutcome::Unsupported);
    };
    if url.scheme() != "https" {
        return (Vec::new(), CaaLookupOutcome::Unsupported);
    }
    let client = match build_pinned_doh_client(endpoint, remaining).await {
        Ok(client) => client,
        Err(outcome) => return (Vec::new(), outcome),
    };
    url.query_pairs_mut()
        .append_pair("name", &lower)
        .append_pair("type", "CAA");

    let query = async {
        let mut response = match client
            .get(url)
            .header("Accept", "application/dns-json")
            .send()
            .await
        {
            Ok(resp) => resp,
            Err(err) if err.is_timeout() => return Err(CaaLookupOutcome::Timeout),
            Err(_) => return Err(CaaLookupOutcome::ServerFailure),
        };
        if !response.status().is_success() {
            return Err(CaaLookupOutcome::InvalidResponse);
        }
        let mut body = Vec::new();
        while let Some(chunk) = match response.chunk().await {
            Ok(c) => c,
            Err(err) if err.is_timeout() => return Err(CaaLookupOutcome::Timeout),
            Err(_) => return Err(CaaLookupOutcome::ServerFailure),
        } {
            if body.len().saturating_add(chunk.len()) > 64 * 1024 {
                return Err(CaaLookupOutcome::InvalidResponse);
            }
            body.extend_from_slice(&chunk);
        }
        serde_json::from_slice::<serde_json::Value>(&body)
            .map_err(|_| CaaLookupOutcome::InvalidResponse)
    };

    let body = match tokio::time::timeout(remaining, query).await {
        Ok(Ok(value)) => value,
        Ok(Err(outcome)) => return (Vec::new(), outcome),
        Err(_) => return (Vec::new(), CaaLookupOutcome::Timeout),
    };

    parse_caa_answers(&body)
}

fn parse_caa_answers(body: &serde_json::Value) -> (Vec<String>, CaaLookupOutcome) {
    let outcome =
        caa_outcome_for_dns_status(body.get("Status").and_then(serde_json::Value::as_u64));
    if !matches!(outcome, CaaLookupOutcome::NoRecordsObserved) {
        return (Vec::new(), outcome);
    }
    let Some(answers) = body.get("Answer").and_then(serde_json::Value::as_array) else {
        // A successful answer without an `Answer` section is an empty observation.
        return (Vec::new(), outcome);
    };
    let mut records = Vec::new();
    for answer in answers {
        if answer.get("type").and_then(serde_json::Value::as_u64) != Some(257) {
            continue;
        }
        let Some(data) = answer.get("data").and_then(serde_json::Value::as_str) else {
            continue;
        };
        let sanitized: String = data.chars().filter(|c| !c.is_control()).take(256).collect();
        let sanitized = sanitized.trim();
        if sanitized.is_empty() {
            continue;
        }
        records.push(sanitized.to_owned());
        if records.len() >= 16 {
            break;
        }
    }
    if records.is_empty() {
        (records, CaaLookupOutcome::NoRecordsObserved)
    } else {
        (records, CaaLookupOutcome::RecordsObserved)
    }
}

/// Copies DNS CAA observations into the browser evidence so runtime views never need a
/// second lookup. Only observed values are copied; unobserved browser security state
/// stays `None`.
pub fn hydrate_browser_tls_and_caa(snapshot: &mut EvidenceSnapshot) {
    let tls = match &snapshot.tls {
        CollectorOutcome::Captured { data } | CollectorOutcome::Partial { data, .. } => data,
        CollectorOutcome::Failed { .. }
        | CollectorOutcome::Unavailable { .. }
        | CollectorOutcome::Skipped { .. } => return,
    };
    // Certificate metadata comes from the completed TLS handshake; negotiated protocol,
    // cipher suite and browser security state are not observed by this collector and stay
    // absent rather than being inferred from the certificate.
    let leaf_certificate = crate::domain::TlsLeafCertificateDiagnostics {
        san_count: u32::try_from(tls.san_entries.len()).unwrap_or(u32::MAX),
        san_entries: tls.san_entries.clone(),
        not_before_unix_secs: tls.not_before_unix_secs,
        not_after_unix_secs: tls.not_after_unix_secs,
        public_key_algorithm: tls.public_key_algorithm.clone(),
        signature_algorithm: tls.signature_algorithm.clone(),
        self_signed: tls.self_signed,
        certificate_transparency_status: crate::domain::CertificateTransparencyStatus::Unknown,
        signed_certificate_timestamp_count: 0,
    };
    let diagnostics = crate::domain::TlsAndCaaDiagnostics {
        protocol_version: None,
        cipher_suite: None,
        browser_security_state: None,
        leaf_certificate: Some(leaf_certificate),
        caa_records: tls.caa_records.clone(),
        caa_query_succeeded: tls.caa_query_succeeded,
        caa_lookup_outcome: tls.caa_lookup_outcome,
        caa_doh_endpoint: tls.caa_doh_endpoint.clone(),
    };
    if let CollectorOutcome::Captured { data } | CollectorOutcome::Partial { data, .. } =
        &mut snapshot.browser
    {
        data.tls_and_caa = Some(diagnostics);
    }
}

/// Outcome of a conditional HTTP revalidation check (`If-None-Match` / `If-Modified-Since`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConditionalCheckOutcome {
    /// Server confirmed `304 Not Modified` or an identical `ETag` on the target URL.
    Unchanged,
    /// Resource changed, redirected, failed, or lacked verifiable validator headers.
    ChangedOrUnverifiable,
}

pub(super) fn captured_now_i64() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

pub(super) async fn enrich_tls_evidence(
    target: &AuditTarget,
    response: &reqwest::Response,
    dns_elapsed_ms: Option<u64>,
    http_timeout: std::time::Duration,
) -> CollectorOutcome<TlsEvidence> {
    let mut tls = extract_tls_evidence(target, response, captured_now_i64());
    if let CollectorOutcome::Captured { data } = &mut tls {
        data.dns_elapsed_ms = dns_elapsed_ms;
        // Probe the address the request actually reached: the first resolved one may be
        // unreachable (`::1` for a server bound to IPv4 only). Clients here bypass proxies.
        if let Some(addr) = response.remote_addr() {
            let probe_timeout = http_timeout.min(std::time::Duration::from_secs(2));
            let sni_host = strip_ipv6_brackets(target.host());
            if let Some((protocol_version, negotiated_cipher)) =
                probe_rustls_handshake(addr, sni_host, probe_timeout).await
            {
                data.protocol_version = Some(protocol_version);
                data.negotiated_cipher = Some(negotiated_cipher);
                data.handshake_completed = true;
                data.probe_provenance = Some("rustls_completed_handshake".to_owned());
            } else if let Some(seen) = probe_tls_handshake(addr, sni_host, probe_timeout).await {
                data.protocol_version = Some(seen.protocol_version.clone());
                data.negotiated_cipher = Some(seen.cipher_suite.clone());
                // One record was observed. No handshake of the probe's own completed.
                data.handshake_completed = false;
                data.probe_provenance = Some(seen.provenance().to_owned());
            }
        }
    }
    tls
}

pub(super) fn extract_tls_evidence(
    target: &AuditTarget,
    response: &reqwest::Response,
    now_unix_secs: i64,
) -> CollectorOutcome<TlsEvidence> {
    if target.scheme() != TargetScheme::Https {
        return CollectorOutcome::Skipped {
            reason: "target did not use HTTPS".to_owned(),
        };
    }

    let Some(tls_info) = response.extensions().get::<TlsInfo>() else {
        return CollectorOutcome::Failed {
            error: "TLS handshake info unavailable from HTTP client".to_owned(),
        };
    };

    let Some(der) = tls_info.peer_certificate() else {
        return CollectorOutcome::Failed {
            error: "no peer certificate presented during TLS handshake".to_owned(),
        };
    };

    match X509Certificate::from_der(der) {
        Ok((_, cert)) => {
            let not_before = Some(cert.validity().not_before.timestamp());
            let not_after = cert.validity().not_after.timestamp();
            let days_until_expiry = (not_after - now_unix_secs).div_euclid(86_400);
            let subject_alt_names = cert
                .subject_alternative_name()
                .ok()
                .flatten()
                .map_or_default(|ext| {
                    ext.value
                        .general_names
                        .iter()
                        .filter_map(|gn| match gn {
                            x509_parser::extensions::GeneralName::DNSName(dns) => {
                                Some((*dns).to_owned())
                            }
                            x509_parser::extensions::GeneralName::IPAddress(ip) => {
                                Some(format!("{ip:?}"))
                            }
                            _ => None,
                        })
                        .take(32)
                        .collect()
                });
            let signature_algorithm = Some(cert.signature_algorithm.algorithm.to_id_string());
            let spki = cert.public_key();
            let public_key_algorithm = Some(spki.algorithm.algorithm.to_id_string());
            let subject = cert.subject().to_string();
            let issuer = cert.issuer().to_string();
            let self_signed = subject == issuer;
            CollectorOutcome::Captured {
                data: TlsEvidence {
                    subject,
                    issuer,
                    not_before_unix_secs: not_before,
                    not_after_unix_secs: not_after,
                    days_until_expiry,
                    san_entries: subject_alt_names,
                    signature_algorithm,
                    public_key_algorithm,
                    self_signed,
                    caa_records: Vec::new(),
                    caa_query_succeeded: false,
                    caa_lookup_outcome: CaaLookupOutcome::NotAttempted,
                    caa_doh_endpoint: None,
                    protocol_version: None,
                    negotiated_cipher: None,
                    dns_elapsed_ms: None,
                    handshake_completed: false,
                    probe_provenance: None,
                },
            }
        }
        Err(err) => CollectorOutcome::Failed {
            error: format!("failed to parse X.509 peer certificate: {err}"),
        },
    }
}

pub(super) fn build_client_hello(sni_host: &str) -> Vec<u8> {
    let mut exts = Vec::new();
    // SNI extension (0x0000) when host is a DNS name.
    if !sni_host.is_empty() && sni_host.parse::<std::net::IpAddr>().is_err() {
        let host_bytes = sni_host.as_bytes();
        let entry_len = u16::try_from(host_bytes.len()).unwrap_or(0);
        let list_len = entry_len + 3;
        let ext_len = list_len + 2;
        exts.extend_from_slice(&0x0000_u16.to_be_bytes());
        exts.extend_from_slice(&ext_len.to_be_bytes());
        exts.extend_from_slice(&list_len.to_be_bytes());
        exts.push(0x00); // host_name
        exts.extend_from_slice(&entry_len.to_be_bytes());
        exts.extend_from_slice(host_bytes);
    }
    // supported_versions extension (0x002b): TLS 1.3 (0x0304), TLS 1.2 (0x0303).
    exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03]);
    // signature_algorithms extension (0x000d)
    exts.extend_from_slice(&[
        0x00, 0x0d, 0x00, 0x0a, 0x00, 0x08, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x01,
    ]);
    // supported_groups extension (0x000a): x25519, secp256r1
    exts.extend_from_slice(&[0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x1d, 0x00, 0x17]);

    let ciphers: &[u16] = &[
        0x1301, // TLS_AES_128_GCM_SHA256
        0x1302, // TLS_AES_256_GCM_SHA384
        0x1303, // TLS_CHACHA20_POLY1305_SHA256
        0xc02b, // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
        0xc02f, // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
        0xc02c, // TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
        0xc030, // TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
        0xcca8, // TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
        0xcca9, // TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
    ];

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]); // legacy_version TLS 1.2
    body.extend_from_slice(&[0x11; 32]); // random
    body.push(0x00); // session_id len
    let cipher_bytes_len = u16::try_from(ciphers.len() * 2).unwrap_or(0);
    body.extend_from_slice(&cipher_bytes_len.to_be_bytes());
    for c in ciphers {
        body.extend_from_slice(&c.to_be_bytes());
    }
    body.extend_from_slice(&[0x01, 0x00]); // compression_methods: null
    let ext_total = u16::try_from(exts.len()).unwrap_or(0);
    body.extend_from_slice(&ext_total.to_be_bytes());
    body.extend_from_slice(&exts);

    let body_len = u32::try_from(body.len()).unwrap_or(0);
    let mut handshake = Vec::with_capacity(4 + body.len());
    handshake.push(0x01); // ClientHello
    handshake.extend_from_slice(&body_len.to_be_bytes()[1..4]);
    handshake.extend_from_slice(&body);

    let rec_len = u16::try_from(handshake.len()).unwrap_or(0);
    let mut record = Vec::with_capacity(5 + handshake.len());
    record.extend_from_slice(&[0x16, 0x03, 0x01]); // Handshake, TLS 1.0 record layer
    record.extend_from_slice(&rec_len.to_be_bytes());
    record.extend_from_slice(&handshake);
    record
}

/// The `random` that marks a `ServerHello` as a `HelloRetryRequest` (RFC 8446, 4.1.3): the
/// SHA-256 of the ASCII string `HelloRetryRequest`.
pub(super) const HELLO_RETRY_REQUEST_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

/// What a server's first handshake record said about the connection.
///
/// It is an observation of one record, not of a completed handshake. The probe sends no key
/// share, so a TLS 1.3 server answers with a `HelloRetryRequest`, which names the version and the
/// cipher suite the server selected and ends there. No certificate, key exchange or `Finished`
/// message was seen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerHelloObservation {
    /// The protocol version the server selected, such as `TLSv1.3`.
    pub protocol_version: String,
    /// The cipher suite the server selected, by name, or by number when it is not a known one.
    pub cipher_suite: String,
    /// Whether the record was a `HelloRetryRequest` and not a `ServerHello`.
    pub hello_retry_request: bool,
}

impl ServerHelloObservation {
    /// Where the observation came from, as recorded in `TlsEvidence::probe_provenance`.
    #[must_use]
    pub const fn provenance(&self) -> &'static str {
        if self.hello_retry_request {
            "independent_tcp_hello_retry_request_probe"
        } else {
            "independent_tcp_server_hello_probe"
        }
    }
}

/// Parses a TLS `ServerHello` record into `(protocol_version, cipher_suite_name)`.
#[must_use]
pub fn parse_server_hello(record: &[u8]) -> Option<(String, String)> {
    parse_server_hello_observation(record).map(|o| (o.protocol_version, o.cipher_suite))
}

/// Parses the first handshake record of a server into what it selected, and whether it was a
/// `HelloRetryRequest`. Anything that is not a complete, well-formed `ServerHello` record, an
/// alert for example, gives `None`.
#[must_use]
pub fn parse_server_hello_observation(record: &[u8]) -> Option<ServerHelloObservation> {
    if record.len() < 44 || record[0] != 0x16 || record[5] != 0x02 {
        return None;
    }
    let record_len = usize::from(u16::from_be_bytes([record[3], record[4]]));
    if record.len() < 5 + record_len {
        // The record was cut, so what follows the header cannot be trusted.
        return None;
    }
    // Skip record header (5) + handshake header (4) = 9
    let mut pos = 9usize;
    let legacy_version = u16::from_be_bytes([*record.get(pos)?, *record.get(pos + 1)?]);
    pos += 2;
    let hello_retry_request = record.get(pos..pos + 32)? == HELLO_RETRY_REQUEST_RANDOM;
    pos += 32;
    let sid_len = usize::from(*record.get(pos)?);
    pos += 1 + sid_len;
    let cipher_id = u16::from_be_bytes([*record.get(pos)?, *record.get(pos + 1)?]);
    pos += 2 + 1; // cipher_suite + compression_method

    let mut negotiated_version = legacy_version;
    if pos + 2 <= record.len() {
        let ext_len = usize::from(u16::from_be_bytes([record[pos], record[pos + 1]]));
        pos += 2;
        let ext_end = (pos + ext_len).min(record.len());
        while pos + 4 <= ext_end {
            let ext_type = u16::from_be_bytes([record[pos], record[pos + 1]]);
            let elen = usize::from(u16::from_be_bytes([record[pos + 2], record[pos + 3]]));
            pos += 4;
            if ext_type == 0x002b && elen >= 2 && pos + 2 <= ext_end {
                negotiated_version = u16::from_be_bytes([record[pos], record[pos + 1]]);
            }
            pos += elen;
        }
    }

    let protocol_version = match negotiated_version {
        0x0304 => "TLSv1.3".to_owned(),
        0x0303 => "TLSv1.2".to_owned(),
        0x0302 => "TLSv1.1".to_owned(),
        0x0301 => "TLSv1.0".to_owned(),
        other => format!("0x{other:04x}"),
    };
    Some(ServerHelloObservation {
        protocol_version,
        cipher_suite: cipher_suite_name(cipher_id),
        hello_retry_request,
    })
}

pub(super) fn cipher_suite_name(id: u16) -> String {
    match id {
        0x1301 => "TLS_AES_128_GCM_SHA256".to_owned(),
        0x1302 => "TLS_AES_256_GCM_SHA384".to_owned(),
        0x1303 => "TLS_CHACHA20_POLY1305_SHA256".to_owned(),
        0xc02b => "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256".to_owned(),
        0xc02c => "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384".to_owned(),
        0xc02f => "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256".to_owned(),
        0xc030 => "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384".to_owned(),
        0xcca8 => "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256".to_owned(),
        0xcca9 => "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256".to_owned(),
        other => format!("0x{other:04x}"),
    }
}

/// Performs a bounded full TLS handshake via `tokio-rustls` against `addr` and returns the
/// negotiated `(protocol_version, cipher_suite_name)`.
///
/// The diagnostic probe only observes protocol version and cipher suite selection; certificate
/// chain trust verification is performed on the primary HTTP connection and evaluated by
/// `sec.tls.certificate_verification`, so this probe accepts the peer certificate to inspect
/// handshake parameters even against local or self-signed test servers.
pub async fn probe_rustls_handshake(
    addr: SocketAddr,
    sni_host: &str,
    timeout: std::time::Duration,
) -> Option<(String, String)> {
    let config = diagnostic_rustls_client_config()?;
    let connector = tokio_rustls::TlsConnector::from(config);
    let server_name = rustls_pki_types::ServerName::try_from(sni_host.to_owned()).ok()?;
    let tcp = tokio::time::timeout(timeout, tokio::net::TcpStream::connect(addr))
        .await
        .ok()?
        .ok()?;
    let tls_stream = tokio::time::timeout(timeout, connector.connect(server_name, tcp))
        .await
        .ok()?
        .ok()?;
    let (_, conn) = tls_stream.get_ref();
    let version = match conn.protocol_version()? {
        rustls::ProtocolVersion::TLSv1_3 => "TLSv1.3".to_owned(),
        rustls::ProtocolVersion::TLSv1_2 => "TLSv1.2".to_owned(),
        rustls::ProtocolVersion::TLSv1_1 => "TLSv1.1".to_owned(),
        rustls::ProtocolVersion::TLSv1_0 => "TLSv1.0".to_owned(),
        other => format!("0x{:04x}", u16::from(other)),
    };
    let cipher = cipher_suite_name(u16::from(conn.negotiated_cipher_suite()?.suite()));
    Some((version, cipher))
}

fn diagnostic_rustls_client_config() -> Option<std::sync::Arc<rustls::ClientConfig>> {
    static CONFIG: std::sync::OnceLock<Option<std::sync::Arc<rustls::ClientConfig>>> =
        std::sync::OnceLock::new();
    CONFIG
        .get_or_init(|| {
            let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
            let config = rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .ok()?
                .dangerous()
                .with_custom_certificate_verifier(std::sync::Arc::new(NoCertificateVerification))
                .with_no_client_auth();
            Some(std::sync::Arc::new(config))
        })
        .clone()
}

#[derive(Debug)]
struct NoCertificateVerification;

impl rustls::client::danger::ServerCertVerifier for NoCertificateVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls_pki_types::CertificateDer<'_>,
        _intermediates: &[rustls_pki_types::CertificateDer<'_>],
        _server_name: &rustls_pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls_pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls_pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls_pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}
